package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/agentupdate"
)

func TestReleaseCatalogFetchFiltersStableReleasesAndPinsArtifacts(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `[
{"tag_name":"v1.2.0","published_at":"2026-12-01T10:00:00Z","assets":[{"name":"peerimeter-agent-linux-x86_64","digest":"sha256:`+strings.Repeat("a", 64)+`"},{"name":"peerimeter-agent-windows-aarch64.zip","digest":"sha256:`+strings.Repeat("b", 64)+`"}]},
{"tag_name":"v9.0.0-rc.1","published_at":"2026-12-02T10:00:00Z","prerelease":true,"assets":[]},
{"tag_name":"malformed","published_at":"2026-12-03T10:00:00Z","assets":[]}
]`)
	}))
	defer server.Close()
	cache := &releaseCatalogCache{client: server.Client(), endpoint: server.URL, cacheTTL: time.Minute}
	catalog, err := cache.fetch(context.Background(), time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if !catalog.Available || catalog.LatestTag != "v1.2.0" || len(catalog.Releases) != 1 {
		t.Fatalf("catalog = %#v", catalog)
	}
	if len(catalog.Releases[0].Assets) != 2 || catalog.Releases[0].Assets[0].OS != "linux" || catalog.Releases[0].Assets[1].Arch != "arm64" {
		t.Fatalf("release assets = %#v", catalog.Releases[0].Assets)
	}
}

func TestReleaseCatalogCacheMarksCachedCatalogStaleOnRefreshFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	cache := &releaseCatalogCache{
		client: server.Client(), endpoint: server.URL, cacheTTL: time.Minute, fetchedAt: now.Add(-time.Hour),
		catalog: agentReleaseTestCatalog(now.Add(-time.Hour)),
	}
	catalog := cache.get(context.Background(), now)
	if !catalog.Available || !catalog.Stale || catalog.LatestTag != "v1.2.0" || catalog.Error == "" {
		t.Fatalf("stale catalog = %#v", catalog)
	}
}

func TestListAgentUpdateReleasesForcesRefreshOnlyWhenRequested(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, `[{"tag_name":"v1.3.0","published_at":"2026-12-05T10:00:00Z","assets":[{"name":"peerimeter-agent-linux-x86_64","digest":"sha256:`+strings.Repeat("a", 64)+`"}]}]`)
	}))
	defer server.Close()
	now := time.Now().UTC()
	cache := &releaseCatalogCache{
		client: server.Client(), endpoint: server.URL, cacheTTL: time.Hour,
		fetchedAt: now, catalog: agentReleaseTestCatalog(now),
	}
	api := &API{releaseCatalog: cache}
	requestCatalog := func(path string) agentupdate.Catalog {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		api.listAgentUpdateReleases(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("listAgentUpdateReleases() status = %d", response.Code)
		}
		var catalog agentupdate.Catalog
		if err := json.Unmarshal(response.Body.Bytes(), &catalog); err != nil {
			t.Fatal(err)
		}
		if got := response.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", got)
		}
		return catalog
	}

	if got := requestCatalog("/api/v1/agent-updates/releases"); got.LatestTag != "v1.2.0" {
		t.Fatalf("cached latest tag = %q, want v1.2.0", got.LatestTag)
	}
	if requests.Load() != 0 {
		t.Fatalf("ordinary catalog request fetched GitHub %d times, want 0", requests.Load())
	}
	if got := requestCatalog("/api/v1/agent-updates/releases?refresh=true"); got.LatestTag != "v1.3.0" {
		t.Fatalf("forced latest tag = %q, want v1.3.0", got.LatestTag)
	}
	if requests.Load() != 1 {
		t.Fatalf("forced catalog request fetched GitHub %d times, want 1", requests.Load())
	}
}

func TestReleaseCatalogCacheCoalescesConcurrentRefreshes(t *testing.T) {
	var requests atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		startOnce.Do(func() { close(started) })
		<-release
		fmt.Fprint(w, `[{"tag_name":"v1.2.0","published_at":"2026-12-01T10:00:00Z","assets":[{"name":"peerimeter-agent-linux-x86_64","digest":"sha256:`+strings.Repeat("a", 64)+`"}]}]`)
	}))
	defer server.Close()
	cache := &releaseCatalogCache{client: server.Client(), endpoint: server.URL, cacheTTL: time.Minute}
	const callers = 8
	results := make(chan agentupdate.Catalog, callers)
	var ready sync.WaitGroup
	ready.Add(callers)
	start := make(chan struct{})
	for range callers {
		go func() {
			ready.Done()
			<-start
			results <- cache.get(context.Background(), time.Now().UTC())
		}()
	}
	ready.Wait()
	close(start)
	<-started
	close(release)
	for range callers {
		if catalog := <-results; !catalog.Available || catalog.LatestTag != "v1.2.0" {
			t.Fatalf("concurrent catalog = %#v", catalog)
		}
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("concurrent refresh requests = %d, want 1", got)
	}
}

func agentReleaseTestCatalog(fetchedAt time.Time) agentupdate.Catalog {
	return agentupdate.Catalog{Version: 1, LatestTag: "v1.2.0", FetchedAt: fetchedAt, Available: true}
}

func TestAgentUpdateProofRequiresNodeSignatureAndFreshNonce(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registration, err := json.Marshal(updateRegistration{
		Version: "v1.2.0", AuthType: "enrollment_token", RevocationKey: base64.StdEncoding.EncodeToString(publicKey),
		OS: "linux", Arch: "amd64", AgentUpdateSupported: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	store := &agentUpdateProofStore{registration: registration, nonces: make(map[string]bool)}
	api := &API{key: "secret", store: store}
	now := time.Now().UTC()
	proof := agentupdate.AgentProof{Version: 1, OccurredAt: now, Nonce: strings.Repeat("a", 22)}
	proof.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, agentUpdateProofMessage(http.MethodPost, "network-a", "node-a", "", "claim", proof)))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/networks/network-a/nodes/node-a/agent-updates/claim", nil)
	request.Header.Set("Authorization", "Bearer "+networkToken("secret", "network-a"))
	if !api.verifyAgentUpdateProof(request, "network-a", "node-a", "", "claim", proof) {
		t.Fatal("valid node signature was rejected")
	}
	if api.verifyAgentUpdateProof(request, "network-a", "node-a", "", "claim", proof) {
		t.Fatal("replayed nonce was accepted")
	}
}

func TestManagedProjectionKeepsUnsupportedRuntimeManagedAndFailsClosed(t *testing.T) {
	registration, err := json.Marshal(map[string]any{
		"auth_type": "cli_credential", "cli_device_id": "device-private", "revocation_key": "valid-proof-key",
		"os": "android", "arch": "riscv64", "agent_update_supported": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	projected := withManagedEligibility(registration, true)
	var peer map[string]any
	if err := json.Unmarshal(projected, &peer); err != nil {
		t.Fatal(err)
	}
	if peer["managed"] != true || peer["agent_update_supported"] != false || peer["os"] != "android" || peer["arch"] != "riscv64" {
		t.Fatalf("peer projection = %#v", peer)
	}
	if _, exposed := peer["cli_device_id"]; exposed {
		t.Fatal("private CLI device ID was exposed")
	}
	projected = withManagedEligibility(registration, false)
	if err := json.Unmarshal(projected, &peer); err != nil {
		t.Fatal(err)
	}
	if peer["managed"] != false {
		t.Fatalf("ineligible peer managed value = %#v", peer["managed"])
	}
}

func TestAgentUpdateProofRejectsCredentialBoundToAnotherNode(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registration, err := json.Marshal(updateRegistration{
		Version: "v1.2.0", AuthType: "cli_credential", DeviceID: "device-a",
		RevocationKey: base64.StdEncoding.EncodeToString(publicKey), OS: "linux", Arch: "amd64", AgentUpdateSupported: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	store := &agentUpdateProofStore{registration: registration, deviceID: "device-b", credentialValid: true, nonces: make(map[string]bool)}
	api := &API{key: "secret", store: store}
	proof := agentupdate.AgentProof{Version: 1, OccurredAt: time.Now().UTC(), Nonce: strings.Repeat("b", 22)}
	proof.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, agentUpdateProofMessage(http.MethodPost, "network-a", "node-a", "", "claim", proof)))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/networks/network-a/nodes/node-a/agent-updates/claim", nil)
	request.Header.Set("Authorization", "Bearer pmcli_token")
	if api.verifyAgentUpdateProof(request, "network-a", "node-a", "", "claim", proof) {
		t.Fatal("credential bound to another CLI device was accepted")
	}
	store.deviceID = "device-a"
	proof.Nonce = strings.Repeat("d", 22)
	proof.OccurredAt = time.Now().UTC()
	proof.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, agentUpdateProofMessage(http.MethodPost, "network-a", "node-a", "", "claim", proof)))
	if !api.verifyAgentUpdateProof(request, "network-a", "node-a", "", "claim", proof) {
		t.Fatal("matching CLI device credential was rejected")
	}
}

func TestAgentUpdateProofRejectsParsedButIneligibleRegistration(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registration, err := json.Marshal(updateRegistration{RevocationKey: base64.StdEncoding.EncodeToString(publicKey), AgentUpdateSupported: true})
	if err != nil {
		t.Fatal(err)
	}
	store := &agentUpdateProofStore{registration: registration, nonces: make(map[string]bool)}
	api := &API{key: "secret", store: store}
	proof := agentupdate.AgentProof{Version: 1, OccurredAt: time.Now().UTC(), Nonce: strings.Repeat("c", 22)}
	proof.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, agentUpdateProofMessage(http.MethodPost, "network-a", "node-a", "", "claim", proof)))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/networks/network-a/nodes/node-a/agent-updates/claim", nil)
	request.Header.Set("Authorization", "Bearer "+networkToken("secret", "network-a"))
	if api.verifyAgentUpdateProof(request, "network-a", "node-a", "", "claim", proof) {
		t.Fatal("parsed registration without managed auth identity was accepted")
	}
}

type agentUpdateProofStore struct {
	ConfigStore
	registration    json.RawMessage
	deviceID        string
	credentialValid bool
	nonces          map[string]bool
}

func (store *agentUpdateProofStore) GetRegistration(context.Context, string, string) (json.RawMessage, error) {
	return store.registration, nil
}

func (store *agentUpdateProofStore) ResolveCLICredential(context.Context, string, string, time.Time) (string, bool, error) {
	return store.deviceID, store.credentialValid, nil
}

func (store *agentUpdateProofStore) HasActiveCLIDeviceCredential(context.Context, string, string) (bool, error) {
	return store.credentialValid, nil
}

func (store *agentUpdateProofStore) CreateAgentUpdateJobs(context.Context, []agentupdate.Job) error {
	return nil
}

func (store *agentUpdateProofStore) ListAgentUpdateJobs(context.Context, string, int) ([]agentupdate.Job, error) {
	return nil, nil
}

func (store *agentUpdateProofStore) GetAgentUpdateJob(context.Context, string, string) (agentupdate.Job, error) {
	return agentupdate.Job{}, agentupdate.ErrNotFound
}

func (store *agentUpdateProofStore) ClaimAgentUpdateJob(context.Context, string, string, time.Time) (agentupdate.Job, error) {
	return agentupdate.Job{}, agentupdate.ErrNotFound
}

func (store *agentUpdateProofStore) UpdateAgentUpdateJob(context.Context, string, string, string, int, string, string, string, time.Time) (agentupdate.Job, error) {
	return agentupdate.Job{}, nil
}

func (store *agentUpdateProofStore) RetryAgentUpdateJob(context.Context, string, string, string, time.Time, time.Time) (agentupdate.Job, error) {
	return agentupdate.Job{}, nil
}

func (store *agentUpdateProofStore) ConsumeAgentUpdateProofNonce(_ context.Context, _, _, nonce string, _ time.Time) (bool, error) {
	if store.nonces[nonce] {
		return false, nil
	}
	store.nonces[nonce] = true
	return true, nil
}
