package api

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/peerhealth"
)

func TestPeerListBatchesCLIEligibilityAndKeepsEnrollmentIndependent(t *testing.T) {
	publicKey := make([]byte, ed25519.PublicKeySize)
	publicKey[0] = 1
	cliPeer, _ := json.Marshal(map[string]string{
		"auth_type": "cli_credential", "cli_device_id": "cli-device", "wireguard_engine": "userspace",
		"wireguard_backend": "linux-wireguard-go", "stun_socket": "shared-wireguard-socket", "termux_app_version": "0.118.0",
		"revocation_key": base64.StdEncoding.EncodeToString(publicKey),
	})
	enrollmentPeer, _ := json.Marshal(map[string]string{
		"auth_type": "enrollment_token", "revocation_key": base64.StdEncoding.EncodeToString(publicKey),
	})
	store := &peerManagedTestStore{
		nodes:  map[string]json.RawMessage{"node-cli": cliPeer, "node-enrollment": enrollmentPeer},
		active: map[string]bool{"cli-device": true}, lookupErr: errors.New("test lookup failure"),
	}
	handler := New(Options{Key: "test-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/net-a/peers", nil)
	request.Header.Set("Authorization", "Bearer "+networkToken("test-key", "net-a"))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("peer list status = %d: %s", response.Code, response.Body)
	}
	if store.lookups != 1 {
		t.Fatalf("active-device lookup calls = %d, want one", store.lookups)
	}
	var body struct {
		Peers map[string]map[string]any `json:"peers"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Peers["node-cli"]["managed"] != false || body.Peers["node-enrollment"]["managed"] != true {
		t.Fatalf("managed peer projections = %#v", body.Peers)
	}
	if _, exposed := body.Peers["node-cli"]["cli_device_id"]; exposed {
		t.Fatal("peer response exposed cli_device_id")
	}
	for field, want := range map[string]any{
		"auth_type": "cli_credential", "wireguard_engine": "userspace",
		"wireguard_backend": "linux-wireguard-go", "stun_socket": "shared-wireguard-socket", "termux_app_version": "0.118.0",
	} {
		if got := body.Peers["node-cli"][field]; got != want {
			t.Errorf("peer field %s = %#v, want %#v", field, got, want)
		}
	}
	store.lookupErr = nil
	store.lookups = 0
	request = httptest.NewRequest(http.MethodGet, "/api/v1/networks/net-a/peers", nil)
	request.Header.Set("Authorization", "Bearer "+networkToken("test-key", "net-a"))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || store.lookups != 1 {
		t.Fatalf("peer list with active lookup status=%d calls=%d: %s", response.Code, store.lookups, response.Body)
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Peers["node-cli"]["managed"] != true || body.Peers["node-enrollment"]["managed"] != true {
		t.Fatalf("active credential eligibility was not projected: %#v", body.Peers)
	}
}

func TestAgentPeerListUsesNarrowRegistrationProjection(t *testing.T) {
	store := &peerManagedTestStore{nodes: map[string]json.RawMessage{"node-b": json.RawMessage(`{"node_id":"node-b","public_key":"key"}`)}}
	handler := New(Options{Key: "test-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/net-a/nodes/node-a/peers", nil)
	request.Header.Set("Authorization", "Bearer "+networkToken("test-key", "net-a"))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("agent peer list status = %d: %s", response.Code, response.Body)
	}
	if store.agentProjectionCalls != 1 || store.namesCalls != 0 || store.lookups != 0 {
		t.Fatalf("agent peer queries: projection=%d names=%d eligibility=%d, want 1/0/0", store.agentProjectionCalls, store.namesCalls, store.lookups)
	}
}

func TestAgentPeerListReturnsNotModifiedForCurrentETag(t *testing.T) {
	store := &peerManagedTestStore{
		revision: "1:none",
		nodes:    map[string]json.RawMessage{"node-b": json.RawMessage(`{"node_id":"node-b","public_key":"key"}`)},
	}
	handler := New(Options{Key: "test-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/net-a/nodes/node-a/peers", nil)
	request.Header.Set("Authorization", "Bearer "+networkToken("test-key", "net-a"))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("ETag") == "" {
		t.Fatalf("initial agent peer list status=%d etag=%q: %s", response.Code, response.Header().Get("ETag"), response.Body)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/networks/net-a/nodes/node-a/peers", nil)
	request.Header.Set("Authorization", "Bearer "+networkToken("test-key", "net-a"))
	request.Header.Set("If-None-Match", response.Header().Get("ETag"))
	unchanged := httptest.NewRecorder()
	handler.ServeHTTP(unchanged, request)
	if unchanged.Code != http.StatusNotModified || unchanged.Body.Len() != 0 {
		t.Fatalf("unchanged agent peer list status=%d body=%s, want empty 304", unchanged.Code, unchanged.Body)
	}
	if store.agentProjectionCalls != 1 {
		t.Fatalf("registration projection calls = %d, want one", store.agentProjectionCalls)
	}
	store.revision = "2:none"
	request = httptest.NewRequest(http.MethodGet, "/api/v1/networks/net-a/nodes/node-a/peers", nil)
	request.Header.Set("Authorization", "Bearer "+networkToken("test-key", "net-a"))
	request.Header.Set("If-None-Match", response.Header().Get("ETag"))
	changed := httptest.NewRecorder()
	handler.ServeHTTP(changed, request)
	if changed.Code != http.StatusOK || changed.Header().Get("ETag") == response.Header().Get("ETag") || store.agentProjectionCalls != 2 {
		t.Fatalf("changed agent peer list status=%d etag=%q projectionCalls=%d", changed.Code, changed.Header().Get("ETag"), store.agentProjectionCalls)
	}
}

func TestAgentPeerListOmitsETagWhenHealthReadFails(t *testing.T) {
	store := &peerManagedTestStore{
		revision:  "1:active",
		nodes:     map[string]json.RawMessage{"node-b": json.RawMessage(`{"node_id":"node-b","public_key":"key"}`)},
		healthErr: errors.New("health query failed"),
	}
	handler := New(Options{Key: "test-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/net-a/nodes/node-a/peers", nil)
	request.Header.Set("Authorization", "Bearer "+networkToken("test-key", "net-a"))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("fallback peer list status = %d: %s", response.Code, response.Body)
	}
	if response.Header().Get("ETag") != "" || response.Header().Get("Cache-Control") != "" {
		t.Fatalf("fallback response retained cache validators: ETag=%q Cache-Control=%q", response.Header().Get("ETag"), response.Header().Get("Cache-Control"))
	}
}

func TestAgentPeerListReturnsUncachedResponseWhenRevisionReadFails(t *testing.T) {
	store := &peerManagedTestStore{
		revisionErr: errors.New("revision query failed"),
		nodes:       map[string]json.RawMessage{"node-b": json.RawMessage(`{"node_id":"node-b","public_key":"key"}`)},
	}
	handler := New(Options{Key: "test-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/net-a/nodes/node-a/peers", nil)
	request.Header.Set("Authorization", "Bearer "+networkToken("test-key", "net-a"))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("ETag") != "" {
		t.Fatalf("uncached peer list status=%d ETag=%q: %s", response.Code, response.Header().Get("ETag"), response.Body)
	}
}

func TestIfNoneMatchSplitsOnlyOutsideQuotedTags(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   bool
	}{
		{name: "comma inside a tag is not a list separator", header: `"prefix,*,suffix"`, want: false},
		{name: "wildcard candidate", header: `"other", *`, want: true},
		{name: "weak matching tag", header: `W/"current"`, want: true},
		{name: "matching tag in list", header: `"other", "current"`, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header.Set("If-None-Match", test.header)
			if got := ifNoneMatch(request, `"current"`); got != test.want {
				t.Errorf("ifNoneMatch() = %t, want %t", got, test.want)
			}
		})
	}
}

type peerManagedTestStore struct {
	ConfigStore
	nodes                map[string]json.RawMessage
	active               map[string]bool
	lookupErr            error
	lookups              int
	namesCalls           int
	agentProjectionCalls int
	revision             string
	revisionErr          error
	healthErr            error
}

func (s *peerManagedTestStore) ListPeerHealth(context.Context, string, time.Time) ([]peerhealth.Received, error) {
	return nil, s.healthErr
}

func (s *peerManagedTestStore) PutPeerHealth(context.Context, string, peerhealth.Received) error {
	return nil
}

func (s *peerManagedTestStore) ListPeerHealthForNode(context.Context, string, string, time.Time) ([]peerhealth.Received, error) {
	return nil, s.healthErr
}

func (s *peerManagedTestStore) ListRegisteredNodes(context.Context, string) (map[string]json.RawMessage, error) {
	return s.nodes, nil
}

func (s *peerManagedTestStore) ListNodeNames(context.Context, string) (map[string]string, error) {
	s.namesCalls++
	return nil, nil
}

func (s *peerManagedTestStore) ListAgentPeerRegistrations(context.Context, string) (map[string]json.RawMessage, error) {
	s.agentProjectionCalls++
	return s.nodes, nil
}

func (s *peerManagedTestStore) AgentPeerListETag(context.Context, string, string) (string, error) {
	return s.revision, s.revisionErr
}

func (s *peerManagedTestStore) ActiveCLIDeviceIDs(context.Context, string) (map[string]bool, error) {
	s.lookups++
	return s.active, s.lookupErr
}
