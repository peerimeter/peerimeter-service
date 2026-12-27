package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/peerimeter/peerimeter-service/internal/cliauth"
	"github.com/peerimeter/peerimeter-service/internal/configstore"
)

func TestCLICredentialTokenPatternAcceptsBrowserIssuedLegacyToken(t *testing.T) {
	if !cliCredentialTokenPattern.MatchString("pmcli_" + strings.Repeat("a", 64)) {
		t.Fatal("rejected a token issued by the browser authorization flow")
	}
	if !cliCredentialTokenPattern.MatchString("pmcli_" + strings.Repeat("a", 43)) {
		t.Fatal("rejected a newly generated base64url credential")
	}
}

func TestValidLoopbackCallback(t *testing.T) {
	cases := []struct {
		name string
		uri  string
		want bool
	}{
		{name: "IPv4 callback", uri: "http://127.0.0.1:41231/oauth/callback", want: true},
		{name: "IPv6 callback", uri: "http://[::1]:41231/oauth/callback", want: true},
		{name: "localhost callback", uri: "http://localhost:41231/oauth/callback", want: true},
		{name: "remote host", uri: "http://192.0.2.1:41231/oauth/callback"},
		{name: "missing port", uri: "http://localhost/oauth/callback"},
		{name: "query", uri: "http://localhost:41231/oauth/callback?token=secret"},
		{name: "fragment", uri: "http://localhost:41231/oauth/callback#fragment"},
		{name: "embedded credentials", uri: "http://user:pass@localhost:41231/oauth/callback"},
		{name: "https callback", uri: "https://localhost:41231/oauth/callback"},
		{name: "missing path", uri: "http://localhost:41231"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := validLoopbackCallback(test.uri); got != test.want {
				t.Fatalf("validLoopbackCallback(%q) = %t, want %t", test.uri, got, test.want)
			}
		})
	}
}

func TestValidCLIReturnPath(t *testing.T) {
	validRequestID := "0123456789012345678901234567890123456789012"
	if got := validCLIReturnPath("/?cli_request=" + validRequestID); got != "/?cli_request="+validRequestID {
		t.Fatalf("valid CLI return path = %q", got)
	}
	for _, path := range []string{
		"https://evil.example/?cli_request=" + validRequestID,
		"//evil.example/?cli_request=" + validRequestID,
		"/?cli_request=" + validRequestID + "&next=https://evil.example",
		"/other?cli_request=" + validRequestID,
		"/?cli_request=short",
		"/?cli_request=" + validRequestID + "#fragment",
	} {
		if got := validCLIReturnPath(path); got != "" {
			t.Errorf("validCLIReturnPath(%q) = %q, want empty", path, got)
		}
	}
}

func TestCLIAuthorizationRateLimit(t *testing.T) {
	api := &API{cliExchangeIPs: make(map[string]cliExchangeWindow)}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	for attempt := 0; attempt < cliExchangeAttemptLimit; attempt++ {
		if !api.allowCLIAuthAttempt("127.0.0.1:1234", now) {
			t.Fatalf("attempt %d was unexpectedly rejected", attempt+1)
		}
	}
	if api.allowCLIAuthAttempt("127.0.0.1:1234", now) {
		t.Fatal("exchange above the per-window limit was accepted")
	}
	if !api.allowCLIAuthAttempt("127.0.0.1:1234", now.Add(cliExchangeWindowLength)) {
		t.Fatal("exchange in a fresh rate-limit window was rejected")
	}
}

func TestCLIAuthorizationApprovalAndPKCEExchange(t *testing.T) {
	verifier := strings.Repeat("v", 43)
	challengeBytes := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes[:])
	fileStore, err := configstore.Open(filepath.Join(t.TempDir(), "config.json"), 8)
	if err != nil {
		t.Fatal(err)
	}
	defer fileStore.Close()
	if err := fileStore.CreateNetwork(context.Background(), "network-a", json.RawMessage(`{"version":1,"id":"network-a","name":"Network A","cidr":"10.20.0.0/24"}`)); err != nil {
		t.Fatal(err)
	}
	store := &cliAuthAPIStore{ConfigStore: fileStore}
	handler := New(Options{Key: "admin-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})

	create := jsonRequest(t, http.MethodPost, "/api/v1/cli/authorization", map[string]string{
		"device_id":    strings.Repeat("d", 43),
		"callback_uri": "http://127.0.0.1:41231/oauth/callback", "state": strings.Repeat("s", 43),
		"code_challenge": challenge, "device_name": "Test CLI",
	})
	created := serveJSON(t, handler, create, http.StatusCreated)
	requestID := created["request_id"].(string)
	if !strings.Contains(created["authorization_url"].(string), "cli_request="+requestID) {
		t.Fatalf("authorization URL does not carry the request ID: %#v", created)
	}

	get := httptest.NewRequest(http.MethodGet, "/api/v1/cli/authorization/"+requestID, nil)
	get.Header.Set("Authorization", "Bearer admin-key")
	if got := serveJSON(t, handler, get, http.StatusOK); got["status"] != "pending" {
		t.Fatalf("pending authorization response = %#v", got)
	}

	approve := jsonRequest(t, http.MethodPost, "/api/v1/cli/authorization/"+requestID+"/approve", map[string]any{
		"device_name": "Workstation", "network_ids": []string{"network-a"},
	})
	approve.Header.Set("Authorization", "Bearer admin-key")
	approved := serveJSON(t, handler, approve, http.StatusOK)
	callback, err := url.Parse(approved["callback_url"].(string))
	if err != nil || callback.Query().Get("state") != strings.Repeat("s", 43) || callback.Query().Get("code") == "" {
		t.Fatalf("approval callback = %q", approved["callback_url"])
	}

	exchange := jsonRequest(t, http.MethodPost, "/api/v1/cli/token", map[string]string{
		"code": callback.Query().Get("code"), "redirect_uri": "http://127.0.0.1:41231/oauth/callback", "code_verifier": verifier,
	})
	issued := serveJSON(t, handler, exchange, http.StatusOK)
	if issued["credential"] == "" || issued["credential_id"] == "" {
		t.Fatalf("credential exchange response = %#v", issued)
	}
	if _, ok := issued["network_ids"].([]any); !ok {
		t.Fatalf("credential network scope missing: %#v", issued)
	}
	validToken := issued["credential"].(string)
	for attempt := 0; attempt < cliCredentialLookupLimit; attempt++ {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/network-a", nil)
		request.RemoteAddr = "198.51.100.40:12345"
		request.Header.Set("Authorization", "Bearer pmcli_invalid_"+fmt.Sprint(attempt))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("invalid credential flood request %d status = %d, want unauthorized", attempt+1, response.Code)
		}
	}
	validRequest := httptest.NewRequest(http.MethodGet, "/api/v1/networks/network-a", nil)
	validRequest.RemoteAddr = "198.51.100.40:12345"
	validRequest.Header.Set("Authorization", "Bearer "+validToken)
	validResponse := httptest.NewRecorder()
	handler.ServeHTTP(validResponse, validRequest)
	if validResponse.Code != http.StatusOK {
		t.Fatalf("issued credential after invalid-token flood status = %d, want 200: %s", validResponse.Code, validResponse.Body)
	}
	replacement := "pmcli_" + strings.Repeat("b", 43)
	rotationBody, err := json.Marshal(map[string]any{"version": 1, "rotation_id": strings.Repeat("c", 24), "new_credential": replacement})
	if err != nil {
		t.Fatal(err)
	}
	rotate := httptest.NewRequest(http.MethodPost, "/api/v1/networks/network-a/cli/credentials/rotate", strings.NewReader(string(rotationBody)))
	rotate.Header.Set("Authorization", "Bearer "+validToken)
	rotate.Header.Set("Content-Type", "application/json")
	rotationResponse := httptest.NewRecorder()
	handler.ServeHTTP(rotationResponse, rotate)
	if rotationResponse.Code != http.StatusOK {
		t.Fatalf("browser-issued credential renewal status = %d: %s", rotationResponse.Code, rotationResponse.Body)
	}
}

func TestCLICredentialCannotMintJoinBundle(t *testing.T) {
	store := &cliAuthAPIStore{}
	store.credential.NetworkIDs = []string{"network-a"}
	store.tokenHash = hashCLISecret("pmcli_test")
	handler := New(Options{Key: "admin-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/join-bundle?network_id=network-a", nil)
	request.Header.Set("Authorization", "Bearer pmcli_test")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("CLI join-bundle status = %d, want %d: %s", response.Code, http.StatusUnauthorized, response.Body)
	}
}

func TestCLICredentialCannotAccessUnscopedRoutes(t *testing.T) {
	store := &cliAuthAPIStore{}
	store.credential.NetworkIDs = []string{"network-a"}
	store.tokenHash = hashCLISecret("pmcli_test")
	handler := New(Options{Key: "admin-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	for _, test := range []struct {
		method string
		path   string
	}{
		{method: http.MethodGet, path: "/api/v1/networks"},
		{method: http.MethodPost, path: "/api/v1/networks"},
		{method: http.MethodGet, path: "/api/v1/networks/network-b/config"},
	} {
		request := httptest.NewRequest(test.method, test.path, nil)
		request.Header.Set("Authorization", "Bearer pmcli_test")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden {
			t.Errorf("%s %s status = %d, want unauthorized/forbidden", test.method, test.path, response.Code)
		}
	}
}

func TestInvalidCLICredentialsAreRateLimitedBeforeStoreLookup(t *testing.T) {
	store := &cliAuthAPIStore{}
	handler := New(Options{Key: "admin-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	for attempt := 0; attempt < cliCredentialLookupLimit+10; attempt++ {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/network-a/config", nil)
		request.RemoteAddr = "198.51.100.20:12345"
		request.Header.Set("Authorization", "Bearer pmcli_invalid")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("invalid credential request %d status = %d, want unauthorized", attempt+1, response.Code)
		}
	}
	if store.credentialAuthLookups != cliCredentialLookupLimit {
		t.Fatalf("credential store lookups = %d, want rate limit %d", store.credentialAuthLookups, cliCredentialLookupLimit)
	}
}

func TestCLICredentialLookupBudgetIsIndependentPerCredential(t *testing.T) {
	api := &API{cliCredentialAuthKeys: make(map[string]cliExchangeWindow), cliKnownCredentialHashes: make(map[string]time.Time), cliCredentialLookupIPs: make(map[string]cliExchangeWindow)}
	now := time.Now()
	for i := 0; i < 2; i++ {
		credential := fmt.Sprintf("credential-%d", i)
		tokenHash := hashCLISecret(credential)
		api.registerCLICredentialHash(tokenHash, now)
		for attempt := 0; attempt < cliCredentialLookupLimit; attempt++ {
			if known, allowed := api.allowCLICredentialLookup(context.Background(), tokenHash, "192.0.2.1", now); !known || !allowed {
				t.Fatalf("credential %d lookup %d was unexpectedly blocked", i, attempt+1)
			}
		}
		if known, allowed := api.allowCLICredentialLookup(context.Background(), tokenHash, "192.0.2.1", now); !known || allowed {
			t.Fatalf("credential %d exceeded its independent lookup budget", i)
		}
	}
}

func TestRandomCLICredentialTokensCannotExhaustCredentialLookupBudget(t *testing.T) {
	validToken := "pmcli_valid_after_flood"
	store := &cliAuthAPIStore{tokenHash: hashCLISecret(validToken)}
	store.credential.NetworkIDs = []string{"network-a"}
	api := &API{key: "admin-key", store: store, cliCredentialAuthKeys: make(map[string]cliExchangeWindow), cliKnownCredentialHashes: make(map[string]time.Time), cliCredentialLookupIPs: make(map[string]cliExchangeWindow)}
	if _, ok := api.store.(CLIAuthStore); !ok {
		t.Fatal("test store does not implement CLIAuthStore")
	}
	now := time.Now()
	api.registerCLICredentialHash(hashCLISecret(validToken), now)
	for i := 0; i < cliExchangeMaxIPEntries*2; i++ {
		token := fmt.Sprintf("pmcli_random_%d", i)
		request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/network-a/config", nil)
		request = withNetworkID(request, "network-a")
		if requestNetworkID(request) != "network-a" {
			t.Fatalf("test request network ID = %q", requestNetworkID(request))
		}
		request.RemoteAddr = "198.51.100.3:12345"
		request.Header.Set("Authorization", "Bearer "+token)
		if api.validBearerTokenRequest(request) {
			t.Fatalf("random token %d authenticated unexpectedly", i)
		}
	}
	if store.credentialAuthLookups != cliCredentialLookupLimit {
		t.Fatalf("random tokens performed %d credential lookups, limit %d", store.credentialAuthLookups, cliCredentialLookupLimit)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/network-a/config", nil)
	request = withNetworkID(request, "network-a")
	request.RemoteAddr = "198.51.100.3:12345"
	request.Header.Set("Authorization", "Bearer "+validToken)
	if !api.validBearerTokenRequest(request) {
		t.Fatal("invalid-token flood blocked an issued valid credential")
	}
	if store.credentialAuthLookups != cliCredentialLookupLimit+1 {
		t.Fatalf("credential lookups after valid auth = %d, want %d", store.credentialAuthLookups, cliCredentialLookupLimit+1)
	}
	if len(api.cliCredentialAuthKeys) > cliExchangeMaxIPEntries {
		t.Fatalf("credential lookup limiter retained %d entries, limit %d", len(api.cliCredentialAuthKeys), cliExchangeMaxIPEntries)
	}
}

func withNetworkID(request *http.Request, networkID string) *http.Request {
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("networkID", networkID)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
}

func TestExpiredCredentialBudgetsAreReclaimedForNewCredentials(t *testing.T) {
	now := time.Now()
	api := &API{
		cliCredentialAuthKeys:    make(map[string]cliExchangeWindow),
		cliKnownCredentialHashes: make(map[string]time.Time),
		cliCredentialLookupIPs:   make(map[string]cliExchangeWindow),
	}
	for i := 0; i < cliCredentialKnownLimit; i++ {
		api.cliCredentialAuthKeys[fmt.Sprintf("expired-%d", i)] = cliExchangeWindow{startedAt: now.Add(-2 * cliExchangeWindowLength), attempts: cliCredentialLookupLimit}
	}
	newHash := hashCLISecret("newly-issued-credential")
	api.registerCLICredentialHash(newHash, now)
	if known, allowed := api.allowCLICredentialLookup(context.Background(), newHash, "192.0.2.9", now); !known || !allowed {
		t.Fatalf("new credential after expired entries = known %t, allowed %t", known, allowed)
	}
	if len(api.cliCredentialAuthKeys) > cliCredentialKnownLimit {
		t.Fatalf("credential budget map retained %d entries, limit %d", len(api.cliCredentialAuthKeys), cliCredentialKnownLimit)
	}
}

func TestKnownHashRejectedByStoreIsEvictedFromLookupCache(t *testing.T) {
	staleToken := "pmcli_stale_replica_token"
	store := &cliAuthAPIStore{tokenHash: hashCLISecret("pmcli_new_current_token")}
	store.credential.NetworkIDs = []string{"network-a"}
	api := &API{
		key: "admin-key", store: store,
		cliCredentialAuthKeys:    make(map[string]cliExchangeWindow),
		cliKnownCredentialHashes: make(map[string]time.Time),
		cliCredentialLookupIPs:   make(map[string]cliExchangeWindow),
	}
	staleHash := hashCLISecret(staleToken)
	api.registerCLICredentialHash(staleHash, time.Now())
	request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/network-a/config", nil)
	request = withNetworkID(request, "network-a")
	request.RemoteAddr = "198.51.100.61:12345"
	request.Header.Set("Authorization", "Bearer "+staleToken)
	if api.validBearerTokenRequest(request) {
		t.Fatal("store-rejected stale credential authenticated")
	}
	if _, exists := api.cliKnownCredentialHashes[staleHash]; exists {
		t.Fatal("store-rejected credential remained privileged in the lookup cache")
	}
}

func TestCredentialHashRestorationRecoversAfterAddressBudgetExhaustion(t *testing.T) {
	validToken := "pmcli_restored_after_recovery"
	store := &cliAuthAPIStore{
		tokenHash:                   hashCLISecret(validToken),
		activeCredentialTokenHashes: []cliauth.CredentialTokenHash{{Hash: hashCLISecret(validToken)}},
		tokenHashRestoreErr:         errors.New("temporary database failure"),
	}
	store.credential.NetworkIDs = []string{"network-a"}
	api := &API{
		key: "admin-key", store: store,
		cliCredentialAuthKeys: make(map[string]cliExchangeWindow), cliKnownCredentialHashes: make(map[string]time.Time),
		cliCredentialLookupIPs: make(map[string]cliExchangeWindow),
	}
	api.restoreCLICredentialHashes(context.Background())
	address := rateLimitAddress("198.51.100.10:12345")
	for i := 0; i < cliCredentialLookupLimit; i++ {
		if !api.allowCLIAttempt(api.cliCredentialLookupIPs, address, time.Now(), cliCredentialLookupLimit) {
			t.Fatalf("failed to exhaust lookup budget at attempt %d", i+1)
		}
	}
	store.tokenHashRestoreErr = nil
	api.cliCredentialRestoreAt = time.Now().Add(-cliCredentialRestoreRetry)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/network-a/config", nil)
	request = withNetworkID(request, "network-a")
	request.RemoteAddr = "198.51.100.10:12345"
	request.Header.Set("Authorization", "Bearer "+validToken)
	if !api.validBearerTokenRequest(request) {
		t.Fatal("valid restored credential remained blocked after storage recovered")
	}
}

func TestRestoredPreviousCredentialSurvivesInvalidTokenFloodDuringGrace(t *testing.T) {
	previousToken := "pmcli_previous_after_restart"
	currentToken := "pmcli_current_after_restart"
	fileStore, err := configstore.Open(filepath.Join(t.TempDir(), "config.json"), 8)
	if err != nil {
		t.Fatal(err)
	}
	defer fileStore.Close()
	if err := fileStore.CreateNetwork(context.Background(), "network-a", json.RawMessage(`{"version":1,"id":"network-a","name":"Network A","cidr":"10.20.0.0/24"}`)); err != nil {
		t.Fatal(err)
	}
	store := &cliAuthAPIStore{
		ConfigStore: fileStore,
		tokenHash:   hashCLISecret(currentToken), previousTokenHash: hashCLISecret(previousToken),
		previousTokenExpiresAt: time.Now().Add(cliauth.CredentialRotationGrace),
	}
	store.credential.NetworkIDs = []string{"network-a"}
	handler := New(Options{Key: "admin-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	remoteAddr := "198.51.100.55:12345"
	for i := 0; i < cliCredentialLookupLimit; i++ {
		invalid := httptest.NewRequest(http.MethodGet, "/api/v1/networks/network-a/config", nil)
		invalid.RemoteAddr = remoteAddr
		invalid.Header.Set("Authorization", "Bearer pmcli_invalid_flood")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, invalid)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("invalid-token flood request %d status=%d", i+1, response.Code)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/network-a/config", nil)
	request.RemoteAddr = remoteAddr
	request.Header.Set("Authorization", "Bearer "+previousToken)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code == http.StatusUnauthorized || store.credentialAuthLookups == 0 {
		t.Fatalf("restored previous credential was rejected before the route: %d %s", response.Code, response.Body)
	}
}

func TestValidCredentialIsPromotedAfterAuthenticationWhenRestoreFails(t *testing.T) {
	validToken := "pmcli_promoted_after_auth"
	store := &cliAuthAPIStore{
		tokenHash:                   hashCLISecret(validToken),
		activeCredentialTokenHashes: []cliauth.CredentialTokenHash{{Hash: hashCLISecret(validToken)}},
		tokenHashRestoreErr:         errors.New("temporary database failure"),
	}
	store.credential.NetworkIDs = []string{"network-a"}
	api := &API{
		key: "admin-key", store: store,
		cliCredentialAuthKeys: make(map[string]cliExchangeWindow), cliKnownCredentialHashes: make(map[string]time.Time),
		cliCredentialLookupIPs: make(map[string]cliExchangeWindow),
	}
	api.restoreCLICredentialHashes(context.Background())
	request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/network-a/config", nil)
	request = withNetworkID(request, "network-a")
	request.RemoteAddr = "198.51.100.11:12345"
	request.Header.Set("Authorization", "Bearer "+validToken)
	if !api.validBearerTokenRequest(request) {
		t.Fatal("valid credential failed its initial lookup while restoration was unavailable")
	}
	address := rateLimitAddress(request.RemoteAddr)
	for i := 1; i < cliCredentialLookupLimit; i++ {
		if !api.allowCLIAttempt(api.cliCredentialLookupIPs, address, time.Now(), cliCredentialLookupLimit) {
			t.Fatalf("failed to exhaust lookup budget at attempt %d", i+1)
		}
	}
	if !api.validBearerTokenRequest(request) {
		t.Fatal("successfully authenticated credential was not promoted to its independent budget")
	}
}

func TestCredentialRestoreUsesRequestCancellation(t *testing.T) {
	store := &cliAuthAPIStore{restoreStarted: make(chan struct{})}
	api := &API{
		key: "admin-key", store: store,
		cliCredentialAuthKeys: make(map[string]cliExchangeWindow), cliKnownCredentialHashes: make(map[string]time.Time),
		cliCredentialLookupIPs: make(map[string]cliExchangeWindow),
	}
	address := rateLimitAddress("198.51.100.12:12345")
	for i := 0; i < cliCredentialLookupLimit; i++ {
		if !api.allowCLIAttempt(api.cliCredentialLookupIPs, address, time.Now(), cliCredentialLookupLimit) {
			t.Fatalf("failed to exhaust lookup budget at attempt %d", i+1)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/network-a/config", nil).WithContext(ctx)
	request = withNetworkID(request, "network-a")
	request.RemoteAddr = "198.51.100.12:12345"
	request.Header.Set("Authorization", "Bearer pmcli_unknown")
	finished := make(chan struct{})
	go func() {
		api.validBearerTokenRequest(request)
		close(finished)
	}()
	select {
	case <-store.restoreStarted:
		cancel()
	case <-time.After(time.Second):
		cancel()
		t.Fatal("credential hash restoration did not start")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("credential hash restoration continued after request cancellation")
	}
}

func TestEnrollmentTokenRegistrationRejectsCLIOnlyBearer(t *testing.T) {
	fileStore, err := configstore.Open(filepath.Join(t.TempDir(), "config.json"), 8)
	if err != nil {
		t.Fatal(err)
	}
	defer fileStore.Close()
	if err := fileStore.CreateNetwork(context.Background(), "net-a", json.RawMessage(`{"version":1,"id":"net-a","name":"Network A","cidr":"10.20.0.0/24"}`)); err != nil {
		t.Fatal(err)
	}
	store := &cliAuthAPIStore{ConfigStore: fileStore, tokenHash: hashCLISecret("pmcli_test")}
	store.credential = cliauth.Credential{NetworkIDs: []string{"net-a"}}
	handler := New(Options{Key: "admin-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	publicKey := make([]byte, 32)
	publicKey[0] = 1
	registration, _ := json.Marshal(nodeRegistration{
		Version: 1, PublicKey: base64.StdEncoding.EncodeToString(publicKey), ListenPort: 51820,
		PrimaryInterface: "eth0", LocalAddresses: []string{"10.20.0.10/24"}, AuthType: "enrollment_token",
	})
	request := httptest.NewRequest(http.MethodPut, "/api/v1/networks/net-a/nodes/node-a/registration", strings.NewReader(string(registration)))
	request.Header.Set("Authorization", "Bearer pmcli_test")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("CLI bearer with enrollment-token auth_type status = %d, want 403: %s", response.Code, response.Body)
	}
	if _, err := store.GetRegistration(context.Background(), "net-a", "node-a"); err == nil {
		t.Fatal("mismatched bearer registered a managed node")
	}
}

func TestManagementAdminsCanListAndRevokeAnyCLICredential(t *testing.T) {
	credential := cliauth.Credential{ID: "credential-other-user", Username: "removed-team-member", Name: "Workstation", NetworkIDs: []string{"network-a"}, CreatedAt: time.Now()}
	for _, test := range []struct {
		name string
		auth func(*testing.T, *http.Request)
	}{
		{
			name: "management API key",
			auth: func(_ *testing.T, request *http.Request) { request.Header.Set("Authorization", "Bearer admin-key") },
		},
		{
			name: "dashboard session",
			auth: func(t *testing.T, request *http.Request) {
				t.Helper()
				value, err := signPayload(strings.Repeat("s", 32), "peerimeter-session-v1", sessionClaims{Username: "current-admin", AuthMethod: "github", ExpiresAt: time.Now().Add(time.Hour).Unix()})
				if err != nil {
					t.Fatal(err)
				}
				request.AddCookie(&http.Cookie{Name: authCookieName, Value: value})
				request.Header.Set("Origin", "https://dashboard.example")
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &cliAuthAPIStore{credentials: []cliauth.Credential{credential}}
			handler := New(Options{Key: "admin-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
			if test.name == "dashboard session" {
				handler = NewWithAuth(Options{Key: "admin-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Auth: AuthOptions{PasswordLogin: false, SessionSecret: strings.Repeat("s", 32), DashboardURL: "https://dashboard.example"}})
			}
			list := httptest.NewRequest(http.MethodGet, "/api/v1/cli/credentials", nil)
			test.auth(t, list)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, list)
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), credential.ID) || !strings.Contains(response.Body.String(), credential.Username) {
				t.Fatalf("list credentials response = %d %s", response.Code, response.Body)
			}
			if store.lastListedUsername != "" {
				t.Fatalf("list username scope = %q, want global admin scope", store.lastListedUsername)
			}

			revoke := httptest.NewRequest(http.MethodDelete, "/api/v1/cli/credentials/"+credential.ID, nil)
			test.auth(t, revoke)
			response = httptest.NewRecorder()
			handler.ServeHTTP(response, revoke)
			if response.Code != http.StatusNoContent || store.revokedUsername != "" {
				t.Fatalf("revoke response = %d %s, username scope = %q", response.Code, response.Body, store.revokedUsername)
			}
		})
	}
}

func TestActiveCLICredentialCanRotateWithoutDashboardSession(t *testing.T) {
	oldToken := "pmcli_" + strings.Repeat("a", 64)
	newToken := "pmcli_" + strings.Repeat("b", 43)
	store := &cliAuthAPIStore{
		tokenHash:  hashCLISecret(oldToken),
		credential: cliauth.Credential{ID: "credential-a", NetworkIDs: []string{"network-a", "network-b"}},
	}
	handler := New(Options{Key: "admin-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	body, err := json.Marshal(map[string]any{"version": 1, "rotation_id": strings.Repeat("a", 24), "new_credential": newToken})
	if err != nil {
		t.Fatal(err)
	}
	newRequest := func() *http.Request {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/networks/network-a/cli/credentials/rotate", strings.NewReader(string(body)))
		request.Header.Set("Authorization", "Bearer "+oldToken)
		request.Header.Set("Content-Type", "application/json")
		return request
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, newRequest())
	if response.Code != http.StatusOK || store.tokenHash != hashCLISecret(newToken) || !containsNetwork(store.credential.NetworkIDs, "network-b") {
		t.Fatalf("credential rotation response = %d %s; token hash=%q", response.Code, response.Body, store.tokenHash)
	}
	if strings.Contains(response.Body.String(), newToken) {
		t.Fatal("rotation response returned the credential secret")
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, newRequest())
	if response.Code != http.StatusOK || store.tokenHash != hashCLISecret(newToken) {
		t.Fatalf("idempotent rotation retry response = %d %s", response.Code, response.Body)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, newRequest())
	if response.Code != http.StatusOK {
		t.Fatalf("exact rotation replay route response = %d %s", response.Code, response.Body)
	}
	differentBody, err := json.Marshal(map[string]any{"version": 1, "rotation_id": strings.Repeat("d", 24), "new_credential": "pmcli_" + strings.Repeat("c", 43)})
	if err != nil {
		t.Fatal(err)
	}
	body = differentBody
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, newRequest())
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("different rotation using previous credential response = %d %s", response.Code, response.Body)
	}
}

func TestCLIAuthorizationMalformedJSONWritesOneErrorDocument(t *testing.T) {
	handler := New(Options{Key: "admin-key", PublicURL: "https://service.example", Store: &cliAuthAPIStore{}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/cli/authorization", strings.NewReader("{"))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	decoder := json.NewDecoder(response.Body)
	var first map[string]any
	if err := decoder.Decode(&first); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if err := decoder.Decode(&map[string]any{}); err != io.EOF {
		t.Fatalf("second response decode error = %v, want EOF", err)
	}
}

func TestCLIClientAddressTrustsForwardedForOnlyFromConfiguredProxy(t *testing.T) {
	api := &API{trustedProxyCIDRs: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/cli/token", nil)
	request.RemoteAddr = "192.0.2.10:443"
	request.Header.Set("X-Forwarded-For", "198.51.100.12, 192.0.2.20")
	if got := api.clientAddress(request); got != "198.51.100.12" {
		t.Fatalf("trusted proxy client address = %q", got)
	}
	request.RemoteAddr = "203.0.113.5:443"
	if got := api.clientAddress(request); got != "203.0.113.5" {
		t.Fatalf("untrusted proxy client address = %q", got)
	}
}

func TestIPv4MappedTrustedProxyPrefixIsIgnored(t *testing.T) {
	for _, cidr := range []string{"::ffff:192.0.2.0/120", "::/80"} {
		api := &API{trustedProxyCIDRs: parseTrustedProxyCIDRs([]string{cidr})}
		if api.isTrustedProxy(netip.MustParseAddr("192.0.2.10")) {
			t.Errorf("prefix %q unexpectedly trusted an IPv4 proxy address", cidr)
		}
		if len(api.trustedProxyCIDRs) != 0 {
			t.Errorf("prefix %q retained trusted proxy ranges %v, want none", cidr, api.trustedProxyCIDRs)
		}
	}
}

func TestRateLimitAddressGroupsIPv6ByPrefixAndKeepsIPv4Exact(t *testing.T) {
	if got, want := rateLimitAddress("[2001:db8:abcd:1234::1]:8080"), "2001:db8:abcd:1234::/64"; got != want {
		t.Fatalf("IPv6 rate-limit key = %q, want %q", got, want)
	}
	if got, want := rateLimitAddress("[2001:db8:abcd:1234::ffff]:8080"), "2001:db8:abcd:1234::/64"; got != want {
		t.Fatalf("second IPv6 rate-limit key = %q, want %q", got, want)
	}
	if got, want := rateLimitAddress("203.0.113.7:8080"), "203.0.113.7"; got != want {
		t.Fatalf("IPv4 rate-limit key = %q, want %q", got, want)
	}
}

func TestCLIAuthorizationRateLimitUsesOverflowBucketAtCapacity(t *testing.T) {
	api := &API{cliExchangeIPs: make(map[string]cliExchangeWindow)}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	for i := 0; i < cliExchangeMaxIPEntries-1; i++ {
		address := netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}).String()
		if !api.allowCLIAuthAttempt(address, now) {
			t.Fatalf("attempt for %s unexpectedly rejected before capacity", address)
		}
	}
	for attempt := 0; attempt < cliExchangeAttemptLimit; attempt++ {
		if !api.allowCLIAuthAttempt("203.0.113.1", now) {
			t.Fatalf("overflow attempt %d was unexpectedly rejected", attempt+1)
		}
	}
	if api.allowCLIAuthAttempt("203.0.113.2", now) {
		t.Fatal("overflow bucket accepted attempt above the shared limit")
	}
	if len(api.cliExchangeIPs) != cliExchangeMaxIPEntries {
		t.Fatalf("rate-limit map size = %d, want at most %d", len(api.cliExchangeIPs), cliExchangeMaxIPEntries)
	}
	if !api.allowCLIAuthAttempt("198.51.0.1", now) {
		t.Fatal("known client was blocked by the overflow bucket")
	}
}

func TestConfiguredDashboardURLIsTrustedForCORS(t *testing.T) {
	handler := New(Options{
		Key: "admin-key", PublicURL: "https://service.example", Store: &cliAuthAPIStore{},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:   AuthOptions{DashboardURL: "https://dashboard.example"},
	})
	request := httptest.NewRequest(http.MethodOptions, "/api/v1/cli/authorization/example", nil)
	request.Header.Set("Origin", "https://dashboard.example")
	request.Header.Set("Access-Control-Request-Method", http.MethodGet)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Header().Get("Access-Control-Allow-Origin") != "https://dashboard.example" {
		t.Fatalf("dashboard preflight = %d, allow-origin %q", response.Code, response.Header().Get("Access-Control-Allow-Origin"))
	}
}

func jsonRequest(t *testing.T, method, path string, body any) *http.Request {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(method, path, strings.NewReader(string(encoded)))
	request.Header.Set("Content-Type", "application/json")
	return request
}

func serveJSON(t *testing.T, handler http.Handler, request *http.Request, status int) map[string]any {
	t.Helper()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != status {
		t.Fatalf("%s %s status = %d, want %d: %s", request.Method, request.URL, response.Code, status, response.Body)
	}
	var result map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return result
}

type cliAuthAPIStore struct {
	ConfigStore
	request                     cliauth.Request
	credential                  cliauth.Credential
	tokenHash                   string
	previousTokenHash           string
	rotationID                  string
	credentials                 []cliauth.Credential
	lastListedUsername          string
	revokedUsername             string
	credentialAuthLookups       int
	activeCredentialTokenHashes []cliauth.CredentialTokenHash
	previousTokenExpiresAt      time.Time
	tokenHashRestoreErr         error
	restoreStarted              chan struct{}
}

func (s *cliAuthAPIStore) ListNetworks(context.Context) (map[string]json.RawMessage, error) {
	return map[string]json.RawMessage{"network-a": json.RawMessage(`{"version":1,"id":"network-a","name":"Network A","cidr":"10.20.0.0/24"}`)}, nil
}

func (s *cliAuthAPIStore) CreateCLIAuthorization(_ context.Context, request cliauth.Request) error {
	s.request = request
	return nil
}

func (s *cliAuthAPIStore) GetCLIAuthorization(_ context.Context, id string) (cliauth.Request, error) {
	if s.request.ID != id {
		return cliauth.Request{}, errors.New("not found")
	}
	return s.request, nil
}

func (s *cliAuthAPIStore) ApproveCLIAuthorization(_ context.Context, id, username, name string, networkIDs []string, codeHash string, expiresAt time.Time) error {
	if s.request.ID != id || s.request.Status != "pending" {
		return errors.New("not pending")
	}
	s.request.Status, s.request.Username, s.request.DeviceName = "approved", username, name
	s.request.NetworkIDs, s.request.CodeHash, s.request.CodeExpiresAt = networkIDs, codeHash, expiresAt
	return nil
}

func (s *cliAuthAPIStore) DenyCLIAuthorization(_ context.Context, id string, _ time.Time) error {
	if s.request.ID != id || s.request.Status != "pending" {
		return errors.New("not pending")
	}
	s.request.Status = "denied"
	return nil
}

func (s *cliAuthAPIStore) ExchangeCLIAuthCode(_ context.Context, codeHash, challenge, callback, credentialID, tokenHash string, now time.Time) (cliauth.Credential, error) {
	if s.request.CodeHash != codeHash || s.request.CodeChallenge != challenge || s.request.CallbackURI != callback || now.After(s.request.CodeExpiresAt) || s.request.Status != "approved" {
		return cliauth.Credential{}, cliauth.ErrNotFound
	}
	s.request.Status = "consumed"
	s.tokenHash = tokenHash
	s.previousTokenHash = ""
	s.rotationID = ""
	s.credential = cliauth.Credential{ID: credentialID, Username: s.request.Username, Name: s.request.DeviceName, NetworkIDs: s.request.NetworkIDs, CreatedAt: now}
	return s.credential, nil
}

func (s *cliAuthAPIStore) RotateCLICredential(_ context.Context, currentHash, replacementHash, rotationID, networkID string, now time.Time) (cliauth.Credential, error) {
	if !containsNetwork(s.credential.NetworkIDs, networkID) {
		return cliauth.Credential{}, cliauth.ErrNotFound
	}
	if currentHash != s.tokenHash && currentHash != s.previousTokenHash {
		return cliauth.Credential{}, cliauth.ErrNotFound
	}
	if s.tokenHash == replacementHash && s.rotationID == rotationID && s.previousTokenHash == currentHash {
		return s.credential, nil
	}
	if s.tokenHash != currentHash {
		return cliauth.Credential{}, cliauth.ErrNotFound
	}
	if s.tokenHash != currentHash {
		return cliauth.Credential{}, cliauth.ErrNotFound
	}
	s.previousTokenHash, s.tokenHash, s.rotationID = currentHash, replacementHash, rotationID
	s.previousTokenExpiresAt = now.Add(cliauth.CredentialRotationGrace)
	result := s.credential
	result.PreviousTokenExpiresAt = s.previousTokenExpiresAt
	return result, nil
}

func (s *cliAuthAPIStore) ListCLICredentials(_ context.Context, username string) ([]cliauth.Credential, error) {
	s.lastListedUsername = username
	var result []cliauth.Credential
	for _, credential := range s.credentials {
		if username == "" || credential.Username == username {
			result = append(result, credential)
		}
	}
	return result, nil
}

func (s *cliAuthAPIStore) RevokeCLICredential(_ context.Context, id, username string, _ time.Time) error {
	s.revokedUsername = username
	for _, credential := range s.credentials {
		if credential.ID == id && (username == "" || credential.Username == username) {
			return nil
		}
	}
	return cliauth.ErrNotFound
}

func (s *cliAuthAPIStore) AuthenticateCLICredential(_ context.Context, tokenHash, networkID string, now time.Time) (bool, error) {
	s.credentialAuthLookups++
	previousValid := tokenHash == s.previousTokenHash && now.Before(s.previousTokenExpiresAt)
	return (tokenHash == s.tokenHash || previousValid) && containsNetwork(s.credential.NetworkIDs, networkID), nil
}

func (s *cliAuthAPIStore) ActiveCLICredentialTokenHashes(ctx context.Context, _ int) ([]cliauth.CredentialTokenHash, error) {
	if s.restoreStarted != nil {
		close(s.restoreStarted)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if s.tokenHashRestoreErr != nil || len(s.activeCredentialTokenHashes) > 0 {
		return s.activeCredentialTokenHashes, s.tokenHashRestoreErr
	}
	hashes := []cliauth.CredentialTokenHash{{Hash: s.tokenHash}}
	if s.previousTokenHash != "" && time.Now().Before(s.previousTokenExpiresAt) {
		hashes = append(hashes, cliauth.CredentialTokenHash{Hash: s.previousTokenHash, ExpiresAt: s.previousTokenExpiresAt})
	}
	return hashes, nil
}

func containsNetwork(networks []string, target string) bool {
	for _, network := range networks {
		if network == target {
			return true
		}
	}
	return false
}

func TestCLIQRCodeAuthorizationApprovalAndPKCEExchange(t *testing.T) {
	verifier := strings.Repeat("v", 43)
	challengeBytes := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes[:])
	fileStore, err := configstore.Open(filepath.Join(t.TempDir(), "config.json"), 8)
	if err != nil {
		t.Fatal(err)
	}
	defer fileStore.Close()
	if err := fileStore.CreateNetwork(context.Background(), "network-a", json.RawMessage(`{"version":1,"id":"network-a","name":"Network A","cidr":"10.20.0.0/24"}`)); err != nil {
		t.Fatal(err)
	}
	store := &cliAuthAPIStore{ConfigStore: fileStore}
	handler := New(Options{Key: "admin-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})

	create := jsonRequest(t, http.MethodPost, "/api/v1/cli/authorization", map[string]string{
		"device_id":      strings.Repeat("d", 43),
		"state":          strings.Repeat("s", 43),
		"code_challenge": challenge,
		"device_name":    "Headless Server",
		"auth_mode":      cliAuthModeQRCode,
	})
	created := serveJSON(t, handler, create, http.StatusCreated)
	requestID := created["request_id"].(string)
	if !strings.Contains(created["authorization_url"].(string), "cli_request="+requestID) {
		t.Fatalf("authorization URL does not carry the request ID: %#v", created)
	}

	get := httptest.NewRequest(http.MethodGet, "/api/v1/cli/authorization/"+requestID, nil)
	get.Header.Set("Authorization", "Bearer admin-key")
	got := serveJSON(t, handler, get, http.StatusOK)
	if got["status"] != "pending" || got["auth_mode"] != cliAuthModeQRCode {
		t.Fatalf("pending QR authorization response = %#v", got)
	}

	approve := jsonRequest(t, http.MethodPost, "/api/v1/cli/authorization/"+requestID+"/approve", map[string]any{
		"device_name": "Headless Server", "network_ids": []string{"network-a"},
	})
	approve.Header.Set("Authorization", "Bearer admin-key")
	approved := serveJSON(t, handler, approve, http.StatusOK)
	code, ok := approved["code"].(string)
	if !ok || !cliQRCodePattern.MatchString(code) {
		t.Fatalf("approval code = %#v, want 8 digits", approved["code"])
	}
	if approved["auth_mode"] != cliAuthModeQRCode {
		t.Fatalf("approval auth_mode = %#v, want %q", approved["auth_mode"], cliAuthModeQRCode)
	}
	if _, hasCallback := approved["callback_url"]; hasCallback {
		t.Fatalf("QR approval should not return callback_url: %#v", approved)
	}

	// Wrong request_id is rejected.
	badExchange := jsonRequest(t, http.MethodPost, "/api/v1/cli/token", map[string]string{
		"request_id":    strings.Repeat("x", 43),
		"code":          code,
		"redirect_uri":  cliQRCodeCallbackURI,
		"code_verifier": verifier,
	})
	badResp := httptest.NewRecorder()
	handler.ServeHTTP(badResp, badExchange)
	if badResp.Code != http.StatusUnauthorized {
		t.Fatalf("wrong request_id exchange status = %d, want 401", badResp.Code)
	}

	// Formatted code with space is accepted.
	formattedCode := code[:4] + " " + code[4:]
	exchange := jsonRequest(t, http.MethodPost, "/api/v1/cli/token", map[string]string{
		"request_id":    requestID,
		"code":          formattedCode,
		"redirect_uri":  cliQRCodeCallbackURI,
		"code_verifier": verifier,
	})
	issued := serveJSON(t, handler, exchange, http.StatusOK)
	credential, credOK := issued["credential"].(string)
	credentialID, idOK := issued["credential_id"].(string)
	if !credOK || credential == "" || !idOK || credentialID == "" {
		t.Fatalf("QR credential exchange response = %#v", issued)
	}
}

func TestCLIQRCodeAuthorizationDenyAndValidation(t *testing.T) {
	verifier := strings.Repeat("v", 43)
	challengeBytes := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes[:])
	store := &cliAuthAPIStore{}
	handler := New(Options{Key: "admin-key", PublicURL: "https://service.example", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})

	invalidMode := jsonRequest(t, http.MethodPost, "/api/v1/cli/authorization", map[string]string{
		"device_id":      strings.Repeat("d", 43),
		"state":          strings.Repeat("s", 43),
		"code_challenge": challenge,
		"auth_mode":      "invalid",
	})
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, invalidMode)
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("invalid auth_mode status = %d, want 400", resp.Code)
	}

	create := jsonRequest(t, http.MethodPost, "/api/v1/cli/authorization", map[string]string{
		"device_id":      strings.Repeat("d", 43),
		"state":          strings.Repeat("s", 43),
		"code_challenge": challenge,
		"auth_mode":      cliAuthModeQRCode,
	})
	created := serveJSON(t, handler, create, http.StatusCreated)
	requestID := created["request_id"].(string)

	deny := httptest.NewRequest(http.MethodPost, "/api/v1/cli/authorization/"+requestID+"/deny", nil)
	deny.Header.Set("Authorization", "Bearer admin-key")
	denied := serveJSON(t, handler, deny, http.StatusOK)
	if denied["status"] != "denied" || denied["auth_mode"] != cliAuthModeQRCode {
		t.Fatalf("QR deny response = %#v", denied)
	}
}
