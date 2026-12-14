package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/peerimeter/peerimeter-service/internal/agentupdate"
	"github.com/peerimeter/peerimeter-service/internal/cliauth"
	corsorigin "github.com/peerimeter/peerimeter-service/internal/origin"
)

const maxConfigSize = 1 << 20

const configVersion = 1

var serviceVersion = "dev"

var errInvalidConfig = errors.New("configuration must be a JSON object with version 1")

type ConfigStore interface {
	GetNetwork(context.Context, string) (json.RawMessage, error)
	GetNetworkMetadata(context.Context, string) (json.RawMessage, error)
	GetNode(context.Context, string, string) (json.RawMessage, error)
	GetRegistration(context.Context, string, string) (json.RawMessage, error)
	ListRegisteredNodes(context.Context, string) (map[string]json.RawMessage, error)
	ListNodeNames(context.Context, string) (map[string]string, error)
	ListNetworks(context.Context) (map[string]json.RawMessage, error)
	CreateNetwork(ctx context.Context, id string, value json.RawMessage) error
	RegisterNode(ctx context.Context, networkID, nodeID string, value json.RawMessage) (json.RawMessage, error)
	DeleteNode(context.Context, string, string) error
	DeleteNodeIfRevocationKey(context.Context, string, string, string) error
	PutNetwork(ctx context.Context, id string, value json.RawMessage) error
	PutNode(ctx context.Context, networkID, nodeID string, value json.RawMessage) error
	PatchNode(ctx context.Context, networkID, nodeID string, address *netip.Addr, mtu, keepAlive *int) error
}

type API struct {
	key                      string
	publicURL                string
	dashboardURL             string
	requireHTTPS             bool
	store                    ConfigStore
	releaseCatalog           *releaseCatalogCache
	logger                   *slog.Logger
	allowedOrigins           map[string]bool
	auth                     *GitHubAuth
	passwordLogin            bool
	sessionSecret            string
	cliExchangeMu            sync.Mutex
	cliExchangeIPs           map[string]cliExchangeWindow
	cliCredentialAuthKeys    map[string]cliExchangeWindow
	cliKnownCredentialHashes map[string]time.Time
	cliCredentialLookupIPs   map[string]cliExchangeWindow
	cliCredentialRestoreAt   time.Time
	cliCredentialHashesReady bool
	trustedProxyCIDRs        []netip.Prefix
}

// CLIAuthStore persists one-time CLI authorizations and revocable credentials.
type CLIAuthStore interface {
	CreateCLIAuthorization(context.Context, cliauth.Request) error
	GetCLIAuthorization(context.Context, string) (cliauth.Request, error)
	ApproveCLIAuthorization(context.Context, string, string, string, []string, string, time.Time) error
	DenyCLIAuthorization(context.Context, string, time.Time) error
	ExchangeCLIAuthCode(context.Context, string, string, string, string, string, time.Time) (cliauth.Credential, error)
	RotateCLICredential(context.Context, string, string, string, string, time.Time) (cliauth.Credential, error)
	ListCLICredentials(context.Context, string) ([]cliauth.Credential, error)
	RevokeCLICredential(context.Context, string, string, time.Time) error
	AuthenticateCLICredential(context.Context, string, string, time.Time) (bool, error)
}

type CLIIdentityStore interface {
	ResolveCLICredential(context.Context, string, string, time.Time) (string, bool, error)
	HasActiveCLIDeviceCredential(context.Context, string, string) (bool, error)
}

type CLICredentialHashStore interface {
	ActiveCLICredentialTokenHashes(context.Context, int) ([]cliauth.CredentialTokenHash, error)
}

type CLICredentialRevocationHashStore interface {
	CLICredentialTokenHash(context.Context, string) (string, error)
}

type CLIPeerEligibilityStore interface {
	ActiveCLIDeviceIDs(context.Context, string) (map[string]bool, error)
}

type MaintenanceBastionStore interface {
	PatchNodeMaintenanceBastion(ctx context.Context, networkID, nodeID string, bastion bool) error
}

type MaintenanceDesiredStateStore interface {
	PatchNodeMaintenanceDesiredState(ctx context.Context, networkID, nodeID, desiredState string) error
}

type AgentUpdateStore interface {
	CreateAgentUpdateJobs(context.Context, []agentupdate.Job) error
	ListAgentUpdateJobs(context.Context, string, int) ([]agentupdate.Job, error)
	GetAgentUpdateJob(context.Context, string, string) (agentupdate.Job, error)
	ClaimAgentUpdateJob(context.Context, string, string, time.Time) (agentupdate.Job, error)
	UpdateAgentUpdateJob(context.Context, string, string, string, int, string, string, string, time.Time) (agentupdate.Job, error)
	RetryAgentUpdateJob(context.Context, string, string, string, time.Time, time.Time) (agentupdate.Job, error)
	ConsumeAgentUpdateProofNonce(context.Context, string, string, string, time.Time) (bool, error)
}

type AgentUpdateMaintenanceStore interface {
	UpdateAgentUpdateJobWithHandshakes(context.Context, string, string, string, int, string, string, string, *time.Time, *time.Time, time.Time) (agentupdate.Job, error)
	ReleaseAgentUpdateMaintenance(context.Context, string, string, string, time.Time) (agentupdate.Job, error)
}

type AuthOptions struct {
	PasswordLogin bool
	SessionSecret string
	DashboardURL  string
	GitHub        GitHubConfig
	GitHubAuth    *GitHubAuth
}

type Options struct {
	Key                string
	PublicURL          string
	Store              ConfigStore
	Logger             *slog.Logger
	RequireHTTPS       bool
	Auth               AuthOptions
	CORSAllowedOrigins []string
	TrustedProxyCIDRs  []string
}

func New(options Options) http.Handler {
	options.Auth.PasswordLogin = true
	return NewWithAuth(options)
}

func NewWithAuth(options Options) http.Handler {
	key, publicURL, store, logger, requireHTTPS, authOptions := options.Key, options.PublicURL, options.Store, options.Logger, options.RequireHTTPS, options.Auth
	sessionSecret := authOptions.SessionSecret
	if sessionSecret == "" {
		sessionSecret = authOptions.GitHub.SessionSecret
	}
	if sessionSecret == "" {
		sessionSecret = deriveSessionSecret(key)
	}
	dashboardURL := strings.TrimSpace(authOptions.DashboardURL)
	if dashboardURL == "" {
		dashboardURL = authOptions.GitHub.DashboardURL
	}
	if dashboardURL == "" {
		dashboardURL = strings.TrimRight(publicURL, "/")
	}
	a := &API{key: key, publicURL: strings.TrimRight(publicURL, "/"), dashboardURL: strings.TrimRight(dashboardURL, "/"), requireHTTPS: requireHTTPS, store: store, logger: logger, releaseCatalog: newReleaseCatalogCache(), allowedOrigins: make(map[string]bool), passwordLogin: authOptions.PasswordLogin, sessionSecret: sessionSecret, cliExchangeIPs: make(map[string]cliExchangeWindow), cliCredentialAuthKeys: make(map[string]cliExchangeWindow), cliKnownCredentialHashes: make(map[string]time.Time), cliCredentialLookupIPs: make(map[string]cliExchangeWindow), trustedProxyCIDRs: parseTrustedProxyCIDRs(options.TrustedProxyCIDRs)}
	a.restoreCLICredentialHashes(context.Background())
	if authOptions.GitHub.Enabled() {
		a.auth = authOptions.GitHubAuth
		if a.auth == nil {
			a.auth = NewGitHubAuth(authOptions.GitHub)
		}
		if a.dashboardURL != "" {
			a.auth.config.DashboardURL = a.dashboardURL
		}
	}
	for _, raw := range options.CORSAllowedOrigins {
		if normalized, err := corsorigin.Normalize(raw); err == nil {
			a.allowedOrigins[normalized] = true
		}
	}
	if normalized, err := corsorigin.Normalize(a.dashboardURL); err == nil {
		a.allowedOrigins[normalized] = true
	}
	r := chi.NewRouter()
	r.Use(a.cors)
	r.Use(a.logClientErrors)
	r.Get("/healthz", a.liveness)
	r.Get("/health", a.readiness)
	r.Get("/api/v1/auth/config", a.getAuthConfig)
	r.Post("/api/v1/auth/login", a.authAPIKeyLogin)
	r.Get("/api/v1/auth/session", a.getAuthSession)
	r.Get("/auth/github/login", a.authGitHubLogin)
	r.Get("/auth/github/callback", a.authGitHubCallback)
	r.Post("/api/v1/cli/authorization", a.createCLIAuthorization)
	r.Post("/api/v1/cli/token", a.exchangeCLIAuthCode)
	r.Post("/api/v1/auth/logout", a.authLogout)
	r.Group(func(r chi.Router) {
		r.Use(a.authenticate)
		r.Get("/api/v1/version", a.getVersion)
		r.With(a.authenticateManagement).Get("/api/v1/agent-updates/releases", a.listAgentUpdateReleases)
		r.With(a.authenticateManagement).Post("/api/v1/networks/{networkID}/agent-updates", a.createAgentUpdateJobs)
		r.With(a.authenticateManagement).Get("/api/v1/networks/{networkID}/agent-updates", a.listAgentUpdateJobs)
		r.With(a.authenticateManagement).Post("/api/v1/networks/{networkID}/agent-updates/{jobID}/retry", a.retryAgentUpdateJob)
		r.With(a.authenticateManagement).Post("/api/v1/networks/{networkID}/agent-updates/{jobID}/release-maintenance", a.releaseAgentUpdateMaintenance)
		r.With(a.authenticateManagement).Get("/api/v1/join-bundle", a.joinBundle)
		r.Get("/api/v1/networks", a.listNetworks)
		r.Post("/api/v1/networks", a.createNetwork)
		r.Get("/api/v1/networks/{networkID}", a.getNetworkMetadata)
		r.Get("/api/v1/networks/{networkID}/config", a.getNetwork)
		r.Get("/api/v1/networks/{networkID}/peers", a.listAllPeers)
		r.With(a.authenticateManagement).Put("/api/v1/networks/{networkID}/config", a.putNetwork)
		r.Get("/api/v1/networks/{networkID}/nodes/{nodeID}/config", a.getNode)
		r.Get("/api/v1/networks/{networkID}/nodes/{nodeID}/registration", a.getNodeRegistration)
		r.Get("/api/v1/networks/{networkID}/nodes/{nodeID}/peers", a.listPeers)
		r.Get("/api/v1/networks/{networkID}/nodes/{nodeID}/maintenance-config", a.getMaintenanceConfig)
		r.Get("/api/v1/networks/{networkID}/nodes/{nodeID}/endpoint-recovery", a.endpointRecovery)
		r.Put("/api/v1/networks/{networkID}/nodes/{nodeID}/peer-health", a.putPeerHealth)
		r.With(a.authenticateManagement).Get("/api/v1/networks/{networkID}/peer-health", a.listPeerHealth)
		r.Put("/api/v1/networks/{networkID}/nodes/{nodeID}/audit-events", a.putAuditEvents)
		r.With(a.authenticateManagement).Get("/api/v1/networks/{networkID}/audit-events", a.getAuditEvents)
		r.With(a.authenticateManagement).Get("/api/v1/cli/authorization/{requestID}", a.getCLIAuthorization)
		r.With(a.authenticateManagement).Post("/api/v1/cli/authorization/{requestID}/approve", a.approveCLIAuthorization)
		r.With(a.authenticateManagement).Post("/api/v1/cli/authorization/{requestID}/deny", a.denyCLIAuthorization)
		r.With(a.authenticateManagement).Get("/api/v1/cli/credentials", a.listCLICredentials)
		r.With(a.authenticateManagement).Delete("/api/v1/cli/credentials/{credentialID}", a.revokeCLICredential)
		r.Put("/api/v1/networks/{networkID}/nodes/{nodeID}/registration", a.registerNode)
		r.Post("/api/v1/networks/{networkID}/nodes/{nodeID}/agent-updates/claim", a.claimAgentUpdateJob)
		r.Put("/api/v1/networks/{networkID}/nodes/{nodeID}/agent-updates/{jobID}/status", a.reportAgentUpdateJob)
		r.Delete("/api/v1/networks/{networkID}/nodes/{nodeID}/registration", a.unregisterNode)
		r.Put("/api/v1/networks/{networkID}/nodes/{nodeID}/config", a.putNode)
		r.With(a.authenticateManagement).Patch("/api/v1/networks/{networkID}/nodes/{nodeID}", a.patchNode)
		r.With(a.authenticateManagement).Post("/api/v1/networks/{networkID}/nodes/{nodeID}/maintenance/start", a.startNodeMaintenance)
		r.With(a.authenticateManagement).Post("/api/v1/networks/{networkID}/nodes/{nodeID}/maintenance/stop", a.stopNodeMaintenance)
		r.With(a.authenticateManagement).Delete("/api/v1/networks/{networkID}/nodes/{nodeID}", a.deleteNode)
	})
	r.Post("/api/v1/networks/{networkID}/cli/credentials/rotate", a.rotateCLICredential)
	return r
}

func parseTrustedProxyCIDRs(rawCIDRs []string) []netip.Prefix {
	trusted := make([]netip.Prefix, 0, len(rawCIDRs))
	for _, raw := range rawCIDRs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || isIPv4MappedProxyPrefix(prefix) {
			continue
		}
		trusted = append(trusted, prefix.Masked())
	}
	return trusted
}

func isIPv4MappedProxyPrefix(prefix netip.Prefix) bool {
	if prefix.Addr().Is4In6() {
		return true
	}
	mappedStart := netip.MustParseAddr("::ffff:0:0")
	return prefix.Bits() < 96 && prefix.Contains(mappedStart)
}

func (a *API) getAuthConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"password_login_enabled": a.passwordLogin, "github_sso_enabled": a.auth != nil})
}

func (a *API) authAPIKeyLogin(w http.ResponseWriter, r *http.Request) {
	if !a.passwordLogin {
		writeError(w, http.StatusForbidden, "password login is disabled")
		return
	}
	if !isJSONRequest(r) {
		writeError(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && !a.validSessionRequestOrigin(r) {
		writeError(w, http.StatusForbidden, "untrusted origin")
		return
	}
	var request struct {
		APIKey string `json:"api_key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&request); err != nil || !constantTimeEqual(request.APIKey, a.key) {
		writeError(w, http.StatusUnauthorized, "invalid API key")
		return
	}
	claims := sessionClaims{Username: "superadmin", AuthMethod: "api_key", ExpiresAt: time.Now().Add(authSessionLifetime).Unix()}
	if err := a.setSessionCookie(w, claims); err != nil {
		a.logger.ErrorContext(r.Context(), "create API key session", "error", err)
		writeError(w, http.StatusInternalServerError, "could not create session")
		return
	}
	writeJSON(w, http.StatusOK, claims)
}

func isJSONRequest(r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mediaType == "application/json"
}

func (a *API) getAuthSession(w http.ResponseWriter, r *http.Request) {
	claims, ok := a.sessionClaims(r)
	if ok {
		writeJSON(w, http.StatusOK, claims)
		return
	}
	if a.validBearerTokenRequest(r) && a.passwordLogin {
		writeJSON(w, http.StatusOK, sessionClaims{Username: "superadmin", AuthMethod: "api_key"})
		return
	}
	writeError(w, http.StatusUnauthorized, "unauthorized")
}

func (a *API) getVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		Version string `json:"version"`
	}{Version: serviceVersion})
}

func (a *API) liveness(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{\"success\":true}\n"))
}

func (a *API) readiness(w http.ResponseWriter, r *http.Request) {
	if checker, ok := a.store.(interface{ Ping(context.Context) error }); ok {
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if err := checker.Ping(ctx); err != nil {
			a.logger.ErrorContext(ctx, "PostgreSQL health check failed", "error", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"success": false,
				"error":   "database unavailable",
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
	}{Error: message})
}

func writeErrorCode(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}{Error: message, Code: code})
}

type validationIssue struct {
	code  string
	field string
}

func writeValidationError(w http.ResponseWriter, status int, message string, issue validationIssue) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
		Code  string `json:"code"`
		Field string `json:"field,omitempty"`
	}{Error: message, Code: issue.code, Field: issue.field})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
