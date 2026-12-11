package api

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/peerimeter/peerimeter-service/internal/configstore"
	"github.com/peerimeter/peerimeter-service/internal/endpointaudit"
	"github.com/peerimeter/peerimeter-service/internal/networking"
	"github.com/peerimeter/peerimeter-service/internal/noderegistration"
)

var safeRuntimeIdentifier = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)

func (a *API) registerNode(w http.ResponseWriter, r *http.Request) {
	networkID, nodeID := chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID")
	if !networking.ValidID(networkID) {
		writeValidationError(w, http.StatusBadRequest, "networkID and nodeID are invalid", validationIssue{code: "invalid_network_id", field: "network_id"})
		return
	}
	if !networking.ValidID(nodeID) {
		writeValidationError(w, http.StatusBadRequest, "networkID and nodeID are invalid", validationIssue{code: "invalid_node_id", field: "node_id"})
		return
	}
	ctx := auditRequestContext(r)
	rejection := "invalid_registration"
	defer func() {
		if rejection == "" {
			return
		}
		now := time.Now().UTC()
		a.recordAudit(ctx, networkID, endpointaudit.Event{
			Version: 1, EventID: endpointaudit.StableID("registration-rejected", nodeID, now.Format(time.RFC3339Nano)),
			Kind: "registration_rejected", Origin: "service", NetworkID: networkID, NodeID: nodeID, OccurredAt: now,
			SyncID: endpointaudit.SyncID(ctx), Result: rejection,
		})
	}()
	var registration nodeRegistration
	if !a.decodeJSONWithValidationError(w, r, &registration, "node registration is invalid") {
		return
	}
	if issue := registrationValidationIssue(registration); issue.code != "" {
		writeValidationError(w, http.StatusBadRequest, "node registration is invalid", issue)
		return
	}
	if registration.AuthType == "enrollment_token" {
		provided, hasToken := bearerToken(r)
		if !hasToken || !constantTimeEqual(provided, networkToken(a.key, networkID)) {
			writeError(w, http.StatusForbidden, "enrollment token does not match the declared managed identity")
			return
		}
	}
	if registration.CLIDeviceID != "" {
		identityStore, ok := a.store.(CLIIdentityStore)
		provided, hasToken := bearerToken(r)
		if !ok || !hasToken || !strings.HasPrefix(provided, cliCredentialPrefix) {
			writeError(w, http.StatusForbidden, "managed device identity requires an active CLI credential")
			return
		}
		deviceID, valid, err := identityStore.ResolveCLICredential(r.Context(), hashCLISecret(provided), networkID, time.Now())
		if err != nil {
			a.logger.ErrorContext(r.Context(), "resolve managed device identity", "error", err)
			writeError(w, http.StatusServiceUnavailable, "managed device identity could not be verified")
			return
		}
		if !valid || deviceID != registration.CLIDeviceID {
			writeError(w, http.StatusForbidden, "managed device identity does not match the active CLI credential")
			return
		}
	}
	if registration.PublicEndpoint != "" {
		endpoint, err := netip.ParseAddrPort(registration.PublicEndpoint)
		if err != nil {
			writeValidationError(w, http.StatusBadRequest, "node registration is invalid", validationIssue{code: "invalid_public_endpoint", field: "public_endpoint"})
			return
		}
		registration.PublicEndpoint = endpoint.String()
	}
	if candidate := registration.EndpointCandidate; candidate != nil {
		if _, ok := a.store.(peerHealthStore); !ok {
			writeError(w, http.StatusServiceUnavailable, "endpoint recovery requires PostgreSQL")
			return
		}
		endpoint, err := netip.ParseAddrPort(candidate.Endpoint)
		now := time.Now()
		if err != nil || !validPublicEndpoint(candidate.Endpoint) || !endpoint.Addr().IsGlobalUnicast() || !noderegistration.ValidCandidateSource(candidate.Source) ||
			candidate.ObservedAt.Before(now.Add(-24*time.Hour)) || candidate.ObservedAt.After(now.Add(5*time.Minute)) {
			writeValidationError(w, http.StatusBadRequest, "endpoint candidate is invalid", validationIssue{code: "invalid_endpoint_candidate", field: "endpoint_candidate"})
			return
		}
		candidate.Endpoint = endpoint.String()
		if candidate.WireGuardEndpoint != "" {
			target, err := netip.ParseAddrPort(candidate.WireGuardEndpoint)
			if err != nil || target.Addr() != endpoint.Addr() || target.Port() == 0 {
				writeValidationError(w, http.StatusBadRequest, "WireGuard candidate must use the observed address", validationIssue{code: "invalid_wireguard_endpoint", field: "endpoint_candidate.wireguard_endpoint"})
				return
			}
			candidate.WireGuardEndpoint = target.String()
		}
	}
	canonical, _ := json.Marshal(registration)
	if withMaint, maintErr := a.assignMaintenanceAddressIfNeeded(ctx, networkID, nodeID, canonical); maintErr == nil {
		canonical = withMaint
	} else if !errors.Is(maintErr, configstore.ErrNotFound) {
		a.logger.ErrorContext(ctx, "assign maintenance address", "network_id", networkID, "node_id", nodeID, "error", maintErr)
		writeError(w, http.StatusServiceUnavailable, "could not assign maintenance tunnel address")
		return
	}
	value, err := a.store.RegisterNode(ctx, networkID, nodeID, canonical)
	if err != nil {
		switch {
		case errors.Is(err, configstore.ErrNotFound):
			rejection = ""
			writeError(w, http.StatusNotFound, "network not found")
		case errors.Is(err, noderegistration.ErrInvalidRegistration):
			writeValidationError(w, http.StatusBadRequest, "node registration is invalid", validationIssue{code: "invalid_registration"})
		case errors.Is(err, configstore.ErrNodeConflict):
			writeError(w, http.StatusConflict, "node ID is registered with another public key")
		case errors.Is(err, configstore.ErrRevocationKeyConflict):
			writeErrorCode(w, http.StatusConflict, "revocation_key_conflict", "node revocation key cannot be changed; remove and rejoin this node to rotate it")
		case errors.Is(err, configstore.ErrDuplicateKey):
			writeError(w, http.StatusConflict, "public key is already registered in this network")
		case errors.Is(err, configstore.ErrDuplicateEndpoint):
			rejection = "endpoint_conflict"
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": "public endpoint is already registered in this network",
				"code":  "public_endpoint_conflict",
			})
		case errors.Is(err, configstore.ErrNoAddress):
			writeError(w, http.StatusConflict, "network has no available node addresses")
		default:
			rejection = "registration_failed"
			a.logger.Error("register node", "error", err)
			writeError(w, http.StatusInternalServerError, "could not register node")
		}
		return
	}
	rejection = ""
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(value)
}

func validRegistration(registration nodeRegistration) bool {
	return registrationValidationIssue(registration).code == ""
}

func registrationValidationIssue(registration nodeRegistration) validationIssue {
	if registration.Version != 1 {
		return validationIssue{code: "unsupported_version", field: "version"}
	}
	if !validAgentCLIVersion(registration.AgentCLIVersion) {
		return validationIssue{code: "invalid_agent_cli_version", field: "agent_cli_version"}
	}
	if !validWireGuardKey(registration.PublicKey) {
		return validationIssue{code: "invalid_public_key", field: "public_key"}
	}
	if registration.RevocationKey != "" {
		key, err := base64.StdEncoding.Strict().DecodeString(registration.RevocationKey)
		if err != nil || len(key) != ed25519.PublicKeySize || allZero(key) || base64.StdEncoding.EncodeToString(key) != registration.RevocationKey {
			return validationIssue{code: "invalid_revocation_key", field: "revocation_key"}
		}
	}
	if !validListenPort(registration.ListenPort) {
		return validationIssue{code: "invalid_listen_port", field: "listen_port"}
	}
	if !validPrimaryInterface(registration.PrimaryInterface) {
		return validationIssue{code: "invalid_primary_interface", field: "primary_interface"}
	}
	if strings.ContainsRune(registration.InterfaceName, '\x00') {
		return validationIssue{code: "invalid_interface_name", field: "interface_name"}
	}
	if strings.ContainsRune(registration.MaintenanceInterfaceName, '\x00') {
		return validationIssue{code: "invalid_maintenance_interface_name", field: "maintenance_interface_name"}
	}
	if registration.MaintenanceEndpoint != "" {
		if ap, err := netip.ParseAddrPort(registration.MaintenanceEndpoint); err != nil || ap.Port() == 0 {
			return validationIssue{code: "invalid_maintenance_endpoint", field: "maintenance_endpoint"}
		}
	}
	if !validLocalPrefixes(registration.LocalAddresses) {
		return validationIssue{code: "invalid_local_addresses", field: "local_addresses"}
	}
	if !validPublicEndpoint(registration.PublicEndpoint) {
		return validationIssue{code: "invalid_public_endpoint", field: "public_endpoint"}
	}
	if len(registration.OS) > 32 || strings.ContainsAny(registration.OS, "\r\n\x00") {
		return validationIssue{code: "invalid_os", field: "os"}
	}
	if registration.Arch != "" && !safeRuntimeIdentifier.MatchString(registration.Arch) {
		return validationIssue{code: "invalid_arch", field: "arch"}
	}
	if !validOptionalRuntimeLabel(registration.WireGuardEngine) || !validOptionalRuntimeLabel(registration.WireGuardBackend) ||
		!validOptionalRuntimeLabel(registration.STUNSocket) || !validOptionalRuntimeVersion(registration.TermuxAppVersion) {
		return validationIssue{code: "invalid_runtime_metadata", field: "runtime_metadata"}
	}
	if registration.CLIDeviceID != "" && !validCLIDeviceID(registration.CLIDeviceID) {
		return validationIssue{code: "invalid_cli_device_id", field: "cli_device_id"}
	}
	if registration.AuthType != "" && registration.AuthType != "enrollment_token" && registration.AuthType != "cli_credential" {
		return validationIssue{code: "invalid_auth_type", field: "auth_type"}
	}
	if (registration.AuthType == "cli_credential" && registration.CLIDeviceID == "") ||
		(registration.AuthType != "cli_credential" && registration.CLIDeviceID != "") {
		return validationIssue{code: "invalid_managed_identity", field: "cli_device_id"}
	}
	if registration.MTU != 0 && (registration.MTU < 576 || registration.MTU > 65535) {
		return validationIssue{code: "invalid_mtu", field: "mtu"}
	}
	if registration.KeepAlive != nil && (*registration.KeepAlive < 0 || *registration.KeepAlive > 65535) {
		return validationIssue{code: "invalid_keepalive", field: "keepalive"}
	}
	if registration.MaintenancePublicKey != "" && !validWireGuardKey(registration.MaintenancePublicKey) {
		return validationIssue{code: "invalid_maintenance_public_key", field: "maintenance_public_key"}
	}
	if registration.MaintenanceListenPort != 0 && !validListenPort(registration.MaintenanceListenPort) {
		return validationIssue{code: "invalid_maintenance_listen_port", field: "maintenance_listen_port"}
	}
	return validationIssue{}
}

func validCLIDeviceID(value string) bool {
	return len(value) <= 128 && pkceValuePattern.MatchString(value)
}

func validAgentCLIVersion(version string) bool {
	return len(version) <= 64 && !strings.ContainsAny(version, "\r\n\x00")
}

func validOptionalRuntimeLabel(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > 64 || strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-' || char == '_') {
			return false
		}
	}
	return true
}

func validOptionalRuntimeVersion(value string) bool {
	if len(value) > 64 || strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if char < 0x20 || char > 0x7e {
			return false
		}
	}
	return true
}

func validListenPort(port int) bool {
	return port >= 1 && port <= 65535
}

func validWireGuardKey(raw string) bool {
	key, err := base64.StdEncoding.Strict().DecodeString(raw)
	return err == nil && len(key) == 32 && !allZero(key) && raw == base64.StdEncoding.EncodeToString(key)
}

func validPrimaryInterface(name string) bool {
	return strings.TrimSpace(name) != "" && len(name) <= 64 && !strings.ContainsAny(name, "\r\n\x00")
}

func validLocalPrefixes(addresses []string) bool {
	if len(addresses) == 0 || len(addresses) > 16 {
		return false
	}
	var local []netip.Prefix
	for _, raw := range addresses {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !validUnicastPrefix(prefix) {
			return false
		}
		for _, previous := range local {
			if previous == prefix {
				return false
			}
		}
		local = append(local, prefix)
	}
	return true
}

func validUnicastPrefix(prefix netip.Prefix) bool {
	address := prefix.Addr()
	return prefix.Bits() != 0 && address.IsGlobalUnicast() && !address.IsLinkLocalUnicast() &&
		!address.IsLoopback() && !address.IsMulticast() && !address.IsUnspecified() && !address.Is4In6()
}

func validPublicEndpoint(raw string) bool {
	if raw == "" {
		return true
	}
	endpoint, err := netip.ParseAddrPort(raw)
	if err != nil || endpoint.Port() == 0 {
		return false
	}
	address := endpoint.Addr()
	return (address.IsGlobalUnicast() || address.IsLoopback()) &&
		!address.IsLinkLocalUnicast() && address.Zone() == "" && !address.Is4In6()
}

func allZero(value []byte) bool {
	for _, b := range value {
		if b != 0 {
			return false
		}
	}
	return true
}

type nodeIPv6Status struct {
	PrimaryInterface bool `json:"primary_interface"`
	Global           bool `json:"global"`
}

type nodeRegistration struct {
	Version                  int                                 `json:"version"`
	AgentCLIVersion          string                              `json:"agent_cli_version,omitempty"`
	CLIDeviceID              string                              `json:"cli_device_id,omitempty"`
	AuthType                 string                              `json:"auth_type,omitempty"`
	PublicKey                string                              `json:"public_key"`
	RevocationKey            string                              `json:"revocation_key,omitempty"`
	ListenPort               int                                 `json:"listen_port"`
	PrimaryInterface         string                              `json:"primary_interface"`
	InterfaceName            string                              `json:"interface_name,omitempty"`
	LocalAddresses           []string                            `json:"local_addresses"`
	PublicEndpoint           string                              `json:"public_endpoint,omitempty"`
	EndpointCandidate        *noderegistration.EndpointCandidate `json:"endpoint_candidate,omitempty"`
	OS                       string                              `json:"os,omitempty"`
	Arch                     string                              `json:"arch,omitempty"`
	MTU                      int                                 `json:"mtu,omitempty"`
	KeepAlive                *int                                `json:"keepalive,omitempty"`
	IPv6                     *nodeIPv6Status                     `json:"ipv6,omitempty"`
	HostsFileManaged         *bool                               `json:"hosts_file_managed,omitempty"`
	AgentUpdateSupported     bool                                `json:"agent_update_supported"`
	WireGuardEngine          string                              `json:"wireguard_engine,omitempty"`
	WireGuardBackend         string                              `json:"wireguard_backend,omitempty"`
	STUNSocket               string                              `json:"stun_socket,omitempty"`
	TermuxAppVersion         string                              `json:"termux_app_version,omitempty"`
	MaintenancePublicKey     string                              `json:"maintenance_public_key,omitempty"`
	MaintenanceInterfaceName string                              `json:"maintenance_interface_name,omitempty"`
	MaintenanceEndpoint      string                              `json:"maintenance_endpoint,omitempty"`
	MaintenanceListenPort    int                                 `json:"maintenance_listen_port,omitempty"`
	MaintenanceBastion       *bool                               `json:"maintenance_bastion,omitempty"`
	MaintenanceActive        *bool                               `json:"maintenance_active,omitempty"`
}

func networkToken(key, networkID string) string {
	// Derive a deterministic credential without storing per-network secrets.
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte("peerimeter-enrollment-v1:" + networkID))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (a *API) joinBundle(w http.ResponseWriter, r *http.Request) {
	networkID := r.URL.Query().Get("network_id")
	if !networking.ValidID(networkID) {
		writeError(w, http.StatusBadRequest, "network_id query parameter is required and must be valid")
		return
	}
	metadata, err := a.store.GetNetworkMetadata(r.Context(), networkID)
	if err != nil {
		if errors.Is(err, configstore.ErrNotFound) {
			writeError(w, http.StatusNotFound, "network not found")
		} else {
			a.logger.Error("check join bundle network", "error", err)
			writeError(w, http.StatusInternalServerError, "could not create join bundle")
		}
		return
	}
	if isMaintenanceNetwork(metadata) {
		writeErrorCode(w, http.StatusConflict, "maintenance_network_not_joinable", "maintenance networks cannot be joined as regular mesh networks; use the parent mesh network's maintenance setup")
		return
	}
	u, err := url.Parse(a.publicURL)
	if err != nil || !validPublicAPIURL(u, a.requireHTTPS) {
		writeError(w, http.StatusServiceUnavailable, "public API URL is not configured or does not satisfy the HTTPS requirement")
		return
	}
	data, err := json.Marshal(struct {
		Version         int    `json:"version"`
		APIURL          string `json:"api_url"`
		NetworkID       string `json:"network_id"`
		EnrollmentToken string `json:"enrollment_token"`
	}{Version: 1, APIURL: a.publicURL, NetworkID: networkID, EnrollmentToken: networkToken(a.key, networkID)})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create join bundle")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		Token string `json:"token"`
	}{Token: base64.RawURLEncoding.EncodeToString(data)})
}

func validPublicAPIURL(u *url.URL, requireHTTPS bool) bool {
	if u == nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || (!requireHTTPS && u.Scheme == "http")
}
