package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/peerimeter/peerimeter-service/internal/agentupdate"
	"github.com/peerimeter/peerimeter-service/internal/configstore"
	"github.com/peerimeter/peerimeter-service/internal/networking"
)

const (
	updateJobLifetime = 24 * time.Hour
	maxUpdateJobs     = 64
)

var safeUpdateErrorCode = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
var safeUpdateProofNonce = regexp.MustCompile(`^[A-Za-z0-9_-]{22,128}$`)

func (a *API) listAgentUpdateReleases(w http.ResponseWriter, r *http.Request) {
	var catalog agentupdate.Catalog
	if r.URL.Query().Get("refresh") == "true" {
		catalog = a.releaseCatalog.forceRefresh(r.Context(), time.Now().UTC())
	} else {
		catalog = a.releaseCatalog.get(r.Context(), time.Now().UTC())
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, catalog)
}

func (a *API) createAgentUpdateJobs(w http.ResponseWriter, r *http.Request) {
	networkID := chi.URLParam(r, "networkID")
	if !networking.ValidID(networkID) {
		writeError(w, http.StatusBadRequest, "networkID is invalid")
		return
	}
	store, ok := a.agentUpdateStore(w)
	if !ok {
		return
	}
	var input agentupdate.CreateJobsRequest
	if !a.decodeJSONWithValidationError(w, r, &input, "agent update request is invalid") {
		return
	}
	if input.Version != agentupdate.APIVersion || len(input.NodeIDs) == 0 || len(input.NodeIDs) > maxUpdateJobs {
		writeError(w, http.StatusBadRequest, "agent update request is invalid")
		return
	}
	if input.ProtectionMode != "" &&
		input.ProtectionMode != agentupdate.ProtectionModeNone &&
		input.ProtectionMode != agentupdate.ProtectionModeMaintenanceTunnel &&
		input.ProtectionMode != agentupdate.ProtectionModeMaintenanceSSH {
		writeError(w, http.StatusBadRequest, "protection_mode must be none, maintenance_tunnel, or maintenance_ssh")
		return
	}
	catalog := a.releaseCatalog.get(r.Context(), time.Now().UTC())
	if !catalog.Available {
		writeError(w, http.StatusServiceUnavailable, "agent release catalog is unavailable")
		return
	}
	target := input.ReleaseTag
	if target == "latest" {
		target = catalog.LatestTag
	}
	release, ok := findAgentRelease(catalog.Releases, target)
	if !ok || !validStableAgentTag(target) {
		writeError(w, http.StatusBadRequest, "release_tag must identify one of the ten available stable releases")
		return
	}
	nodes, err := a.store.ListRegisteredNodes(r.Context(), networkID)
	if errors.Is(err, configstore.ErrNotFound) {
		writeError(w, http.StatusNotFound, "network not found")
		return
	}
	if err != nil {
		a.logger.ErrorContext(r.Context(), "list update target nodes", "error", err)
		writeError(w, http.StatusInternalServerError, "could not load update target nodes")
		return
	}
	seen := make(map[string]bool, len(input.NodeIDs))
	jobs := make([]agentupdate.Job, 0, len(input.NodeIDs))
	now := time.Now().UTC()
	actor := a.managementUsername(r)
	if actor == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	for _, nodeID := range input.NodeIDs {
		if !networking.ValidID(nodeID) || seen[nodeID] {
			writeError(w, http.StatusBadRequest, "node_ids contains an invalid or duplicate node")
			return
		}
		seen[nodeID] = true
		registration, ok := decodeAgentUpdateRegistration(nodes[nodeID])
		if !ok {
			writeError(w, http.StatusNotFound, "one or more update targets are not registered")
			return
		}
		if !a.activeManagedRegistration(r, networkID, registration) {
			writeErrorCode(w, http.StatusConflict, "agent_not_managed", "one or more selected agents lack an eligible managed registration or active CLI credential")
			return
		}
		if !registration.AgentUpdateSupported {
			writeErrorCode(w, http.StatusConflict, "agent_update_unsupported", "one or more selected agents cannot run the native update helper")
			return
		}
		asset, ok := findAgentAsset(release.Assets, registration.OS, registration.Arch)
		if !ok {
			writeErrorCode(w, http.StatusConflict, "agent_update_unsupported", "one or more selected agents do not have a supported release artifact")
			return
		}
		id, err := randomToken()
		if err != nil {
			a.logger.ErrorContext(r.Context(), "create agent update job ID", "error", err)
			writeError(w, http.StatusInternalServerError, "could not create agent update jobs")
			return
		}
		protectionMode, bastionNodeID, code, msg := a.resolveUpdateProtectionMode(r, networkID, nodeID, nodes, registration, input.ProtectionMode)
		if code != "" {
			writeErrorCode(w, http.StatusConflict, code, msg)
			return
		}
		if input.RetainMaintenanceOnSuccess && protectionMode != agentupdate.ProtectionModeMaintenanceTunnel && protectionMode != agentupdate.ProtectionModeMaintenanceSSH {
			writeErrorCode(w, http.StatusConflict, "maintenance_not_ready", "retain_maintenance_on_success requires maintenance_tunnel or maintenance_ssh protection")
			return
		}
		jobs = append(jobs, agentupdate.Job{
			ID: id, Version: agentupdate.APIVersion, NetworkID: networkID, NodeID: nodeID,
			ReleaseTag: target, OS: registration.OS, Arch: registration.Arch, ArtifactSHA: asset.SHA256,
			State: "queued", ProtectionMode: protectionMode, RetainMaintenanceOnSuccess: input.RetainMaintenanceOnSuccess, BastionNodeID: bastionNodeID,
			RequestedBy: actor, QueuedAt: now, ExpiresAt: now.Add(updateJobLifetime), UpdatedAt: now,
			Attempt: 1,
		})
	}
	if err := store.CreateAgentUpdateJobs(r.Context(), jobs); err != nil {
		if errors.Is(err, agentupdate.ErrConflict) {
			writeErrorCode(w, http.StatusConflict, "update_already_active", "an update is already active for one or more selected agents")
			return
		}
		if errors.Is(err, agentupdate.ErrNotFound) {
			writeError(w, http.StatusNotFound, "one or more update targets are no longer registered")
			return
		}
		a.logger.ErrorContext(r.Context(), "persist agent update jobs", "error", err)
		writeError(w, http.StatusInternalServerError, "could not create agent update jobs")
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		Version int               `json:"version"`
		Jobs    []agentupdate.Job `json:"jobs"`
	}{Version: agentupdate.APIVersion, Jobs: jobs})
}

func (a *API) listAgentUpdateJobs(w http.ResponseWriter, r *http.Request) {
	networkID := chi.URLParam(r, "networkID")
	if !networking.ValidID(networkID) {
		writeError(w, http.StatusBadRequest, "networkID is invalid")
		return
	}
	store, ok := a.agentUpdateStore(w)
	if !ok {
		return
	}
	jobs, err := store.ListAgentUpdateJobs(r.Context(), networkID, 500)
	if err != nil {
		a.logger.ErrorContext(r.Context(), "list agent update jobs", "error", err)
		writeError(w, http.StatusInternalServerError, "could not load agent update jobs")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Version int               `json:"version"`
		Jobs    []agentupdate.Job `json:"jobs"`
	}{Version: agentupdate.APIVersion, Jobs: jobs})
}

func (a *API) retryAgentUpdateJob(w http.ResponseWriter, r *http.Request) {
	networkID, jobID := chi.URLParam(r, "networkID"), chi.URLParam(r, "jobID")
	if !networking.ValidID(networkID) || !validUpdateJobID(jobID) {
		writeError(w, http.StatusBadRequest, "networkID or jobID is invalid")
		return
	}
	actor := a.managementUsername(r)
	if actor == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	store, ok := a.agentUpdateStore(w)
	if !ok {
		return
	}
	existing, err := store.GetAgentUpdateJob(r.Context(), networkID, jobID)
	if errors.Is(err, agentupdate.ErrNotFound) {
		writeError(w, http.StatusNotFound, "agent update job not found")
		return
	}
	if err != nil {
		a.logger.ErrorContext(r.Context(), "load agent update retry target", "error", err)
		writeError(w, http.StatusInternalServerError, "could not check agent update retry eligibility")
		return
	}
	nodes, err := a.store.ListRegisteredNodes(r.Context(), networkID)
	if err != nil {
		a.logger.ErrorContext(r.Context(), "check agent update retry registration", "error", err)
		writeError(w, http.StatusInternalServerError, "could not check agent update retry registration")
		return
	}
	registration, parsed := decodeAgentUpdateRegistration(nodes[existing.NodeID])
	if !parsed || !a.activeManagedRegistration(r, networkID, registration) || !registration.AgentUpdateSupported || registration.OS != existing.OS || registration.Arch != existing.Arch {
		writeErrorCode(w, http.StatusConflict, "agent_not_managed", "the update target no longer has an eligible managed registration and native update support")
		return
	}
	now := time.Now().UTC()
	job, err := store.RetryAgentUpdateJob(r.Context(), networkID, jobID, actor, now, now.Add(updateJobLifetime))
	if errors.Is(err, agentupdate.ErrNotFound) {
		writeError(w, http.StatusNotFound, "agent update job not found")
		return
	}
	if errors.Is(err, agentupdate.ErrConflict) {
		writeError(w, http.StatusConflict, "only failed or expired update jobs can be retried")
		return
	}
	if err != nil {
		a.logger.ErrorContext(r.Context(), "retry agent update job", "error", err)
		writeError(w, http.StatusInternalServerError, "could not retry agent update job")
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

func (a *API) claimAgentUpdateJob(w http.ResponseWriter, r *http.Request) {
	networkID, nodeID := chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID")
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		writeError(w, http.StatusBadRequest, "networkID or nodeID is invalid")
		return
	}
	store, ok := a.agentUpdateStore(w)
	if !ok {
		return
	}
	var proof agentupdate.AgentProof
	if !a.decodeJSONWithValidationError(w, r, &proof, "agent update proof is invalid") {
		return
	}
	if proof.Attempt != 0 || proof.State != "" || proof.Error != "" || proof.ResultVersion != "" || !a.verifyAgentUpdateProof(r, networkID, nodeID, "", "claim", proof) {
		writeError(w, http.StatusForbidden, "agent update node proof was rejected")
		return
	}
	job, err := store.ClaimAgentUpdateJob(r.Context(), networkID, nodeID, time.Now().UTC())
	if errors.Is(err, agentupdate.ErrNotFound) {
		writeJSON(w, http.StatusOK, map[string]any{"version": agentupdate.APIVersion, "job": nil})
		return
	}
	if err != nil {
		a.logger.ErrorContext(r.Context(), "claim agent update job", "error", err)
		writeError(w, http.StatusInternalServerError, "could not claim agent update job")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": agentupdate.APIVersion, "job": job})
}

func (a *API) reportAgentUpdateJob(w http.ResponseWriter, r *http.Request) {
	networkID, nodeID, jobID := chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID"), chi.URLParam(r, "jobID")
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) || !validUpdateJobID(jobID) {
		writeError(w, http.StatusBadRequest, "networkID, nodeID or jobID is invalid")
		return
	}
	store, ok := a.agentUpdateStore(w)
	if !ok {
		return
	}
	var proof agentupdate.AgentProof
	if !a.decodeJSONWithValidationError(w, r, &proof, "agent update status is invalid") {
		return
	}
	if !validAgentUpdateReport(proof) || !a.verifyAgentUpdateProof(r, networkID, nodeID, jobID, "report", proof) {
		writeError(w, http.StatusForbidden, "agent update status proof was rejected")
		return
	}
	var job agentupdate.Job
	var err error
	if maintStore, ok := store.(AgentUpdateMaintenanceStore); ok && (proof.MaintenanceLastHandshake != nil || proof.MainLastHandshake != nil) {
		job, err = maintStore.UpdateAgentUpdateJobWithHandshakes(r.Context(), networkID, nodeID, jobID, proof.Attempt, proof.State, proof.Error, proof.ResultVersion, proof.MaintenanceLastHandshake, proof.MainLastHandshake, time.Now().UTC())
	} else {
		job, err = store.UpdateAgentUpdateJob(r.Context(), networkID, nodeID, jobID, proof.Attempt, proof.State, proof.Error, proof.ResultVersion, time.Now().UTC())
	}
	if errors.Is(err, agentupdate.ErrNotFound) {
		writeError(w, http.StatusNotFound, "agent update job not found")
		return
	}
	if errors.Is(err, agentupdate.ErrConflict) {
		writeError(w, http.StatusConflict, "agent update status transition was rejected")
		return
	}
	if err != nil {
		a.logger.ErrorContext(r.Context(), "update agent job status", "error", err)
		writeError(w, http.StatusInternalServerError, "could not update agent update job")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (a *API) releaseAgentUpdateMaintenance(w http.ResponseWriter, r *http.Request) {
	networkID, jobID := chi.URLParam(r, "networkID"), chi.URLParam(r, "jobID")
	if !networking.ValidID(networkID) || !validUpdateJobID(jobID) {
		writeError(w, http.StatusBadRequest, "networkID or jobID is invalid")
		return
	}
	actor := a.managementUsername(r)
	if actor == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	maintStore, ok := a.store.(AgentUpdateMaintenanceStore)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "remote agent updates require PostgreSQL storage")
		return
	}
	job, err := maintStore.ReleaseAgentUpdateMaintenance(r.Context(), networkID, jobID, actor, time.Now().UTC())
	if errors.Is(err, agentupdate.ErrNotFound) {
		writeError(w, http.StatusNotFound, "agent update job not found")
		return
	}
	if errors.Is(err, agentupdate.ErrConflict) {
		writeError(w, http.StatusConflict, "only jobs with a retained maintenance tunnel can be released")
		return
	}
	if err != nil {
		a.logger.ErrorContext(r.Context(), "release agent update maintenance", "error", err)
		writeError(w, http.StatusInternalServerError, "could not release maintenance tunnel")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (a *API) resolveUpdateProtectionMode(r *http.Request, networkID, nodeID string, nodes map[string]json.RawMessage, registration updateRegistration, requested string) (string, string, string, string) {
	if requested == agentupdate.ProtectionModeNone {
		return agentupdate.ProtectionModeNone, "", "", ""
	}
	isDesktop := registration.OS == "linux" || registration.OS == "darwin" || registration.OS == "windows"
	if !isDesktop {
		if requested == agentupdate.ProtectionModeMaintenanceTunnel || requested == agentupdate.ProtectionModeMaintenanceSSH {
			return "", "", "maintenance_unsupported", "maintenance tunnel protection is only supported on desktop agents"
		}
		return agentupdate.ProtectionModeNone, "", "", ""
	}
	if requested == agentupdate.ProtectionModeMaintenanceSSH {
		return agentupdate.ProtectionModeMaintenanceSSH, "", "", ""
	}
	bastionID, hasBastion := findMaintenanceBastion(nodes, nodeID)
	var selfDoc maintNodeDoc
	_ = json.Unmarshal(nodes[nodeID], &selfDoc)
	hasSelfMaint := strings.TrimSpace(selfDoc.MaintenancePublicKey) != "" && strings.TrimSpace(selfDoc.MaintenanceTunnelAddress) != ""
	if !hasBastion || !hasSelfMaint {
		if requested == agentupdate.ProtectionModeMaintenanceTunnel {
			return "", "", "maintenance_not_ready", "maintenance tunnel protection requires a registered maintenance key on the target node and an active maintenance bastion peer"
		}
		return agentupdate.ProtectionModeNone, "", "", ""
	}
	if _, _, err := a.ensureMaintenanceNetwork(r.Context(), networkID); err != nil {
		if requested == agentupdate.ProtectionModeMaintenanceTunnel {
			return "", "", "maintenance_not_ready", "could not provision companion maintenance network"
		}
		return agentupdate.ProtectionModeNone, "", "", ""
	}
	return agentupdate.ProtectionModeMaintenanceTunnel, bastionID, "", ""
}

func (a *API) agentUpdateStore(w http.ResponseWriter) (AgentUpdateStore, bool) {
	store, ok := a.store.(AgentUpdateStore)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "remote agent updates require PostgreSQL storage")
		return nil, false
	}
	return store, true
}

func (a *API) verifyAgentUpdateProof(r *http.Request, networkID, nodeID, jobID, operation string, proof agentupdate.AgentProof) bool {
	provided, ok := bearerToken(r)
	if !ok || proof.Version != agentupdate.APIVersion ||
		proof.OccurredAt.Before(time.Now().Add(-2*time.Minute)) || proof.OccurredAt.After(time.Now().Add(2*time.Minute)) ||
		!safeUpdateProofNonce.MatchString(proof.Nonce) {
		return false
	}
	registrationData, err := a.store.GetRegistration(r.Context(), networkID, nodeID)
	if err != nil {
		return false
	}
	registration, parsed := decodeAgentUpdateRegistration(registrationData)
	if !parsed || !registration.eligible || (operation == "claim" && !registration.AgentUpdateSupported) ||
		!a.agentCredentialMatchesNode(r, networkID, provided, registration) {
		return false
	}
	publicKeyBytes, err := base64.StdEncoding.Strict().DecodeString(registration.RevocationKey)
	if err != nil || len(publicKeyBytes) != ed25519.PublicKeySize {
		return false
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(proof.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(signature) != proof.Signature {
		return false
	}
	message := agentUpdateProofMessage(r.Method, networkID, nodeID, jobID, operation, proof)
	if !ed25519.Verify(ed25519.PublicKey(publicKeyBytes), message, signature) {
		return false
	}
	jobStore, ok := a.store.(AgentUpdateStore)
	if !ok {
		return false
	}
	consumed, err := jobStore.ConsumeAgentUpdateProofNonce(r.Context(), networkID, nodeID, proof.Nonce, time.Now().UTC())
	return err == nil && consumed
}

func (a *API) agentCredentialMatchesNode(r *http.Request, networkID, token string, registration updateRegistration) bool {
	switch registration.AuthType {
	case "enrollment_token":
		return registration.DeviceID == "" && constantTimeEqual(token, networkToken(a.key, networkID))
	case "cli_credential":
		if !strings.HasPrefix(token, cliCredentialPrefix) {
			return false
		}
		identityStore, ok := a.store.(CLIIdentityStore)
		if !ok {
			return false
		}
		deviceID, valid, err := identityStore.ResolveCLICredential(r.Context(), hashCLISecret(token), networkID, time.Now())
		return err == nil && valid && registration.DeviceID == deviceID
	default:
		return false
	}
}

func agentUpdateProofMessage(method, networkID, nodeID, jobID, operation string, proof agentupdate.AgentProof) []byte {
	fields := []string{
		"peerimeter-agent-update-v1", operation, method, networkID, nodeID, jobID, strconv.Itoa(proof.Attempt),
		proof.State, proof.Error, proof.ResultVersion, proof.OccurredAt.UTC().Format(time.RFC3339Nano), proof.Nonce,
	}
	if proof.MaintenanceLastHandshake != nil || proof.MainLastHandshake != nil {
		maintTS, mainTS := "", ""
		if proof.MaintenanceLastHandshake != nil {
			maintTS = proof.MaintenanceLastHandshake.UTC().Format(time.RFC3339Nano)
		}
		if proof.MainLastHandshake != nil {
			mainTS = proof.MainLastHandshake.UTC().Format(time.RFC3339Nano)
		}
		fields = append(fields, maintTS, mainTS)
	}
	return []byte(strings.Join(fields, "\n"))
}

func validAgentUpdateReport(proof agentupdate.AgentProof) bool {
	if proof.Version != agentupdate.APIVersion || proof.Attempt < 1 || proof.OccurredAt.IsZero() || len(proof.Error) > 64 ||
		(proof.Error != "" && !safeUpdateErrorCode.MatchString(proof.Error)) || len(proof.ResultVersion) > 64 {
		return false
	}
	switch proof.State {
	case "maintenance_starting", "awaiting_maintenance_handshake", "awaiting_maintenance_ssh",
		"downloading", "verifying", "installing", "restarting",
		"awaiting_main_handshake", "awaiting_main_ssh", "maintenance_retained", "released",
		"succeeded", "failed", "rolled_back":
		return true
	default:
		return false
	}
}

type updateRegistration struct {
	Version              string `json:"agent_cli_version"`
	DeviceID             string `json:"cli_device_id"`
	AuthType             string `json:"auth_type"`
	RevocationKey        string `json:"revocation_key"`
	OS                   string `json:"os"`
	Arch                 string `json:"arch"`
	AgentUpdateSupported bool   `json:"agent_update_supported"`
	eligible             bool
}

func decodeAgentUpdateRegistration(raw json.RawMessage) (updateRegistration, bool) {
	var registration updateRegistration
	if len(raw) == 0 || json.Unmarshal(raw, &registration) != nil {
		return registration, false
	}
	if registration.RevocationKey == "" {
		return registration, true
	}
	key, err := base64.StdEncoding.Strict().DecodeString(registration.RevocationKey)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(key) != registration.RevocationKey {
		return registration, true
	}
	if registration.AuthType == "cli_credential" && registration.DeviceID == "" ||
		registration.AuthType != "cli_credential" && registration.DeviceID != "" ||
		(registration.AuthType != "cli_credential" && registration.AuthType != "enrollment_token") {
		return registration, true
	}
	registration.eligible = true
	return registration, true
}

func (a *API) activeManagedRegistration(ctx *http.Request, networkID string, registration updateRegistration) bool {
	if !registration.eligible {
		return false
	}
	if registration.AuthType == "enrollment_token" {
		return true
	}
	store, ok := a.store.(CLIIdentityStore)
	if !ok {
		return false
	}
	active, err := store.HasActiveCLIDeviceCredential(ctx.Context(), networkID, registration.DeviceID)
	return err == nil && active
}

func findAgentRelease(releases []agentupdate.Release, tag string) (agentupdate.Release, bool) {
	for _, release := range releases {
		if release.Tag == tag {
			return release, true
		}
	}
	return agentupdate.Release{}, false
}

func findAgentAsset(assets []agentupdate.Asset, osName, arch string) (agentupdate.Asset, bool) {
	for _, asset := range assets {
		if asset.OS == osName && asset.Arch == arch {
			return asset, true
		}
	}
	return agentupdate.Asset{}, false
}

func validUpdateJobID(value string) bool {
	return len(value) >= 32 && len(value) <= 64 && !strings.ContainsAny(value, "\r\n\x00")
}
