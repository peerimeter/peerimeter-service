package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/peerimeter/peerimeter-service/internal/configstore"
	"github.com/peerimeter/peerimeter-service/internal/endpointaudit"
	"github.com/peerimeter/peerimeter-service/internal/networking"
	"github.com/peerimeter/peerimeter-service/internal/peerhealth"
)

type agentPeerRegistrationStore interface {
	ListAgentPeerRegistrations(context.Context, string) (map[string]json.RawMessage, error)
}

type agentPeerListRevisionStore interface {
	AgentPeerListETag(context.Context, string, string) (string, error)
}

func (a *API) listPeers(w http.ResponseWriter, r *http.Request) {
	networkID, selfID := chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID")
	if !networking.ValidID(networkID) || !networking.ValidID(selfID) {
		writeError(w, http.StatusBadRequest, "networkID and nodeID are invalid")
		return
	}
	a.listPeersResponse(w, r, networkID, selfID)
}

func (a *API) listPeersResponse(w http.ResponseWriter, r *http.Request, networkID, excludedNodeID string) {
	if excludedNodeID != "" {
		if revisionStore, ok := a.store.(agentPeerListRevisionStore); ok {
			revision, err := revisionStore.AgentPeerListETag(r.Context(), networkID, excludedNodeID)
			if errors.Is(err, configstore.ErrNotFound) {
				writeError(w, http.StatusNotFound, "network not found")
				return
			}
			if err != nil {
				a.logger.WarnContext(r.Context(), "read agent peer list revision; returning an uncached peer list", "network_id", networkID, "error", err)
				w.Header().Del("ETag")
				w.Header().Del("Cache-Control")
			} else {
				etag := `"` + endpointaudit.StableID("agent-peer-list", networkID, excludedNodeID, revision) + `"`
				w.Header().Set("ETag", etag)
				w.Header().Set("Cache-Control", "private, no-cache")
				if ifNoneMatch(r, etag) {
					a.recordPeerListDelivered(r, networkID, excludedNodeID, endpointaudit.StableID(etag))
					w.WriteHeader(http.StatusNotModified)
					return
				}
			}
		}
	}
	var nodes map[string]json.RawMessage
	var err error
	if excludedNodeID != "" {
		if store, ok := a.store.(agentPeerRegistrationStore); ok {
			nodes, err = store.ListAgentPeerRegistrations(r.Context(), networkID)
		} else {
			nodes, err = a.store.ListRegisteredNodes(r.Context(), networkID)
		}
	} else {
		nodes, err = a.store.ListRegisteredNodes(r.Context(), networkID)
	}
	if errors.Is(err, configstore.ErrNotFound) {
		writeError(w, http.StatusNotFound, "network not found")
		return
	}
	if err != nil {
		a.logger.ErrorContext(r.Context(), "list peers", "error", err)
		writeError(w, http.StatusInternalServerError, "could not list peers")
		return
	}
	if len(nodes) == 0 && excludedNodeID == "" {
		projected, ok, projErr := a.projectMaintenancePeers(r.Context(), networkID)
		if projErr != nil {
			a.logger.ErrorContext(r.Context(), "project maintenance peers", "network_id", networkID, "error", projErr)
			writeError(w, http.StatusInternalServerError, "could not list peers")
			return
		}
		if ok {
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusOK, struct {
				Version int                        `json:"version"`
				Peers   map[string]json.RawMessage `json:"peers"`
			}{Version: 1, Peers: projected})
			return
		}
	}
	names := map[string]string(nil)
	if excludedNodeID == "" {
		names, err = a.store.ListNodeNames(r.Context(), networkID)
		if err != nil {
			if !errors.Is(err, configstore.ErrNotFound) {
				a.logger.ErrorContext(r.Context(), "list peer display names", "error", err)
				writeError(w, http.StatusInternalServerError, "could not list peers")
				return
			}
			names = nil
		}
	}
	peers := make(map[string]json.RawMessage, len(nodes))
	if excludedNodeID != "" {
		if healthStore, ok := a.store.(peerHealthStore); ok {
			now := time.Now().UTC()
			var reports []peerhealth.Received
			var err error
			if nodeStore, ok := a.store.(peerHealthNodeStore); ok {
				reports, err = nodeStore.ListPeerHealthForNode(r.Context(), networkID, excludedNodeID, now.Add(-peerhealth.Lifetime))
			} else {
				reports, err = healthStore.ListPeerHealth(r.Context(), networkID, now.Add(-peerhealth.Lifetime))
			}
			if err != nil {
				a.logger.WarnContext(r.Context(), "read verified endpoint observations for peer list", "network_id", networkID, "error", err)
				w.Header().Del("ETag")
				w.Header().Del("Cache-Control")
			} else {
				observed := peerObservedEndpoints(excludedNodeID, nodes, reports, now)
				for id, observation := range observed {
					if raw, exists := nodes[id]; exists {
						peers[id] = withObservedPublicEndpoint(raw, observation.Endpoint)
					}
				}
			}
		} else {
			w.Header().Del("ETag")
			w.Header().Del("Cache-Control")
		}
	}
	for id, value := range nodes {
		if excludedNodeID == "" || id != excludedNodeID {
			if _, hasObservedEndpoint := peers[id]; !hasObservedEndpoint {
				peers[id] = value
			}
		}
	}
	if excludedNodeID == "" {
		for id, name := range names {
			if _, exists := peers[id]; exists {
				peers[id] = withDisplayName(peers[id], name)
			}
		}
		activeCLIDeviceIDs := map[string]bool{}
		if identityStore, ok := a.store.(CLIPeerEligibilityStore); ok {
			var lookupErr error
			activeCLIDeviceIDs, lookupErr = identityStore.ActiveCLIDeviceIDs(r.Context(), networkID)
			if lookupErr != nil {
				a.logger.WarnContext(r.Context(), "load active CLI devices for peer eligibility", "network_id", networkID, "error", lookupErr)
				activeCLIDeviceIDs = nil
			}
		}
		for id, value := range peers {
			registration, ok := decodeAgentUpdateRegistration(value)
			managed := ok && registration.eligible && (registration.AuthType == "enrollment_token" ||
				(registration.AuthType == "cli_credential" && activeCLIDeviceIDs[registration.DeviceID]))
			peers[id] = withManagedEligibility(value, managed)
		}
	}
	if excludedNodeID != "" {
		encoded, err := json.Marshal(peers)
		if err == nil {
			revision := endpointaudit.StableID(string(encoded))
			if etag := w.Header().Get("ETag"); etag != "" {
				revision = endpointaudit.StableID(etag)
			}
			a.recordPeerListDelivered(r, networkID, excludedNodeID, revision)
		}
	}
	writeJSON(w, http.StatusOK, struct {
		Version int                        `json:"version"`
		Peers   map[string]json.RawMessage `json:"peers"`
	}{Version: 1, Peers: peers})
}

func (a *API) recordPeerListDelivered(r *http.Request, networkID, nodeID, revision string) {
	syncID := endpointaudit.SyncID(auditRequestContext(r))
	if syncID == "" {
		return
	}
	a.recordAudit(r.Context(), networkID, endpointaudit.Event{
		Version: 1, EventID: endpointaudit.StableID("peers", nodeID, syncID, revision),
		Kind: "peer_list_delivered", Origin: "service", NetworkID: networkID, NodeID: nodeID,
		OccurredAt: time.Now().UTC(), SyncID: syncID, PeerList: revision,
	})
}

func ifNoneMatch(r *http.Request, etag string) bool {
	for _, value := range r.Header.Values("If-None-Match") {
		for _, candidate := range splitEntityTags(value) {
			candidate = strings.TrimSpace(candidate)
			if candidate == "*" || candidate == etag || strings.TrimPrefix(candidate, "W/") == etag {
				return true
			}
		}
	}
	return false
}

func splitEntityTags(value string) []string {
	var candidates []string
	start := 0
	quoted := false
	for index := 0; index < len(value); index++ {
		if value[index] == '"' {
			quoted = !quoted
			continue
		}
		if value[index] == ',' && !quoted {
			candidates = append(candidates, value[start:index])
			start = index + 1
		}
	}
	return append(candidates, value[start:])
}

func (a *API) projectMaintenancePeers(ctx context.Context, networkID string) (map[string]json.RawMessage, bool, error) {
	rawMeta, err := a.store.GetNetworkMetadata(ctx, networkID)
	if err != nil {
		return nil, false, err
	}
	var meta networkMetadataDoc
	if json.Unmarshal(rawMeta, &meta) != nil || meta.Kind != "maintenance" || meta.ParentNetworkID == "" {
		return nil, false, nil
	}
	parentNodes, err := a.store.ListRegisteredNodes(ctx, meta.ParentNetworkID)
	if err != nil {
		return nil, false, err
	}
	parentNames, _ := a.store.ListNodeNames(ctx, meta.ParentNetworkID)
	projected := make(map[string]json.RawMessage, len(parentNodes))
	for id, raw := range parentNodes {
		var doc maintNodeDoc
		if json.Unmarshal(raw, &doc) != nil || strings.TrimSpace(doc.MaintenancePublicKey) == "" || strings.TrimSpace(doc.MaintenanceTunnelAddress) == "" {
			continue
		}
		var extras struct {
			OS                       string   `json:"os,omitempty"`
			Arch                     string   `json:"arch,omitempty"`
			AgentCLIVersion          string   `json:"agent_cli_version,omitempty"`
			PrimaryInterface         string   `json:"primary_interface,omitempty"`
			MaintenanceInterfaceName string   `json:"maintenance_interface_name,omitempty"`
			LastActive               string   `json:"last_active,omitempty"`
			LocalAddresses           []string `json:"local_addresses,omitempty"`
		}
		_ = json.Unmarshal(raw, &extras)
		ifaceName := extras.MaintenanceInterfaceName
		if ifaceName == "" {
			ifaceName = "pm-support"
		}
		entry := map[string]any{
			"version":                    1,
			"node_id":                    id,
			"public_key":                 doc.MaintenancePublicKey,
			"tunnel_address":             doc.MaintenanceTunnelAddress,
			"listen_port":                doc.MaintenanceListenPort,
			"public_endpoint":            resolveMaintenancePeerEndpoint(doc),
			"interface_name":             ifaceName,
			"maintenance_public_key":     doc.MaintenancePublicKey,
			"maintenance_tunnel_address": doc.MaintenanceTunnelAddress,
			"maintenance_interface_name": ifaceName,
			"maintenance_active":         doc.MaintenanceActive,
			"maintenance_desired_state":  doc.MaintenanceDesiredState,
			"maintenance_bastion":        doc.MaintenanceBastion,
			"managed":                    false,
			"agent_update_supported":     false,
		}
		if name := strings.TrimSpace(parentNames[id]); name != "" {
			entry["name"] = name
		}
		if extras.OS != "" {
			entry["os"] = extras.OS
		}
		if extras.Arch != "" {
			entry["arch"] = extras.Arch
		}
		if extras.AgentCLIVersion != "" {
			entry["agent_cli_version"] = extras.AgentCLIVersion
		}
		if extras.PrimaryInterface != "" {
			entry["primary_interface"] = extras.PrimaryInterface
		}
		if extras.LastActive != "" {
			entry["last_active"] = extras.LastActive
		}
		if len(extras.LocalAddresses) > 0 {
			entry["local_addresses"] = extras.LocalAddresses
		}
		encoded, mErr := json.Marshal(entry)
		if mErr == nil {
			projected[id] = encoded
		}
	}
	return projected, true, nil
}

func withManagedEligibility(raw json.RawMessage, managed bool) json.RawMessage {
	var registration map[string]json.RawMessage
	if json.Unmarshal(raw, &registration) != nil || registration == nil {
		return raw
	}
	encoded, err := json.Marshal(managed)
	if err != nil {
		return raw
	}
	registration["managed"] = encoded
	var updateSupported bool
	_ = json.Unmarshal(registration["agent_update_supported"], &updateSupported)
	encoded, err = json.Marshal(updateSupported)
	if err != nil {
		return raw
	}
	registration["agent_update_supported"] = encoded
	delete(registration, "cli_device_id")
	updated, err := json.Marshal(registration)
	if err != nil {
		return raw
	}
	return updated
}

func withDisplayName(raw json.RawMessage, name string) json.RawMessage {
	var registration map[string]json.RawMessage
	if json.Unmarshal(raw, &registration) != nil || registration == nil {
		return raw
	}
	encoded, err := json.Marshal(name)
	if err != nil {
		return raw
	}
	registration["name"] = encoded
	updated, err := json.Marshal(registration)
	if err != nil {
		return raw
	}
	return updated
}

func withObservedPublicEndpoint(raw json.RawMessage, endpoint string) json.RawMessage {
	var registration map[string]json.RawMessage
	if json.Unmarshal(raw, &registration) != nil || registration == nil {
		return raw
	}
	encoded, err := json.Marshal(endpoint)
	if err != nil {
		return raw
	}
	registration["public_endpoint"] = encoded
	updated, err := json.Marshal(registration)
	if err != nil {
		return raw
	}
	return updated
}

func (a *API) listAllPeers(w http.ResponseWriter, r *http.Request) {
	networkID := chi.URLParam(r, "networkID")
	if !networking.ValidID(networkID) {
		writeError(w, http.StatusBadRequest, "networkID is invalid")
		return
	}
	a.listPeersResponse(w, r, networkID, "")
}
