package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/peerimeter/peerimeter-service/internal/configstore"
	"github.com/peerimeter/peerimeter-service/internal/networking"
	"github.com/peerimeter/peerimeter-service/internal/noderegistration"
)

const defaultMaintenanceKeepalive = 25

type networkMetadataDoc struct {
	Version         int    `json:"version"`
	ID              string `json:"id"`
	Name            string `json:"name"`
	CIDR            string `json:"cidr"`
	Kind            string `json:"kind,omitempty"`
	ParentNetworkID string `json:"parent_network_id,omitempty"`
}

type maintenancePeerConfig struct {
	NodeID              string   `json:"node_id"`
	PublicKey           string   `json:"public_key"`
	TunnelAddress       string   `json:"tunnel_address"`
	AllowedIPs          []string `json:"allowed_ips"`
	Endpoint            string   `json:"endpoint,omitempty"`
	LocalAddresses      []string `json:"local_addresses,omitempty"`
	PersistentKeepalive int      `json:"persistent_keepalive"`
	Bastion             bool     `json:"bastion,omitempty"`
}

type maintenanceNodeConfigResponse struct {
	Version              int                     `json:"version"`
	NetworkID            string                  `json:"network_id"`
	MaintenanceNetworkID string                  `json:"maintenance_network_id"`
	CIDR                 string                  `json:"cidr"`
	NodeID               string                  `json:"node_id"`
	TunnelAddress        string                  `json:"tunnel_address"`
	ListenPort           int                     `json:"listen_port,omitempty"`
	Bastion              bool                    `json:"bastion,omitempty"`
	DesiredState         string                  `json:"desired_state,omitempty"`
	Peers                []maintenancePeerConfig `json:"peers"`
}

func maintenanceNetworkID(parentID string) string {
	const suffix = "-maint"
	if len(parentID)+len(suffix) <= 128 {
		return parentID + suffix
	}
	return parentID[:128-len(suffix)] + suffix
}

func (a *API) ensureMaintenanceNetwork(ctx context.Context, parentNetworkID string) (string, json.RawMessage, error) {
	parentRaw, err := a.store.GetNetworkMetadata(ctx, parentNetworkID)
	if err != nil {
		return "", nil, err
	}
	var parentMeta networkMetadataDoc
	if err := json.Unmarshal(parentRaw, &parentMeta); err != nil {
		return "", nil, err
	}
	if parentMeta.Kind == "maintenance" {
		return parentNetworkID, parentRaw, nil
	}

	networks, err := a.store.ListNetworks(ctx)
	if err != nil {
		return "", nil, err
	}
	existingMetadata := make([]json.RawMessage, 0, len(networks))
	for id, raw := range networks {
		existingMetadata = append(existingMetadata, raw)
		var meta networkMetadataDoc
		if json.Unmarshal(raw, &meta) == nil && meta.Kind == "maintenance" && meta.ParentNetworkID == parentNetworkID {
			return id, raw, nil
		}
	}

	prefix, err := networking.NextMaintenancePrefix(existingMetadata)
	if err != nil {
		return "", nil, err
	}
	maintID := maintenanceNetworkID(parentNetworkID)
	if _, exists := networks[maintID]; exists {
		// Fallback to a unique suffix if a non-maintenance network already claimed -maint.
		for i := 1; i < 100; i++ {
			suffix := "-" + strconv.Itoa(i)
			base := maintID
			if len(base)+len(suffix) > 128 {
				base = base[:128-len(suffix)]
			}
			candidate := base + suffix
			if _, taken := networks[candidate]; !taken {
				maintID = candidate
				break
			}
		}
	}
	maintMeta := networkMetadataDoc{
		Version:         1,
		ID:              maintID,
		Name:            strings.TrimSpace(parentMeta.Name) + " (maintenance)",
		CIDR:            prefix.String(),
		Kind:            "maintenance",
		ParentNetworkID: parentNetworkID,
	}
	encoded, err := json.Marshal(maintMeta)
	if err != nil {
		return "", nil, err
	}
	if err := a.store.CreateNetwork(ctx, maintID, encoded); err != nil {
		if errors.Is(err, configstore.ErrExists) {
			if raw, getErr := a.store.GetNetworkMetadata(ctx, maintID); getErr == nil {
				var existing networkMetadataDoc
				if json.Unmarshal(raw, &existing) == nil && existing.Kind == "maintenance" && existing.ParentNetworkID == parentNetworkID {
					return maintID, raw, nil
				}
			}
			return "", nil, configstore.ErrExists
		}
		return "", nil, err
	}
	return maintID, encoded, nil
}

func (a *API) assignMaintenanceAddressIfNeeded(ctx context.Context, networkID, nodeID string, payload json.RawMessage) (json.RawMessage, error) {
	var parsed struct {
		MaintenancePublicKey string `json:"maintenance_public_key"`
	}
	if json.Unmarshal(payload, &parsed) != nil || strings.TrimSpace(parsed.MaintenancePublicKey) == "" {
		return payload, nil
	}
	_, maintMeta, err := a.ensureMaintenanceNetwork(ctx, networkID)
	if err != nil {
		return nil, err
	}
	registrations, err := a.store.ListRegisteredNodes(ctx, networkID)
	if err != nil {
		return nil, err
	}
	return noderegistration.AssignMaintenanceAddress(payload, maintMeta, registrations, nodeID)
}

func (a *API) getMaintenanceConfig(w http.ResponseWriter, r *http.Request) {
	networkID, nodeID := chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID")
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		writeError(w, http.StatusBadRequest, "networkID and nodeID are invalid")
		return
	}
	maintID, maintRaw, err := a.ensureMaintenanceNetwork(r.Context(), networkID)
	if errors.Is(err, configstore.ErrNotFound) {
		writeError(w, http.StatusNotFound, "network not found")
		return
	}
	if err != nil {
		a.logger.ErrorContext(r.Context(), "ensure maintenance network", "network_id", networkID, "error", err)
		writeError(w, http.StatusInternalServerError, "could not load maintenance network")
		return
	}
	var maintMeta networkMetadataDoc
	if err := json.Unmarshal(maintRaw, &maintMeta); err != nil {
		writeError(w, http.StatusInternalServerError, "maintenance network metadata is invalid")
		return
	}
	nodes, err := a.store.ListRegisteredNodes(r.Context(), networkID)
	if errors.Is(err, configstore.ErrNotFound) {
		writeError(w, http.StatusNotFound, "network not found")
		return
	}
	if err != nil {
		a.logger.ErrorContext(r.Context(), "list nodes for maintenance config", "network_id", networkID, "error", err)
		writeError(w, http.StatusInternalServerError, "could not load maintenance nodes")
		return
	}
	selfRaw, ok := nodes[nodeID]
	if !ok {
		writeError(w, http.StatusNotFound, "node registration not found")
		return
	}
	var self maintNodeDoc
	if err := json.Unmarshal(selfRaw, &self); err != nil || strings.TrimSpace(self.MaintenancePublicKey) == "" || strings.TrimSpace(self.MaintenanceTunnelAddress) == "" {
		writeErrorCode(w, http.StatusConflict, "maintenance_not_configured", "node has not registered a maintenance key")
		return
	}

	peers := make([]maintenancePeerConfig, 0, len(nodes))
	for peerID, raw := range nodes {
		if peerID == nodeID {
			continue
		}
		var doc maintNodeDoc
		if json.Unmarshal(raw, &doc) != nil || strings.TrimSpace(doc.MaintenancePublicKey) == "" || strings.TrimSpace(doc.MaintenanceTunnelAddress) == "" {
			continue
		}
		addr, err := netip.ParseAddr(doc.MaintenanceTunnelAddress)
		if err != nil || !addr.Is4() {
			continue
		}
		endpoint := resolveMaintenancePeerEndpoint(doc)
		peers = append(peers, maintenancePeerConfig{
			NodeID:              peerID,
			PublicKey:           doc.MaintenancePublicKey,
			TunnelAddress:       addr.String(),
			AllowedIPs:          []string{addr.String() + "/32"},
			Endpoint:            endpoint,
			LocalAddresses:      doc.LocalAddresses,
			PersistentKeepalive: defaultMaintenanceKeepalive,
			Bastion:             doc.MaintenanceBastion,
		})
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].NodeID < peers[j].NodeID })

	writeJSON(w, http.StatusOK, maintenanceNodeConfigResponse{
		Version:              1,
		NetworkID:            networkID,
		MaintenanceNetworkID: maintID,
		CIDR:                 maintMeta.CIDR,
		NodeID:               nodeID,
		TunnelAddress:        self.MaintenanceTunnelAddress,
		ListenPort:           self.MaintenanceListenPort,
		Bastion:              self.MaintenanceBastion,
		DesiredState:         self.MaintenanceDesiredState,
		Peers:                peers,
	})
}

func (a *API) startNodeMaintenance(w http.ResponseWriter, r *http.Request) {
	a.setNodeMaintenanceDesiredState(w, r, "running")
}

func (a *API) stopNodeMaintenance(w http.ResponseWriter, r *http.Request) {
	a.setNodeMaintenanceDesiredState(w, r, "stopped")
}

func (a *API) setNodeMaintenanceDesiredState(w http.ResponseWriter, r *http.Request, desiredState string) {
	networkID, nodeID := chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID")
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		writeError(w, http.StatusBadRequest, "networkID and nodeID are invalid")
		return
	}
	store, ok := a.store.(MaintenanceDesiredStateStore)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "maintenance control is unavailable in this store")
		return
	}
	err := store.PatchNodeMaintenanceDesiredState(r.Context(), networkID, nodeID, desiredState)
	if errors.Is(err, configstore.ErrNotFound) {
		writeError(w, http.StatusNotFound, "node registration not found")
		return
	}
	if errors.Is(err, noderegistration.ErrInvalidRegistration) {
		writeErrorCode(w, http.StatusConflict, "maintenance_not_configured", "node has not registered a maintenance key")
		return
	}
	if err != nil {
		a.logger.ErrorContext(r.Context(), "set node maintenance desired state", "network_id", networkID, "node_id", nodeID, "error", err)
		writeError(w, http.StatusInternalServerError, "could not update maintenance desired state")
		return
	}
	if a.logger != nil {
		a.logger.InfoContext(r.Context(), "maintenance desired state updated", "network_id", networkID, "node_id", nodeID, "desired_state", desiredState)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":                   1,
		"network_id":                networkID,
		"node_id":                   nodeID,
		"maintenance_desired_state": desiredState,
	})
}

type maintEndpointCandidate struct {
	Endpoint          string `json:"endpoint"`
	WireGuardEndpoint string `json:"wireguard_endpoint"`
}

type maintNodeDoc struct {
	PublicEndpoint           string                  `json:"public_endpoint"`
	EndpointCandidate        *maintEndpointCandidate `json:"endpoint_candidate"`
	LocalAddresses           []string                `json:"local_addresses"`
	MaintenancePublicKey     string                  `json:"maintenance_public_key"`
	MaintenanceEndpoint      string                  `json:"maintenance_endpoint"`
	MaintenanceTunnelAddress string                  `json:"maintenance_tunnel_address"`
	MaintenanceListenPort    int                     `json:"maintenance_listen_port"`
	MaintenanceBastion       bool                    `json:"maintenance_bastion"`
	MaintenanceActive        bool                    `json:"maintenance_active"`
	MaintenanceDesiredState  string                  `json:"maintenance_desired_state"`
}

func resolveMaintenancePeerEndpoint(doc maintNodeDoc) string {
	if doc.MaintenanceEndpoint != "" {
		if ap, err := netip.ParseAddrPort(doc.MaintenanceEndpoint); err == nil && ap.Port() > 0 {
			return ap.String()
		}
	}
	if doc.EndpointCandidate != nil {
		if ep := maintenancePeerEndpoint(doc.EndpointCandidate.WireGuardEndpoint, doc.MaintenanceListenPort); ep != "" {
			return ep
		}
		if ep := maintenancePeerEndpoint(doc.EndpointCandidate.Endpoint, doc.MaintenanceListenPort); ep != "" {
			return ep
		}
	}
	return maintenancePeerEndpoint(doc.PublicEndpoint, doc.MaintenanceListenPort)
}

func maintenancePeerEndpoint(publicEndpoint string, maintPort int) string {
	if publicEndpoint == "" || maintPort <= 0 || maintPort > 65535 {
		return ""
	}
	ap, err := netip.ParseAddrPort(publicEndpoint)
	if err != nil {
		return ""
	}
	return netip.AddrPortFrom(ap.Addr(), uint16(maintPort)).String()
}

func findMaintenanceBastion(nodes map[string]json.RawMessage, targetNodeID string) (string, bool) {
	ids := make([]string, 0, len(nodes))
	for id := range nodes {
		if id != targetNodeID {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		var doc maintNodeDoc
		if json.Unmarshal(nodes[id], &doc) != nil {
			continue
		}
		if doc.MaintenanceBastion && strings.TrimSpace(doc.MaintenancePublicKey) != "" && strings.TrimSpace(doc.MaintenanceTunnelAddress) != "" {
			return id, true
		}
	}
	return "", false
}
