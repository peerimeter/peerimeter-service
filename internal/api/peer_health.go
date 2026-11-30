package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/peerimeter/peerimeter-service/internal/configstore"
	"github.com/peerimeter/peerimeter-service/internal/networking"
	"github.com/peerimeter/peerimeter-service/internal/peerhealth"
)

type peerHealthStore interface {
	PutPeerHealth(context.Context, string, peerhealth.Received) error
	ListPeerHealth(context.Context, string, time.Time) ([]peerhealth.Received, error)
}

type healthRegistration struct {
	PublicKey    string    `json:"public_key"`
	RegisteredAt time.Time `json:"registered_at"`
}

func currentHealthRegistrations(nodes map[string]json.RawMessage) map[string]healthRegistration {
	registrations := make(map[string]healthRegistration, len(nodes))
	for id, raw := range nodes {
		var registration healthRegistration
		if json.Unmarshal(raw, &registration) == nil && registration.PublicKey != "" {
			registrations[id] = registration
		}
	}
	return registrations
}

func (a *API) putPeerHealth(w http.ResponseWriter, r *http.Request) {
	networkID, nodeID := chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID")
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		writeError(w, http.StatusBadRequest, "networkID and nodeID are invalid")
		return
	}
	store, ok := a.store.(peerHealthStore)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "peer health is unavailable")
		return
	}
	var report peerhealth.Report
	if !a.decodeJSONOrWriteError(w, r, &report, "peer health report is invalid") {
		return
	}
	now := time.Now().UTC()
	if !validPeerHealth(report, nodeID, now) {
		writeError(w, http.StatusBadRequest, "peer health report is invalid")
		return
	}
	nodes, err := a.store.ListRegisteredNodes(r.Context(), networkID)
	if err != nil || nodes[nodeID] == nil {
		if err == nil {
			err = configstore.ErrNotFound
		}
		a.writePeerHealthError(w, r, err)
		return
	}
	registrations := currentHealthRegistrations(nodes)
	if registrations[nodeID].PublicKey != report.PublicKey {
		writeError(w, http.StatusConflict, "reporting node public key does not match its registration")
		return
	}
	paths := report.Paths[:0]
	for _, path := range report.Paths {
		if registration, ok := registrations[path.PeerID]; ok && registration.PublicKey == path.PublicKey {
			paths = append(paths, path)
		}
	}
	report.Paths = paths
	report.ObservedAt = report.ObservedAt.UTC()
	if err := store.PutPeerHealth(r.Context(), networkID, peerhealth.Received{Report: report, NodeID: nodeID, ReceivedAt: now}); err != nil {
		a.writePeerHealthError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) listPeerHealth(w http.ResponseWriter, r *http.Request) {
	networkID := chi.URLParam(r, "networkID")
	if !networking.ValidID(networkID) {
		writeError(w, http.StatusBadRequest, "networkID is invalid")
		return
	}
	store, ok := a.store.(peerHealthStore)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "peer health is unavailable")
		return
	}
	nodes, err := a.store.ListRegisteredNodes(r.Context(), networkID)
	if err != nil {
		a.writePeerHealthError(w, r, err)
		return
	}
	now := time.Now().UTC()
	reports, err := store.ListPeerHealth(r.Context(), networkID, now.Add(-peerhealth.Lifetime))
	if err != nil {
		a.writePeerHealthError(w, r, err)
		return
	}
	result := make([]peerhealth.Received, 0, len(reports))
	registrations := currentHealthRegistrations(nodes)
	current := func(nodeID, key string, observedAt time.Time) bool {
		registration, exists := registrations[nodeID]
		return exists && registration.PublicKey == key && !observedAt.Before(registration.RegisteredAt)
	}
	for _, report := range reports {
		if !current(report.NodeID, report.PublicKey, report.ObservedAt) || report.ObservedAt.Before(now.Add(-peerhealth.Lifetime)) {
			continue
		}
		paths := make([]peerhealth.Path, 0, len(report.Paths))
		for _, path := range report.Paths {
			if !current(path.PeerID, path.PublicKey, report.ObservedAt) {
				continue
			}
			if path.State == "healthy" && (path.LastVerifiedHandshake.Before(now.Add(-peerhealth.VerificationWindow)) ||
				path.LastVerifiedHandshake.Before(registrations[report.NodeID].RegisteredAt) ||
				path.LastVerifiedHandshake.Before(registrations[path.PeerID].RegisteredAt)) {
				path.State, path.Evidence = "unknown", "verification_expired"
			}
			path.PublicKey = ""
			paths = append(paths, path)
		}
		report.Paths = paths
		report.PublicKey = ""
		result = append(result, report)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		Version int                   `json:"version"`
		Now     time.Time             `json:"server_time"`
		Reports []peerhealth.Received `json:"reports"`
	}{1, now, result})
}

func validPeerHealth(report peerhealth.Report, nodeID string, now time.Time) bool {
	if report.Version != 1 || !validWireGuardKey(report.PublicKey) || report.Paths == nil || len(report.Paths) > 1023 ||
		report.ObservedAt.Before(now.Add(-peerhealth.Lifetime)) || report.ObservedAt.After(now.Add(10*time.Second)) {
		return false
	}
	seen := make(map[string]bool, len(report.Paths))
	for _, path := range report.Paths {
		if path.PeerID == nodeID || !networking.ValidID(path.PeerID) || seen[path.PeerID] ||
			!validWireGuardKey(path.PublicKey) ||
			path.LastVerifiedHandshake.After(report.ObservedAt) || !validPathHealth(path, report.ObservedAt) {
			return false
		}
		seen[path.PeerID] = true
	}
	return true
}

func validPathHealth(path peerhealth.Path, observedAt time.Time) bool {
	switch path.State {
	case "healthy":
		return path.Evidence == "recent_handshake" && !path.LastVerifiedHandshake.IsZero() &&
			observedAt.Sub(path.LastVerifiedHandshake) <= peerhealth.VerificationWindow
	case "degraded":
		return path.Evidence == "unanswered_outbound_traffic"
	case "unknown":
		return path.Evidence == "insufficient_evidence" || path.Evidence == "no_endpoint" || path.Evidence == "interface_down"
	default:
		return false
	}
}

func (a *API) writePeerHealthError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, configstore.ErrNotFound) {
		writeError(w, http.StatusNotFound, "network or node not registered")
		return
	}
	a.logger.ErrorContext(r.Context(), "peer health storage", "error", err)
	writeError(w, http.StatusInternalServerError, "could not access peer health")
}
