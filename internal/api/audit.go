package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/peerimeter/peerimeter-service/internal/configstore"
	"github.com/peerimeter/peerimeter-service/internal/endpointaudit"
	"github.com/peerimeter/peerimeter-service/internal/networking"
)

type auditStore interface {
	AppendAudit(context.Context, string, []endpointaudit.Event) error
	QueryAudit(context.Context, endpointaudit.Query) (endpointaudit.Page, error)
}

type reportedEvent struct {
	EventID           string    `json:"event_id"`
	Kind              string    `json:"kind"`
	PeerID            string    `json:"peer_node_id,omitempty"`
	OccurredAt        time.Time `json:"occurred_at"`
	SyncID            string    `json:"sync_id,omitempty"`
	AttemptID         string    `json:"attempt_id,omitempty"`
	PreviousAttemptID string    `json:"previous_attempt_id,omitempty"`
	Revision          string    `json:"endpoint_revision,omitempty"`
	PeerRevision      string    `json:"peer_endpoint_revision,omitempty"`
	Result            string    `json:"result,omitempty"`
	State             string    `json:"state,omitempty"`
	PreviousState     string    `json:"previous_state,omitempty"`
	Evidence          string    `json:"evidence,omitempty"`
	Handshake         time.Time `json:"handshake_at,omitzero"`
	Endpoint          string    `json:"endpoint,omitempty"`
	NodePublicKey     string    `json:"node_public_key,omitempty"`
	PeerPublicKey     string    `json:"peer_public_key,omitempty"`
}

func (a *API) putAuditEvents(w http.ResponseWriter, r *http.Request) {
	store, ok := a.store.(auditStore)
	networkID, nodeID := chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID")
	if !ok {
		writeError(w, http.StatusNotFound, "endpoint audit requires PostgreSQL")
		return
	}
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		writeError(w, http.StatusBadRequest, "networkID and nodeID are invalid")
		return
	}
	var report struct {
		Version int             `json:"version"`
		Events  []reportedEvent `json:"events"`
	}
	if !a.decodeJSONOrWriteError(w, r, &report, "audit events are invalid") {
		return
	}
	if report.Version != 1 || len(report.Events) == 0 || len(report.Events) > 128 {
		writeError(w, http.StatusBadRequest, "audit batch is invalid")
		return
	}
	nodes, err := a.store.ListRegisteredNodes(r.Context(), networkID)
	if err != nil {
		a.writeAuditError(w, r, err)
		return
	}
	if nodes[nodeID] == nil {
		writeError(w, http.StatusNotFound, "node not registered")
		return
	}
	events := make([]endpointaudit.Event, 0, len(report.Events))
	now := time.Now()
	registrations := currentHealthRegistrations(nodes)
	for _, report := range report.Events {
		if !validReportedEvent(report, nodeID, now) {
			writeError(w, http.StatusBadRequest, "audit event is invalid")
			return
		}
		if report.PeerID != "" && nodes[report.PeerID] == nil {
			continue
		}
		event := endpointaudit.Event{
			Version: 1, EventID: report.EventID, Kind: report.Kind, Origin: "agent", NetworkID: networkID, NodeID: nodeID,
			PeerID: report.PeerID, OccurredAt: report.OccurredAt.UTC(), SyncID: report.SyncID, AttemptID: report.AttemptID, PreviousAttemptID: report.PreviousAttemptID,
			Revision: report.Revision, PeerRevision: report.PeerRevision, Result: report.Result, State: report.State,
			PreviousState: report.PreviousState, Evidence: report.Evidence, Handshake: report.Handshake.UTC(), Endpoint: report.Endpoint,
		}
		if event.Kind == "peer_health_changed" || event.Kind == "peer_verification_reported" {
			event.Direction = "node_to_peer"
		}
		if event.Kind == "peer_verification_reported" && report.NodePublicKey != "" && report.PeerPublicKey != "" {
			owner, peer := registrations[nodeID], registrations[event.PeerID]
			keysMatch := owner.PublicKey == report.NodePublicKey && peer.PublicKey == report.PeerPublicKey
			if event.Result == "verified" && (!keysMatch || event.Handshake.Before(owner.RegisteredAt) || event.Handshake.Before(peer.RegisteredAt)) {
				continue
			}
			if keysMatch {
				event.NodeKeyID = endpointaudit.StableID(report.NodePublicKey)
				event.PeerKeyID = endpointaudit.StableID(report.PeerPublicKey)
			}
		}
		events = append(events, event)
	}
	if err := store.AppendAudit(r.Context(), networkID, events); err != nil {
		if errors.Is(err, endpointaudit.ErrRateLimited) {
			writeError(w, http.StatusTooManyRequests, "audit ingestion limit reached")
		} else {
			a.writeAuditError(w, r, err)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func validReportedEvent(event reportedEvent, nodeID string, now time.Time) bool {
	if !endpointaudit.ValidID(event.EventID) ||
		event.OccurredAt.Before(now.Add(-24*time.Hour)) || event.OccurredAt.After(now.Add(5*time.Minute)) ||
		(event.SyncID != "" && !endpointaudit.ValidID(event.SyncID)) ||
		(event.AttemptID != "" && !endpointaudit.ValidID(event.AttemptID)) ||
		(event.PreviousAttemptID != "" && !endpointaudit.ValidID(event.PreviousAttemptID)) ||
		!validRevision(event.Revision) || !validRevision(event.PeerRevision) ||
		(event.PeerID != "" && (event.PeerID == nodeID || !networking.ValidID(event.PeerID))) ||
		!validPublicEndpoint(event.Endpoint) || event.Handshake.After(event.OccurredAt) {
		return false
	}
	states := []string{"unknown", "healthy", "degraded"}
	if (event.State != "" && !slices.Contains(states, event.State)) ||
		(event.PreviousState != "" && !slices.Contains(states, event.PreviousState)) ||
		!slices.Contains([]string{"", "recent_handshake", "unanswered_outbound_traffic", "insufficient_evidence", "no_endpoint", "interface_down"}, event.Evidence) {
		return false
	}
	switch event.Kind {
	case "sync_started":
		return event.SyncID != "" && event.Result == ""
	case "sync_finished":
		return event.SyncID != "" && slices.Contains([]string{"applied", "registration_failed", "peer_fetch_failed", "reconcile_failed", "underlay_unavailable"}, event.Result)
	case "peer_health_changed":
		return event.PeerID != "" && event.State != "" && event.Evidence != "" && event.Result == ""
	case "attempt_started", "attempt_retry_requested", "attempt_timed_out", "attempt_cancelled":
		return event.PeerID != "" && event.AttemptID != "" && event.Result == ""
	case "peer_verification_reported":
		return event.PeerID != "" &&
			((event.Result == "verified" && !event.Handshake.IsZero() && event.Endpoint != "" &&
				validWireGuardKey(event.NodePublicKey) && validWireGuardKey(event.PeerPublicKey)) ||
				slices.Contains([]string{"unverified", "cancelled", "reconcile_failed", "unsupported"}, event.Result))
	case "recovery_finished":
		return slices.Contains([]string{"candidate_registered", "candidate_retained", "stun_failed", "registration_failed"}, event.Result)
	default:
		return false
	}
}

func validRevision(value string) bool {
	if value == "" {
		return true
	}
	if len(value) != 26 {
		return false
	}
	for _, ch := range value {
		if (ch < 'A' || ch > 'Z') && (ch < '2' || ch > '7') {
			return false
		}
	}
	return true
}

func (a *API) getAuditEvents(w http.ResponseWriter, r *http.Request) {
	store, ok := a.store.(auditStore)
	if !ok {
		writeError(w, http.StatusNotFound, "endpoint audit requires PostgreSQL")
		return
	}
	values := r.URL.Query()
	query := endpointaudit.Query{NetworkID: chi.URLParam(r, "networkID"), NodeID: values.Get("node_id"), PeerID: values.Get("peer_id"), Descending: values.Get("order") == "desc", Limit: endpointaudit.MaxPage}
	now := time.Now().UTC()
	retentionCutoff := now.Add(-endpointaudit.Retention)
	hasCursor := values.Get("after") != "" || values.Get("before") != "" || values.Get("until") != ""
	from, fromErr := time.Parse(time.RFC3339Nano, values.Get("from"))
	to, toErr := time.Parse(time.RFC3339Nano, values.Get("to"))
	if fromErr != nil || toErr != nil || !from.Before(to) || to.Sub(from) > endpointaudit.MaxRange ||
		(!hasCursor && from.Before(retentionCutoff)) || to.After(now.Add(time.Minute)) ||
		(values.Get("order") != "" && values.Get("order") != "asc" && values.Get("order") != "desc") ||
		!networking.ValidID(query.NetworkID) || (query.NodeID != "" && !networking.ValidID(query.NodeID)) ||
		(query.PeerID != "" && (query.NodeID == "" || !networking.ValidID(query.PeerID) || query.PeerID == query.NodeID)) {
		writeError(w, http.StatusBadRequest, "audit query requires a valid network and UTC range of at most seven days")
		return
	}
	query.From, query.To = from.UTC(), to.UTC()
	if query.From.Before(retentionCutoff) {
		query.From = retentionCutoff
	}
	for key, destination := range map[string]*int64{"after": &query.After, "before": &query.Before, "until": &query.Until} {
		if raw := values.Get(key); raw != "" {
			parsed, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || parsed < 0 {
				writeError(w, http.StatusBadRequest, "audit cursor is invalid")
				return
			}
			*destination = parsed
		}
	}
	if (query.After != 0 && query.Before != 0) ||
		(query.Descending && query.After != 0) || (!query.Descending && query.Before != 0) ||
		(query.Until != 0 && (query.Until < query.After || query.Before > query.Until)) {
		writeError(w, http.StatusBadRequest, "audit cursor is invalid")
		return
	}
	page, err := store.QueryAudit(r.Context(), query)
	if err != nil {
		a.logger.ErrorContext(r.Context(), "query endpoint audit", "error", err)
		writeError(w, http.StatusInternalServerError, "could not read endpoint audit")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, page)
}

func auditRequestContext(r *http.Request) context.Context {
	syncID := r.Header.Get(endpointaudit.SyncHeader)
	if endpointaudit.ValidID(syncID) {
		return endpointaudit.WithSyncID(r.Context(), syncID)
	}
	return r.Context()
}

func (a *API) writeAuditError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, configstore.ErrNotFound) {
		writeError(w, http.StatusNotFound, "network or node not registered")
		return
	}
	a.logger.ErrorContext(r.Context(), "endpoint audit storage", "error", err)
	writeError(w, http.StatusInternalServerError, "could not access endpoint audit")
}

func (a *API) recordAudit(ctx context.Context, networkID string, events ...endpointaudit.Event) {
	if store, ok := a.store.(auditStore); ok && len(events) > 0 {
		writeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := store.AppendAudit(writeCtx, networkID, events); err != nil {
			a.logger.WarnContext(ctx, "record endpoint audit", "network_id", networkID, "error", err)
		}
	}
}
