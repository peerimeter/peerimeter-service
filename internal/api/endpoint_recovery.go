package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/peerimeter/peerimeter-service/internal/configstore"
	"github.com/peerimeter/peerimeter-service/internal/endpointaudit"
	"github.com/peerimeter/peerimeter-service/internal/networking"
	"github.com/peerimeter/peerimeter-service/internal/noderegistration"
)

const (
	recoveryLeadTime = 20 * time.Second
	recoveryWindow   = 35 * time.Second
)

type endpointRecoveryOffer struct {
	AttemptID         string    `json:"attempt_id"`
	PeerID            string    `json:"peer_id"`
	OwnRevision       string    `json:"endpoint_revision,omitempty"`
	PeerRevision      string    `json:"peer_endpoint_revision,omitempty"`
	PeerEndpoint      string    `json:"peer_endpoint,omitempty"`
	StartsAt          time.Time `json:"starts_at"`
	EndsAt            time.Time `json:"ends_at"`
	PreviousAttemptID string    `json:"previous_attempt_id,omitempty"`
}

func (a *API) endpointRecovery(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.store.(peerHealthStore); !ok {
		writeError(w, http.StatusNotFound, "endpoint recovery requires PostgreSQL")
		return
	}
	networkID, nodeID := chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID")
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		writeError(w, http.StatusBadRequest, "networkID and nodeID are invalid")
		return
	}
	nodes, err := a.store.ListRegisteredNodes(r.Context(), networkID)
	if err != nil {
		if errors.Is(err, configstore.ErrNotFound) {
			writeError(w, http.StatusNotFound, "network not found")
		} else {
			a.logger.ErrorContext(r.Context(), "read recovery registrations", "error", err)
			writeError(w, http.StatusInternalServerError, "could not read endpoint recovery")
		}
		return
	}
	if _, exists := nodes[nodeID]; !exists {
		writeError(w, http.StatusNotFound, "node not registered")
		return
	}
	now := time.Now().UTC()
	offers := activeRecoveryOffers(networkID, nodeID, nodes, now)
	requested := make([]endpointaudit.Event, 0, len(offers))
	for _, offer := range offers {
		event := endpointaudit.Event{
			Version: 1, Kind: "attempt_requested", Origin: "service", NetworkID: networkID,
			NodeID: nodeID, PeerID: offer.PeerID, OccurredAt: now, AttemptID: offer.AttemptID,
			Revision: offer.OwnRevision, PeerRevision: offer.PeerRevision,
		}
		event.EventID = endpointaudit.StableID("attempt-requested", offer.AttemptID)
		if event.NodeID > event.PeerID {
			event.NodeID, event.PeerID = event.PeerID, event.NodeID
			event.Revision, event.PeerRevision = event.PeerRevision, event.Revision
		}
		requested = append(requested, event)
	}
	a.recordAudit(r.Context(), networkID, requested...)
	responseNow := time.Now().UTC()
	offers = activeRecoveryOffers(networkID, nodeID, nodes, responseNow)
	delivered := make([]endpointaudit.Event, 0, len(offers))
	livePeers := make(map[string]bool, len(offers))
	for _, offer := range offers {
		if offer.PeerEndpoint != "" {
			livePeers[offer.PeerID] = true
		}
		delivered = append(delivered, endpointaudit.Event{
			Version: 1, Kind: "attempt_delivered", Origin: "service", NetworkID: networkID,
			NodeID: nodeID, PeerID: offer.PeerID, OccurredAt: responseNow, AttemptID: offer.AttemptID,
			Revision: offer.OwnRevision, PeerRevision: offer.PeerRevision,
			EventID: endpointaudit.StableID("attempt-delivered", offer.AttemptID, nodeID),
		})
	}
	a.recordAudit(r.Context(), networkID, delivered...)
	var history []endpointRecoveryOffer
	if r.URL.Query().Get("history") == "1" {
		for _, hint := range a.previousRecoveryOffers(r.Context(), networkID, nodeID, nodes, responseNow) {
			if !livePeers[hint.PeerID] {
				history = append(history, hint)
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		Version int                     `json:"version"`
		Now     time.Time               `json:"server_time"`
		Offers  []endpointRecoveryOffer `json:"offers"`
		History []endpointRecoveryOffer `json:"revalidation_offers,omitempty"`
	}{1, responseNow, offers, history})
}

func (a *API) previousRecoveryOffers(ctx context.Context, networkID, nodeID string, nodes map[string]json.RawMessage, now time.Time) []endpointRecoveryOffer {
	store, ok := a.store.(interface {
		PreviouslyVerified(context.Context, string, string, time.Time) ([]endpointaudit.Event, error)
	})
	if !ok {
		return nil
	}
	verified, err := store.PreviouslyVerified(ctx, networkID, nodeID, now.Add(-24*time.Hour))
	if err != nil {
		a.logger.WarnContext(ctx, "read previous endpoint verification", "network_id", networkID, "error", err)
		return nil
	}
	registrations := currentHealthRegistrations(nodes)
	var offers []endpointRecoveryOffer
	for _, path := range verified {
		owner, peer := registrations[nodeID], registrations[path.PeerID]
		if owner.PublicKey == "" || peer.PublicKey == "" || path.NodeKeyID != endpointaudit.StableID(owner.PublicKey) ||
			path.PeerKeyID != endpointaudit.StableID(peer.PublicKey) || path.Handshake.Before(owner.RegisteredAt) ||
			path.Handshake.Before(peer.RegisteredAt) || path.Endpoint == "" {
			continue
		}
		offers = append(offers, endpointRecoveryOffer{
			AttemptID:         endpointaudit.StableID("revalidation", networkID, nodeID, path.AttemptID, now.Format(time.RFC3339Nano)),
			PreviousAttemptID: path.AttemptID, PeerID: path.PeerID, OwnRevision: path.Revision, PeerRevision: path.PeerRevision,
			PeerEndpoint: path.Endpoint, StartsAt: now, EndsAt: now.Add(20 * time.Second),
		})
	}
	return offers
}

func activeRecoveryOffers(networkID, nodeID string, nodes map[string]json.RawMessage, now time.Time) []endpointRecoveryOffer {
	offers := []endpointRecoveryOffer{}
	self := readEndpointCandidate(nodes[nodeID])
	for id, raw := range nodes {
		if id == nodeID {
			continue
		}
		peer := readEndpointCandidate(raw)
		base := self.ReceivedAt
		if peer.ReceivedAt.After(base) {
			base = peer.ReceivedAt
		}
		if base.IsZero() || !now.Before(base.Add(recoveryLeadTime+recoveryWindow)) {
			continue
		}
		left, right := nodeID+":"+self.Revision, id+":"+peer.Revision
		if left > right {
			left, right = right, left
		}
		hash := sha256.Sum256([]byte(strings.Join([]string{networkID, left, right}, "\x00")))
		start := base.Add(recoveryLeadTime)
		peerEndpoint := peer.WireGuardEndpoint
		if !now.Before(peer.ReceivedAt.Add(recoveryLeadTime + recoveryWindow)) {
			peerEndpoint = ""
		}
		offers = append(offers, endpointRecoveryOffer{
			AttemptID: hex.EncodeToString(hash[:16]), PeerID: id, OwnRevision: self.Revision,
			PeerRevision: peer.Revision, PeerEndpoint: peerEndpoint, StartsAt: start, EndsAt: start.Add(recoveryWindow),
		})
	}
	slices.SortFunc(offers, func(a, b endpointRecoveryOffer) int { return strings.Compare(a.PeerID, b.PeerID) })
	return offers
}

func readEndpointCandidate(raw json.RawMessage) noderegistration.AdvertisedCandidate {
	var registration struct {
		Candidate noderegistration.AdvertisedCandidate `json:"endpoint_candidate"`
	}
	if json.Unmarshal(raw, &registration) != nil || registration.Candidate.Revision == "" {
		return noderegistration.AdvertisedCandidate{}
	}
	return registration.Candidate
}
