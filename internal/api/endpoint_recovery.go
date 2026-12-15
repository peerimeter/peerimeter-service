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
	"github.com/peerimeter/peerimeter-service/internal/peerhealth"
)

const (
	recoveryLeadTime = 20 * time.Second
	recoveryWindow   = 35 * time.Second
)

type endpointRecoveryRegistrationStore interface {
	ListEndpointRecoveryRegistrations(context.Context, string) (map[string]json.RawMessage, error)
}

type endpointRecoveryOffer struct {
	AttemptID         string    `json:"attempt_id"`
	PeerID            string    `json:"peer_id"`
	OwnRevision       string    `json:"endpoint_revision,omitempty"`
	PeerRevision      string    `json:"peer_endpoint_revision,omitempty"`
	PeerEndpoint      string    `json:"peer_endpoint,omitempty"`
	StartsAt          time.Time `json:"starts_at"`
	EndsAt            time.Time `json:"ends_at"`
	PreviousAttemptID string    `json:"previous_attempt_id,omitempty"`
	DelayedAttemptID  string    `json:"delayed_attempt_id,omitempty"`
	CompletedAt       time.Time `json:"previous_completed_at,omitzero"`
	DelayedEndpoint   string    `json:"delayed_endpoint,omitempty"`
}

func (a *API) endpointRecovery(w http.ResponseWriter, r *http.Request) {
	healthStore, ok := a.store.(peerHealthStore)
	if !ok {
		writeError(w, http.StatusNotFound, "endpoint recovery requires PostgreSQL")
		return
	}
	networkID, nodeID := chi.URLParam(r, "networkID"), chi.URLParam(r, "nodeID")
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		writeError(w, http.StatusBadRequest, "networkID and nodeID are invalid")
		return
	}
	nodes, err := endpointRecoveryRegistrations(r.Context(), a.store, networkID)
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
	healthReports, err := endpointRecoveryHealthReports(r.Context(), healthStore, networkID, nodeID, now.Add(-peerhealth.Lifetime))
	if err != nil {
		a.logger.ErrorContext(r.Context(), "read peer observations for endpoint recovery", "network_id", networkID, "error", err)
		writeError(w, http.StatusInternalServerError, "could not read endpoint recovery")
		return
	}
	observedEndpoints := peerObservedEndpoints(nodeID, nodes, healthReports, now)
	offers := activeRecoveryOffers(networkID, nodeID, nodes, observedEndpoints, now)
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
	observedEndpoints = peerObservedEndpoints(nodeID, nodes, healthReports, responseNow)
	offers = activeRecoveryOffers(networkID, nodeID, nodes, observedEndpoints, responseNow)
	livePeers := make(map[string]bool, len(offers))
	for _, offer := range offers {
		if offer.PeerEndpoint != "" {
			livePeers[offer.PeerID] = true
		}
	}
	var history []endpointRecoveryOffer
	if r.URL.Query().Get("history") == "1" {
		for _, hint := range a.previousRecoveryOffers(r.Context(), networkID, nodeID, nodes, responseNow) {
			if hint.DelayedAttemptID != "" {
				offers = slices.DeleteFunc(offers, func(offer endpointRecoveryOffer) bool { return offer.PeerID == hint.PeerID })
				history = append(history, hint)
			} else if !livePeers[hint.PeerID] {
				history = append(history, hint)
			}
		}
	}
	delivered := make([]endpointaudit.Event, 0, len(offers))
	for _, offer := range offers {
		delivered = append(delivered, endpointaudit.Event{
			Version: 1, Kind: "attempt_delivered", Origin: "service", NetworkID: networkID,
			NodeID: nodeID, PeerID: offer.PeerID, OccurredAt: responseNow, AttemptID: offer.AttemptID,
			Revision: offer.OwnRevision, PeerRevision: offer.PeerRevision,
			EventID: endpointaudit.StableID("attempt-delivered", offer.AttemptID, nodeID),
		})
	}
	a.recordAudit(r.Context(), networkID, delivered...)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		Version int                     `json:"version"`
		Now     time.Time               `json:"server_time"`
		Offers  []endpointRecoveryOffer `json:"offers"`
		History []endpointRecoveryOffer `json:"revalidation_offers,omitempty"`
	}{1, responseNow, offers, history})
}

func endpointRecoveryHealthReports(ctx context.Context, store peerHealthStore, networkID, nodeID string, since time.Time) ([]peerhealth.Received, error) {
	if nodeStore, ok := store.(peerHealthNodeStore); ok {
		return nodeStore.ListPeerHealthForNode(ctx, networkID, nodeID, since)
	}
	return store.ListPeerHealth(ctx, networkID, since)
}

func endpointRecoveryRegistrations(ctx context.Context, store ConfigStore, networkID string) (map[string]json.RawMessage, error) {
	if projectionStore, ok := store.(endpointRecoveryRegistrationStore); ok {
		return projectionStore.ListEndpointRecoveryRegistrations(ctx, networkID)
	}
	return store.ListRegisteredNodes(ctx, networkID)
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
	retryStore, ok := a.store.(interface {
		PreviouslyUnverified(context.Context, string, string, time.Time, endpointaudit.RecoveryFilter) ([]endpointaudit.Event, error)
	})
	if !ok {
		return offers
	}
	filter := recoveryPeerFilter(nodeID, nodes, registrations)
	unverified, err := retryStore.PreviouslyUnverified(ctx, networkID, nodeID, now.Add(-24*time.Hour), filter)
	if err != nil {
		a.logger.WarnContext(ctx, "read previous unverified endpoint recovery", "network_id", networkID, "error", err)
		return offers
	}
	for _, attempt := range unverified {
		if attempt.AttemptID == "" || attempt.PeerID == "" || attempt.Endpoint == "" ||
			attempt.OccurredAt.IsZero() || attempt.OccurredAt.Before(now.Add(-24*time.Hour)) {
			continue
		}
		owner, peer := registrations[nodeID], registrations[attempt.PeerID]
		if owner.PublicKey == "" || peer.PublicKey == "" || attempt.NodeKeyID != endpointaudit.StableID(owner.PublicKey) ||
			attempt.PeerKeyID != endpointaudit.StableID(peer.PublicKey) {
			continue
		}
		selfCandidate, peerCandidate := readEndpointCandidate(nodes[nodeID]), readEndpointCandidate(nodes[attempt.PeerID])
		if selfCandidate.Revision != attempt.Revision || peerCandidate.Revision != attempt.PeerRevision ||
			!validObservedEndpoint(attempt.Endpoint) {
			continue
		}
		newAttemptID := endpointaudit.StableID("recovery-retry", networkID, nodeID, attempt.PeerID, attempt.AttemptID)
		startsAt := attempt.OccurredAt.Add(time.Minute)
		if startsAt.Before(now) {
			startsAt = now
		}
		offers = append(offers, endpointRecoveryOffer{
			AttemptID: newAttemptID, PreviousAttemptID: attempt.AttemptID, DelayedAttemptID: attempt.AttemptID,
			PeerID: attempt.PeerID, OwnRevision: attempt.Revision, PeerRevision: attempt.PeerRevision,
			PeerEndpoint: attempt.Endpoint, DelayedEndpoint: attempt.Endpoint, CompletedAt: attempt.OccurredAt,
			StartsAt: startsAt, EndsAt: startsAt.Add(20 * time.Second),
		})
	}
	return offers
}

func recoveryPeerFilter(nodeID string, nodes map[string]json.RawMessage, registrations map[string]healthRegistration) endpointaudit.RecoveryFilter {
	owner := registrations[nodeID]
	filter := endpointaudit.RecoveryFilter{
		NodeKeyID: endpointaudit.StableID(owner.PublicKey),
		Peers:     make(map[string]endpointaudit.RecoveryPeerFilter, len(registrations)),
	}
	ownerRevision := readEndpointCandidate(nodes[nodeID]).Revision
	for peerID, peer := range registrations {
		if peerID == nodeID || peer.PublicKey == "" {
			continue
		}
		filter.Peers[peerID] = endpointaudit.RecoveryPeerFilter{
			PeerKeyID: endpointaudit.StableID(peer.PublicKey), EndpointRevision: ownerRevision,
			PeerRevision: readEndpointCandidate(nodes[peerID]).Revision,
		}
	}
	return filter
}

type peerEndpointObservation struct {
	Endpoint      string
	ReceivedAt    time.Time
	LastHandshake time.Time
}

func peerObservedEndpoints(nodeID string, nodes map[string]json.RawMessage, reports []peerhealth.Received, now time.Time) map[string]peerEndpointObservation {
	registrations := currentHealthRegistrations(nodes)
	reporter, ok := registrations[nodeID]
	if !ok {
		return nil
	}

	observed := make(map[string]peerEndpointObservation)
	for _, report := range reports {
		if report.NodeID != nodeID || report.PublicKey != reporter.PublicKey ||
			report.ObservedAt.Before(now.Add(-peerhealth.Lifetime)) || report.ObservedAt.After(now.Add(10*time.Second)) ||
			report.ObservedAt.Before(reporter.RegisteredAt) || report.ReceivedAt.Before(now.Add(-peerhealth.Lifetime)) ||
			report.ReceivedAt.After(now.Add(10*time.Second)) {
			continue
		}
		for _, path := range report.Paths {
			peer, exists := registrations[path.PeerID]
			if !exists || path.PeerID == nodeID || peer.PublicKey != path.PublicKey ||
				report.ObservedAt.Before(peer.RegisteredAt) || path.State != "healthy" || path.Evidence != "recent_handshake" ||
				path.LastVerifiedHandshake.IsZero() || path.LastVerifiedHandshake.After(report.ObservedAt) ||
				path.LastVerifiedHandshake.Before(now.Add(-peerhealth.VerificationWindow)) ||
				path.LastVerifiedHandshake.Before(reporter.RegisteredAt) || path.LastVerifiedHandshake.Before(peer.RegisteredAt) ||
				!validObservedEndpoint(path.ObservedEndpoint) {
				continue
			}

			previous, exists := observed[path.PeerID]
			if exists && (path.LastVerifiedHandshake.Before(previous.LastHandshake) ||
				path.LastVerifiedHandshake.Equal(previous.LastHandshake) && !report.ReceivedAt.After(previous.ReceivedAt)) {
				continue
			}
			observed[path.PeerID] = peerEndpointObservation{
				Endpoint: path.ObservedEndpoint, ReceivedAt: report.ReceivedAt, LastHandshake: path.LastVerifiedHandshake,
			}
		}
	}
	return observed
}

func activeRecoveryOffers(networkID, nodeID string, nodes map[string]json.RawMessage, observedEndpoints map[string]peerEndpointObservation, now time.Time) []endpointRecoveryOffer {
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
		observation, hasObservation := observedEndpoints[id]
		if hasObservation {
			peerEndpoint = observation.Endpoint
			endpointFreshUntil := observation.ReceivedAt.Add(recoveryLeadTime + recoveryWindow)
			if !now.Before(endpointFreshUntil) || start.Add(recoveryWindow).After(endpointFreshUntil) {
				peerEndpoint = ""
			}
		} else if !now.Before(peer.ReceivedAt.Add(recoveryLeadTime + recoveryWindow)) {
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
