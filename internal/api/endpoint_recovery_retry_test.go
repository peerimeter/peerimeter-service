package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/endpointaudit"
)

type retryHistoryStore struct {
	ConfigStore
	verified   []endpointaudit.Event
	unverified []endpointaudit.Event
}

func (store retryHistoryStore) PreviouslyVerified(context.Context, string, string, time.Time) ([]endpointaudit.Event, error) {
	return store.verified, nil
}

func (store retryHistoryStore) PreviouslyUnverified(context.Context, string, string, time.Time, endpointaudit.RecoveryFilter) ([]endpointaudit.Event, error) {
	return store.unverified, nil
}

func TestPreviousRecoveryOffersRetryRecentUnverifiedAttemptOnce(t *testing.T) {
	now := time.Date(2026, time.December, 6, 12, 0, 0, 0, time.UTC)
	ownerKey, peerKey := testWireGuardKey(1), testWireGuardKey(2)
	nodes := map[string]json.RawMessage{
		"owner": recoveryRegistration(ownerKey, "owner-revision", now.Add(-time.Hour)),
		"peer":  recoveryRegistration(peerKey, "peer-revision", now.Add(-time.Hour)),
	}
	attempt := endpointaudit.Event{
		AttemptID: "0123456789abcdef0123456789abcdef", PeerID: "peer", Revision: "owner-revision",
		PeerRevision: "peer-revision", NodeKeyID: endpointaudit.StableID(ownerKey), PeerKeyID: endpointaudit.StableID(peerKey),
		Endpoint: "8.8.8.8:51820", OccurredAt: now.Add(-time.Minute), Result: "unverified",
	}
	api := &API{
		store:  &retryHistoryStore{unverified: []endpointaudit.Event{attempt}},
		logger: slog.New(slog.NewTextHandler(discardWriter{}, nil)),
	}
	offers := api.previousRecoveryOffers(context.Background(), "network", "owner", nodes, now)
	if len(offers) != 1 {
		t.Fatalf("retry offers = %d, want 1", len(offers))
	}
	offer := offers[0]
	if offer.AttemptID == attempt.AttemptID || offer.PreviousAttemptID != attempt.AttemptID ||
		offer.DelayedAttemptID != attempt.AttemptID || offer.CompletedAt != attempt.OccurredAt ||
		offer.DelayedEndpoint != attempt.Endpoint || offer.OwnRevision != attempt.Revision || offer.PeerRevision != attempt.PeerRevision {
		t.Fatalf("retry offer does not preserve attempt evidence: %+v", offer)
	}
	if !offer.StartsAt.Equal(now) || !offer.EndsAt.Equal(now.Add(20*time.Second)) {
		t.Fatalf("retry window = %s..%s, want immediate 20-second window", offer.StartsAt, offer.EndsAt)
	}
	repeated := api.previousRecoveryOffers(context.Background(), "network", "owner", nodes, now)
	if len(repeated) != 1 || repeated[0].AttemptID != offer.AttemptID {
		t.Fatalf("retry offer was not stable across restart: first=%+v repeated=%+v", offer, repeated)
	}
}

func TestPreviousRecoveryOffersRetryWaitsUntilOneMinute(t *testing.T) {
	now := time.Date(2026, time.December, 6, 12, 0, 0, 0, time.UTC)
	ownerKey, peerKey := testWireGuardKey(1), testWireGuardKey(2)
	nodes := map[string]json.RawMessage{
		"owner": recoveryRegistration(ownerKey, "owner-revision", now.Add(-time.Hour)),
		"peer":  recoveryRegistration(peerKey, "peer-revision", now.Add(-time.Hour)),
	}
	attempt := endpointaudit.Event{
		AttemptID: "0123456789abcdef0123456789abcdef", PeerID: "peer", Revision: "owner-revision",
		PeerRevision: "peer-revision", NodeKeyID: endpointaudit.StableID(ownerKey), PeerKeyID: endpointaudit.StableID(peerKey),
		Endpoint: "8.8.8.8:51820", OccurredAt: now.Add(-30 * time.Second), Result: "unverified",
	}
	api := &API{store: &retryHistoryStore{unverified: []endpointaudit.Event{attempt}}}
	offers := api.previousRecoveryOffers(context.Background(), "network", "owner", nodes, now)
	if len(offers) != 1 || !offers[0].StartsAt.Equal(attempt.OccurredAt.Add(time.Minute)) {
		t.Fatalf("scheduled retry offer = %+v", offers)
	}
}

func TestPreviousRecoveryOffersRejectStaleEndpointRevisions(t *testing.T) {
	now := time.Date(2026, time.December, 6, 12, 0, 0, 0, time.UTC)
	ownerKey, peerKey := testWireGuardKey(1), testWireGuardKey(2)
	nodes := map[string]json.RawMessage{
		"owner": recoveryRegistration(ownerKey, "current-owner-revision", now.Add(-time.Hour)),
		"peer":  recoveryRegistration(peerKey, "peer-revision", now.Add(-time.Hour)),
	}
	attempt := endpointaudit.Event{
		AttemptID: "0123456789abcdef0123456789abcdef", PeerID: "peer", Revision: "old-owner-revision",
		PeerRevision: "peer-revision", NodeKeyID: endpointaudit.StableID(ownerKey), PeerKeyID: endpointaudit.StableID(peerKey),
		Endpoint: "8.8.8.8:51820", OccurredAt: now.Add(-time.Minute), Result: "unverified",
	}
	api := &API{store: &retryHistoryStore{unverified: []endpointaudit.Event{attempt}}}
	if offers := api.previousRecoveryOffers(context.Background(), "network", "owner", nodes, now); len(offers) != 0 {
		t.Fatalf("stale endpoint revision received retry offer: %+v", offers)
	}
}

func TestPreviousRecoveryOffersAllowOneSidedCandidateRevision(t *testing.T) {
	now := time.Date(2026, time.December, 6, 12, 0, 0, 0, time.UTC)
	ownerKey, peerKey := testWireGuardKey(1), testWireGuardKey(2)
	nodes := map[string]json.RawMessage{
		"owner": recoveryRegistration(ownerKey, "", now.Add(-time.Hour)),
		"peer":  recoveryRegistration(peerKey, "peer-revision", now.Add(-time.Hour)),
	}
	attempt := endpointaudit.Event{
		AttemptID: "0123456789abcdef0123456789abcdef", PeerID: "peer", Revision: "",
		PeerRevision: "peer-revision", NodeKeyID: endpointaudit.StableID(ownerKey), PeerKeyID: endpointaudit.StableID(peerKey),
		Endpoint: "8.8.8.8:51820", OccurredAt: now.Add(-time.Minute), Result: "unverified",
	}
	api := &API{store: &retryHistoryStore{unverified: []endpointaudit.Event{attempt}}}
	if offers := api.previousRecoveryOffers(context.Background(), "network", "owner", nodes, now); len(offers) != 1 {
		t.Fatalf("one-sided candidate retry offers = %d, want 1", len(offers))
	}
}

func TestPreviousRecoveryOffersRejectOldCompletion(t *testing.T) {
	now := time.Date(2026, time.December, 6, 12, 0, 0, 0, time.UTC)
	ownerKey, peerKey := testWireGuardKey(1), testWireGuardKey(2)
	nodes := map[string]json.RawMessage{
		"owner": recoveryRegistration(ownerKey, "owner-revision", now.Add(-48*time.Hour)),
		"peer":  recoveryRegistration(peerKey, "peer-revision", now.Add(-48*time.Hour)),
	}
	attempt := endpointaudit.Event{
		AttemptID: "0123456789abcdef0123456789abcdef", PeerID: "peer", Revision: "owner-revision",
		PeerRevision: "peer-revision", NodeKeyID: endpointaudit.StableID(ownerKey), PeerKeyID: endpointaudit.StableID(peerKey),
		Endpoint: "8.8.8.8:51820", OccurredAt: now.Add(-24*time.Hour - time.Second), Result: "unverified",
	}
	api := &API{store: &retryHistoryStore{unverified: []endpointaudit.Event{attempt}}}
	if offers := api.previousRecoveryOffers(context.Background(), "network", "owner", nodes, now); len(offers) != 0 {
		t.Fatalf("old completion received retry offer: %+v", offers)
	}
}

func recoveryRegistration(publicKey, revision string, registeredAt time.Time) json.RawMessage {
	data, _ := json.Marshal(map[string]any{
		"public_key": publicKey, "registered_at": registeredAt,
		"endpoint_candidate": map[string]any{"revision": revision},
	})
	return data
}

type discardWriter struct{}

func (discardWriter) Write([]byte) (int, error) { return 0, nil }
