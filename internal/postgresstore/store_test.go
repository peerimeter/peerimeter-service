package postgresstore

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/peerimeter/peerimeter-service/internal/peerhealth"
)

func TestAgentPeerHealthListRevisionTracksTimeBasedExpiry(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	report := peerhealth.Received{
		Report: peerhealth.Report{
			Version: 1, PublicKey: "node-key", ObservedAt: now,
			Paths: []peerhealth.Path{{PeerID: "peer-b", PublicKey: "peer-key", State: "healthy", Evidence: "recent_handshake", LastVerifiedHandshake: now.Add(-2*time.Minute - 59*time.Second), ObservedEndpoint: "198.51.100.1:51820"}},
		},
		NodeID: "node-a", ReceivedAt: now,
	}
	registrations := map[string]peerhealth.Registration{
		"node-a": {PublicKey: "node-key", RegisteredAt: now.Add(-time.Hour)},
		"peer-b": {PublicKey: "peer-key", RegisteredAt: now.Add(-time.Hour)},
	}
	active := agentPeerHealthListRevision(now, "node-a", report, registrations)
	if got := agentPeerHealthListRevision(now.Add(2*time.Second), "node-a", report, registrations); got == active {
		t.Fatal("peer health revision did not change when the last verified handshake expired")
	}
	if got := agentPeerHealthListRevision(now.Add(peerhealth.Lifetime+time.Second), "node-a", report, registrations); got == active {
		t.Fatal("peer health revision did not change when the report expired")
	}
}

func TestAgentPeerHealthListRevisionIgnoresUnchangedObservations(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	report := peerhealth.Received{
		Report: peerhealth.Report{
			Version: 1, PublicKey: "node-key", ObservedAt: now,
			Paths: []peerhealth.Path{{PeerID: "peer-b", PublicKey: "peer-key", State: "healthy", Evidence: "recent_handshake", LastVerifiedHandshake: now.Add(-time.Minute), ObservedEndpoint: "198.51.100.1:51820"}},
		},
		NodeID: "node-a", ReceivedAt: now,
	}
	registrations := map[string]peerhealth.Registration{
		"node-a": {PublicKey: "node-key", RegisteredAt: now.Add(-time.Hour)},
		"peer-b": {PublicKey: "peer-key", RegisteredAt: now.Add(-time.Hour)},
	}
	first := agentPeerHealthListRevision(now, "node-a", report, registrations)
	report.ObservedAt = now.Add(15 * time.Second)
	report.ReceivedAt = report.ObservedAt
	if second := agentPeerHealthListRevision(now.Add(15*time.Second), "node-a", report, registrations); second != first {
		t.Fatalf("unchanged endpoint observations changed revision: first=%q second=%q", first, second)
	}
}

func TestAgentPeerHealthListRevisionTracksRegistrationRelativeHandshakeEligibility(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	report := peerhealth.Received{Report: peerhealth.Report{
		Version: 1, PublicKey: "node-key", ObservedAt: now,
		Paths: []peerhealth.Path{{PeerID: "peer-b", PublicKey: "peer-key", State: "healthy", Evidence: "recent_handshake", LastVerifiedHandshake: now.Add(-30 * time.Second), ObservedEndpoint: "198.51.100.1:51820"}},
	}, NodeID: "node-a", ReceivedAt: now}
	registrations := map[string]peerhealth.Registration{
		"node-a": {PublicKey: "node-key", RegisteredAt: now.Add(-20 * time.Second)},
		"peer-b": {PublicKey: "peer-key", RegisteredAt: now.Add(-time.Hour)},
	}
	ineligible := agentPeerHealthListRevision(now, "node-a", report, registrations)
	report.Paths[0].LastVerifiedHandshake = now.Add(-15 * time.Second)
	eligible := agentPeerHealthListRevision(now, "node-a", report, registrations)
	if eligible == ineligible {
		t.Fatal("revision did not change when handshake became eligible after registration")
	}
}

func TestIsDuplicatePublicEndpointError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "matching unique index",
			err:  &pgconn.PgError{Code: "23505", ConstraintName: "registrations_network_public_endpoint_unique"},
			want: true,
		},
		{
			name: "different unique index",
			err:  &pgconn.PgError{Code: "23505", ConstraintName: "registrations_network_public_key_key"},
		},
		{
			name: "different database error",
			err:  &pgconn.PgError{Code: "23503", ConstraintName: "registrations_network_public_endpoint_unique"},
		},
		{name: "not a PostgreSQL error", err: errors.New("database unavailable")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isDuplicatePublicEndpointError(test.err); got != test.want {
				t.Fatalf("isDuplicatePublicEndpointError() = %t, want %t", got, test.want)
			}
		})
	}
}
