package postgresstore

import (
	"encoding/json"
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
			Version: 1, ObservedAt: now,
			Paths: []peerhealth.Path{{PeerID: "peer-b", PublicKey: "peer-key", State: "healthy", Evidence: "recent_handshake", LastVerifiedHandshake: now.Add(-2*time.Minute - 59*time.Second), ObservedEndpoint: "198.51.100.1:51820"}},
		},
		NodeID: "node-a", ReceivedAt: now,
	}
	document, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	active := agentPeerHealthListRevision(now, document)
	if got := agentPeerHealthListRevision(now.Add(2*time.Second), document); got == active {
		t.Fatal("peer health revision did not change when the last verified handshake expired")
	}
	if got := agentPeerHealthListRevision(now.Add(peerhealth.Lifetime+time.Second), document); got == active {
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
	firstDocument, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	first := agentPeerHealthListRevision(now, firstDocument)
	report.ObservedAt = now.Add(15 * time.Second)
	report.ReceivedAt = report.ObservedAt
	secondDocument, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if second := agentPeerHealthListRevision(now.Add(15*time.Second), secondDocument); second != first {
		t.Fatalf("unchanged endpoint observations changed revision: first=%q second=%q", first, second)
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
