package api

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/peerhealth"
)

func TestEndpointRecoveryHealthReportsUsesNodeScopedQueryWhenAvailable(t *testing.T) {
	since := time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)
	want := []peerhealth.Received{{
		Report: peerhealth.Report{Paths: []peerhealth.Path{{PeerID: "node-b"}}},
		NodeID: "node-a",
	}}
	store := &scopedEndpointRecoveryHealthStore{nodeReports: want}

	got, err := endpointRecoveryHealthReports(context.Background(), store, "network-a", "node-a", since)
	if err != nil {
		t.Fatal(err)
	}
	if store.nodeCalls != 1 || store.networkCalls != 0 {
		t.Fatalf("health queries: node-scoped=%d network-wide=%d, want 1/0", store.nodeCalls, store.networkCalls)
	}
	if store.networkID != "network-a" || store.nodeID != "node-a" || !store.since.Equal(since) {
		t.Fatalf("node-scoped query args = %q, %q, %s", store.networkID, store.nodeID, store.since)
	}
	if len(got) != 1 || got[0].NodeID != want[0].NodeID || len(got[0].Paths) != 1 || got[0].Paths[0].PeerID != "node-b" {
		t.Fatalf("health reports = %#v, want %#v", got, want)
	}
}

func TestEndpointRecoveryHealthReportsFallsBackForLegacyStore(t *testing.T) {
	since := time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)
	want := []peerhealth.Received{{NodeID: "node-a"}, {NodeID: "node-b"}}
	store := &legacyEndpointRecoveryHealthStore{reports: want}

	got, err := endpointRecoveryHealthReports(context.Background(), store, "network-a", "node-a", since)
	if err != nil {
		t.Fatal(err)
	}
	if store.calls != 1 || store.networkID != "network-a" || !store.since.Equal(since) {
		t.Fatalf("fallback query: calls=%d network=%q since=%s", store.calls, store.networkID, store.since)
	}
	if len(got) != len(want) {
		t.Fatalf("health report count = %d, want %d", len(got), len(want))
	}
}

func TestEndpointRecoveryRegistrationsUsesProjectionWhenAvailable(t *testing.T) {
	want := map[string]json.RawMessage{"node-a": json.RawMessage(`{"public_key":"key-a"}`)}
	store := &projectedEndpointRecoveryRegistrationStore{registrations: want}

	got, err := endpointRecoveryRegistrations(context.Background(), store, "network-a")
	if err != nil {
		t.Fatal(err)
	}
	if store.projectionCalls != 1 || store.fullCalls != 0 {
		t.Fatalf("registration queries: projected=%d full=%d, want 1/0", store.projectionCalls, store.fullCalls)
	}
	if string(got["node-a"]) != string(want["node-a"]) {
		t.Fatalf("projected registrations = %#v, want %#v", got, want)
	}
}

func TestEndpointRecoveryRegistrationsFallsBackForLegacyStore(t *testing.T) {
	want := map[string]json.RawMessage{"node-a": json.RawMessage(`{"public_key":"key-a","extra":"legacy"}`)}
	store := &legacyEndpointRecoveryRegistrationStore{registrations: want}

	got, err := endpointRecoveryRegistrations(context.Background(), store, "network-a")
	if err != nil {
		t.Fatal(err)
	}
	if store.fullCalls != 1 {
		t.Fatalf("full registration queries = %d, want 1", store.fullCalls)
	}
	if string(got["node-a"]) != string(want["node-a"]) {
		t.Fatalf("legacy registrations = %#v, want %#v", got, want)
	}
}

type scopedEndpointRecoveryHealthStore struct {
	nodeReports  []peerhealth.Received
	networkID    string
	nodeID       string
	since        time.Time
	nodeCalls    int
	networkCalls int
}

func (s *scopedEndpointRecoveryHealthStore) PutPeerHealth(context.Context, string, peerhealth.Received) error {
	return nil
}

func (s *scopedEndpointRecoveryHealthStore) ListPeerHealth(context.Context, string, time.Time) ([]peerhealth.Received, error) {
	s.networkCalls++
	return nil, nil
}

func (s *scopedEndpointRecoveryHealthStore) ListPeerHealthForNode(_ context.Context, networkID, nodeID string, since time.Time) ([]peerhealth.Received, error) {
	s.nodeCalls++
	s.networkID = networkID
	s.nodeID = nodeID
	s.since = since
	return s.nodeReports, nil
}

type legacyEndpointRecoveryHealthStore struct {
	reports   []peerhealth.Received
	networkID string
	since     time.Time
	calls     int
}

func (s *legacyEndpointRecoveryHealthStore) PutPeerHealth(context.Context, string, peerhealth.Received) error {
	return nil
}

func (s *legacyEndpointRecoveryHealthStore) ListPeerHealth(_ context.Context, networkID string, since time.Time) ([]peerhealth.Received, error) {
	s.calls++
	s.networkID = networkID
	s.since = since
	return s.reports, nil
}

type projectedEndpointRecoveryRegistrationStore struct {
	ConfigStore
	registrations   map[string]json.RawMessage
	projectionCalls int
	fullCalls       int
}

func (s *projectedEndpointRecoveryRegistrationStore) ListEndpointRecoveryRegistrations(context.Context, string) (map[string]json.RawMessage, error) {
	s.projectionCalls++
	return s.registrations, nil
}

func (s *projectedEndpointRecoveryRegistrationStore) ListRegisteredNodes(context.Context, string) (map[string]json.RawMessage, error) {
	s.fullCalls++
	return nil, nil
}

type legacyEndpointRecoveryRegistrationStore struct {
	ConfigStore
	registrations map[string]json.RawMessage
	fullCalls     int
}

func (s *legacyEndpointRecoveryRegistrationStore) ListRegisteredNodes(context.Context, string) (map[string]json.RawMessage, error) {
	s.fullCalls++
	return s.registrations, nil
}
