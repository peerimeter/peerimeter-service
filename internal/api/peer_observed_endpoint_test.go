package api

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/noderegistration"
	"github.com/peerimeter/peerimeter-service/internal/peerhealth"
)

func TestPeerHealthValidationObservedEndpoint(t *testing.T) {
	now := time.Now().UTC()
	verifiedAt := now.Add(-time.Second)
	base := peerhealth.Report{
		Version: 1, PublicKey: testWireGuardKey(1), ObservedAt: now,
		Paths: []peerhealth.Path{{PeerID: "peer", PublicKey: testWireGuardKey(2), State: "healthy", Evidence: "recent_handshake", LastVerifiedHandshake: verifiedAt, ObservedEndpoint: "8.8.8.8:51820"}},
	}
	if reason := peerHealthValidationError(base, "reporter", now); reason != "" {
		t.Fatalf("valid observed endpoint rejected: %s", reason)
	}

	tests := []struct {
		name     string
		state    string
		endpoint string
	}{
		{name: "loopback address", state: "healthy", endpoint: "127.0.0.1:51820"},
		{name: "private address", state: "healthy", endpoint: "192.168.1.2:51820"},
		{name: "carrier grade NAT", state: "healthy", endpoint: "100.64.1.2:51820"},
		{name: "missing port", state: "healthy", endpoint: "8.8.8.8"},
		{name: "zero port", state: "healthy", endpoint: "8.8.8.8:0"},
		{name: "degraded path", state: "degraded", endpoint: "8.8.8.8:51820"},
		{name: "unknown path", state: "unknown", endpoint: "8.8.8.8:51820"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			report := base
			report.Paths = append([]peerhealth.Path(nil), base.Paths...)
			report.Paths[0].State = test.state
			if test.state == "degraded" {
				report.Paths[0].Evidence = "unanswered_outbound_traffic"
			} else if test.state == "unknown" {
				report.Paths[0].Evidence = "insufficient_evidence"
			}
			report.Paths[0].ObservedEndpoint = test.endpoint
			if reason := peerHealthValidationError(report, "reporter", now); reason != "invalid_observed_endpoint" {
				t.Fatalf("reason = %q, want invalid_observed_endpoint", reason)
			}
		})
	}
}

func TestPeerObservedEndpointsRequiresCurrentFreshHealthyReport(t *testing.T) {
	now := time.Now().UTC()
	reporterKey, peerKey := testWireGuardKey(1), testWireGuardKey(2)
	nodes := healthTestNodes(now.Add(-10*time.Minute), reporterKey, peerKey)
	path := peerhealth.Path{
		PeerID: "peer", PublicKey: peerKey, State: "healthy", Evidence: "recent_handshake",
		LastVerifiedHandshake: now.Add(-time.Second), ObservedEndpoint: "8.8.8.8:64000",
	}
	report := peerhealth.Received{
		Report: peerhealth.Report{PublicKey: reporterKey, ObservedAt: now.Add(-time.Second), Paths: []peerhealth.Path{path}},
		NodeID: "reporter", ReceivedAt: now.Add(-time.Second),
	}

	got := peerObservedEndpoints("reporter", nodes, []peerhealth.Received{report}, now)
	if got["peer"].Endpoint != path.ObservedEndpoint {
		t.Fatalf("observation = %#v, want %q", got["peer"], path.ObservedEndpoint)
	}

	stale := report
	stale.ObservedAt = now.Add(-2 * peerhealth.Lifetime)
	stale.ReceivedAt = now.Add(-2 * peerhealth.Lifetime)
	wrongReporter := report
	wrongReporter.NodeID = "other"
	wrongKey := report
	wrongKey.PublicKey = testWireGuardKey(3)
	unhealthy := report
	unhealthy.Paths = append([]peerhealth.Path(nil), report.Paths...)
	unhealthy.Paths[0].State = "unknown"
	unverified := report
	unverified.Paths = append([]peerhealth.Path(nil), report.Paths...)
	unverified.Paths[0].Evidence = "insufficient_evidence"
	wrongPeerKey := report
	wrongPeerKey.Paths = append([]peerhealth.Path(nil), report.Paths...)
	wrongPeerKey.Paths[0].PublicKey = testWireGuardKey(4)
	for _, invalid := range []peerhealth.Received{stale, wrongReporter, wrongKey, unhealthy, unverified, wrongPeerKey} {
		if got := peerObservedEndpoints("reporter", nodes, []peerhealth.Received{invalid}, now); len(got) != 0 {
			t.Fatalf("accepted invalid report: %#v", invalid)
		}
	}
}

func TestActiveRecoveryOffersUsesPairwiseObservationAndFallsBack(t *testing.T) {
	now := time.Now().UTC()
	nodes := healthTestNodes(now.Add(-time.Minute), testWireGuardKey(1), testWireGuardKey(2))
	registered := "8.8.4.4:51820"
	observation := "8.8.8.8:64000"
	putRecoveryCandidate(t, nodes, "peer", registered, "peer-revision")
	putRecoveryCandidate(t, nodes, "reporter", "1.1.1.1:51820", "reporter-revision")
	observed := map[string]peerEndpointObservation{"peer": {Endpoint: observation, ReceivedAt: now.Add(-time.Second), LastHandshake: now.Add(-time.Second)}}

	offers := activeRecoveryOffers("network", "reporter", nodes, observed, now)
	if len(offers) != 1 || offers[0].PeerEndpoint != observation {
		t.Fatalf("offer = %#v, want pairwise observation %q", offers, observation)
	}
	firstAttemptID, firstStart := offers[0].AttemptID, offers[0].StartsAt
	observed["peer"] = peerEndpointObservation{
		Endpoint: observation, ReceivedAt: now.Add(-2 * time.Second), LastHandshake: now.Add(-time.Second),
	}
	offers = activeRecoveryOffers("network", "reporter", nodes, observed, now)
	if len(offers) != 1 || offers[0].AttemptID != firstAttemptID || !offers[0].StartsAt.Equal(firstStart) {
		t.Fatalf("refreshed observation moved recovery window: %#v", offers)
	}
	if offers[0].PeerRevision != "peer-revision" {
		t.Fatalf("peer revision = %q, want registered revision", offers[0].PeerRevision)
	}

	offers = activeRecoveryOffers("network", "reporter", nodes, nil, now)
	if len(offers) != 1 || offers[0].PeerEndpoint != registered {
		t.Fatalf("fallback offer = %#v, want registered endpoint %q", offers, registered)
	}
}

func TestActiveRecoveryOffersUsesEffectiveWireGuardCandidateEndpoint(t *testing.T) {
	now := time.Now().UTC()
	nodes := healthTestNodes(now.Add(-time.Minute), testWireGuardKey(1), testWireGuardKey(2))
	putRecoveryCandidateEndpoints(t, nodes, "peer", "8.8.8.8:62000", "8.8.8.8:51820", "peer-revision")
	putRecoveryCandidate(t, nodes, "reporter", "1.1.1.1:51820", "reporter-revision")

	offers := activeRecoveryOffers("network", "reporter", nodes, nil, now)
	if len(offers) != 1 || offers[0].PeerEndpoint != "8.8.8.8:51820" {
		t.Fatalf("offer = %#v, want effective WireGuard endpoint %q", offers, "8.8.8.8:51820")
	}
}

func TestActiveRecoveryOffersDoNotExtendObservedEndpointFreshness(t *testing.T) {
	now := time.Now().UTC()
	nodes := healthTestNodes(now.Add(-time.Minute), testWireGuardKey(1), testWireGuardKey(2))
	putRecoveryCandidate(t, nodes, "peer", "203.0.113.1:51820", "peer-revision")
	putRecoveryCandidate(t, nodes, "reporter", "203.0.113.2:51820", "reporter-revision")
	observed := map[string]peerEndpointObservation{"peer": {
		Endpoint: "198.51.100.20:64000", ReceivedAt: now.Add(-54 * time.Second), LastHandshake: now.Add(-time.Second),
	}}
	offers := activeRecoveryOffers("network", "reporter", nodes, observed, now)
	if len(offers) != 1 || offers[0].PeerEndpoint != "" {
		t.Fatalf("offer = %#v, want expired observation omitted", offers)
	}
}

func testWireGuardKey(value byte) string {
	key := make([]byte, 32)
	key[0] = value
	return base64.StdEncoding.EncodeToString(key)
}

func healthTestNodes(registeredAt time.Time, reporterKey, peerKey string) map[string]json.RawMessage {
	nodes := make(map[string]json.RawMessage)
	for id, key := range map[string]string{"reporter": reporterKey, "peer": peerKey} {
		raw, _ := json.Marshal(healthRegistration{PublicKey: key, RegisteredAt: registeredAt})
		nodes[id] = raw
	}
	return nodes
}

func putRecoveryCandidate(t *testing.T, nodes map[string]json.RawMessage, id, endpoint, revision string) {
	putRecoveryCandidateEndpoints(t, nodes, id, endpoint, endpoint, revision)
}

func putRecoveryCandidateEndpoints(t *testing.T, nodes map[string]json.RawMessage, id, endpoint, wireGuardEndpoint, revision string) {
	t.Helper()
	raw, _ := json.Marshal(struct {
		Candidate noderegistration.AdvertisedCandidate `json:"endpoint_candidate"`
	}{Candidate: noderegistration.AdvertisedCandidate{
		EndpointCandidate: noderegistration.EndpointCandidate{Endpoint: endpoint, WireGuardEndpoint: wireGuardEndpoint}, Revision: revision, ReceivedAt: time.Now().UTC().Add(-10 * time.Second),
	}})
	nodes[id] = raw
}
