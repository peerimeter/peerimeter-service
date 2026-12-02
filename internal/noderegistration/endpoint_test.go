package noderegistration

import (
	"encoding/json"
	"testing"
	"time"
)

func TestApplyCandidateAcceptsWireGuardSocketSTUNSource(t *testing.T) {
	now := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	current := map[string]json.RawMessage{
		candidateField: json.RawMessage(`{"endpoint":"198.51.100.8:62000","wireguard_endpoint":"198.51.100.8:51820","source":"wireguard_socket_stun","observed_at":"2026-12-01T11:59:59Z"}`),
	}
	if err := applyCandidate(current, nil, now); err != nil {
		t.Fatalf("applyCandidate() error = %v", err)
	}
	var advertised AdvertisedCandidate
	if err := json.Unmarshal(current[candidateField], &advertised); err != nil {
		t.Fatal(err)
	}
	if advertised.Source != "wireguard_socket_stun" || advertised.WireGuardEndpoint != "198.51.100.8:51820" {
		t.Fatalf("advertised candidate = %+v, want WireGuard socket STUN mapping", advertised)
	}
}

func TestValidCandidateSource(t *testing.T) {
	for _, test := range []struct {
		source string
		want   bool
	}{
		{source: CandidateSourceStandaloneSTUN, want: true},
		{source: CandidateSourceWireGuardSocketSTUN, want: true},
		{source: "manual", want: false},
		{source: "", want: false},
	} {
		t.Run(test.source, func(t *testing.T) {
			if got := ValidCandidateSource(test.source); got != test.want {
				t.Fatalf("ValidCandidateSource(%q) = %t, want %t", test.source, got, test.want)
			}
		})
	}
}

func TestWireGuardSocketSourceSurvivesRegistrationAudit(t *testing.T) {
	now := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	candidate := EndpointCandidate{
		Endpoint: "198.51.100.8:62000", WireGuardEndpoint: "198.51.100.8:51820",
		Source: CandidateSourceWireGuardSocketSTUN, ObservedAt: now,
	}
	current := map[string]json.RawMessage{candidateField: candidateJSON(t, candidate)}
	if err := applyCandidate(current, nil, now); err != nil {
		t.Fatalf("applyCandidate() error = %v", err)
	}
	encoded, err := json.Marshal(struct {
		Candidate AdvertisedCandidate `json:"endpoint_candidate"`
	}{Candidate: mustAdvertisedCandidate(t, current[candidateField])})
	if err != nil {
		t.Fatalf("encode registration: %v", err)
	}
	events := RegistrationEvents(RegistrationEventInput{
		NetworkID: "network", NodeID: "node", SyncID: "sync", Current: encoded, Now: now,
	})
	if len(events) != 2 || events[1].Kind != "endpoint_candidate_changed" || events[1].Source != CandidateSourceWireGuardSocketSTUN {
		t.Fatalf("candidate audit event = %#v; want source %q", events, CandidateSourceWireGuardSocketSTUN)
	}
}

func TestApplyCandidateRepublishesUnchangedObservationAfterInterval(t *testing.T) {
	firstReceived := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	firstObserved := firstReceived.Add(-time.Second)
	previous, err := json.Marshal(AdvertisedCandidate{
		EndpointCandidate: EndpointCandidate{
			Endpoint: "198.51.100.8:62000", WireGuardEndpoint: "198.51.100.8:51820",
			Source: "wireguard_socket_stun", ObservedAt: firstObserved,
		},
		Revision: "previous-revision", ReceivedAt: firstReceived, LatestObservedAt: firstObserved,
	})
	if err != nil {
		t.Fatal(err)
	}

	nextObserved := firstObserved.Add(3 * time.Minute)
	current := map[string]json.RawMessage{
		candidateField: candidateJSON(t, EndpointCandidate{
			Endpoint: "198.51.100.8:62000", WireGuardEndpoint: "198.51.100.8:51820",
			Source: "wireguard_socket_stun", ObservedAt: nextObserved,
		}),
	}
	now := firstReceived.Add(candidatePublicationInterval)
	if err := applyCandidate(current, map[string]json.RawMessage{candidateField: previous}, now); err != nil {
		t.Fatalf("applyCandidate() error = %v", err)
	}
	var advertised AdvertisedCandidate
	if err := json.Unmarshal(current[candidateField], &advertised); err != nil {
		t.Fatal(err)
	}
	if advertised.Revision == "previous-revision" || !advertised.ReceivedAt.Equal(now) || !advertised.ObservedAt.Equal(nextObserved) {
		t.Fatalf("candidate was not republished after interval: %+v", advertised)
	}
}

func candidateJSON(t *testing.T, candidate EndpointCandidate) json.RawMessage {
	t.Helper()
	encoded, err := json.Marshal(candidate)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func mustAdvertisedCandidate(t *testing.T, encoded json.RawMessage) AdvertisedCandidate {
	t.Helper()
	var candidate AdvertisedCandidate
	if err := json.Unmarshal(encoded, &candidate); err != nil {
		t.Fatalf("decode advertised candidate: %v", err)
	}
	return candidate
}
