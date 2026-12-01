package noderegistration

import (
	"crypto/rand"
	"encoding/json"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/endpointaudit"
)

// EndpointCandidate is a mapping observed on a standalone STUN socket.
type EndpointCandidate struct {
	Endpoint          string    `json:"endpoint"`
	WireGuardEndpoint string    `json:"wireguard_endpoint,omitempty"`
	Source            string    `json:"source"`
	ObservedAt        time.Time `json:"observed_at"`
}

type AdvertisedCandidate struct {
	EndpointCandidate
	Revision   string    `json:"revision"`
	ReceivedAt time.Time `json:"received_at"`
}

const candidateField = "endpoint_candidate"
const candidatePublicationInterval = 2 * time.Minute

// applyCandidate assigns the revision in the same write as registration.
// Retries of the same observation reuse the original revision and timing.
func applyCandidate(current, previous map[string]json.RawMessage, now time.Time) error {
	var observation EndpointCandidate
	var advertised AdvertisedCandidate
	if raw := previous[candidateField]; len(raw) != 0 {
		if err := json.Unmarshal(raw, &advertised); err != nil {
			return err
		}
	}
	if raw := current[candidateField]; len(raw) != 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &observation); err != nil {
			return ErrInvalidRegistration
		}
	}
	delete(current, candidateField)
	// Reports can arrive out of order after a retry. The observation timestamp
	// is scoped to the node; scheduling uses the server's receipt time.
	if observation.Endpoint != "" && (advertised.Revision == "" ||
		(observation.ObservedAt.After(advertised.ObservedAt) && !now.Before(advertised.ReceivedAt.Add(candidatePublicationInterval)))) {
		observation.ObservedAt = observation.ObservedAt.UTC()
		advertised = AdvertisedCandidate{EndpointCandidate: observation, Revision: rand.Text(), ReceivedAt: now}
	}
	if advertised.Revision != "" {
		raw, err := json.Marshal(advertised)
		if err != nil {
			return err
		}
		current[candidateField] = raw
	}
	return nil
}

type RegistrationEventInput struct {
	NetworkID string
	NodeID    string
	SyncID    string
	Previous  json.RawMessage
	Current   json.RawMessage
	Now       time.Time
}

func RegistrationEvents(input RegistrationEventInput) []endpointaudit.Event {
	type endpoints struct {
		Public    string              `json:"public_endpoint"`
		Candidate AdvertisedCandidate `json:"endpoint_candidate"`
	}
	var before, after endpoints
	_ = json.Unmarshal(input.Previous, &before)
	_ = json.Unmarshal(input.Current, &after)
	networkID, nodeID, syncID, now := input.NetworkID, input.NodeID, input.SyncID, input.Now
	events := []endpointaudit.Event{{
		Version: 1, EventID: endpointaudit.StableID("registration", nodeID, syncID, now.Format(time.RFC3339Nano)),
		NetworkID: networkID, NodeID: nodeID, Origin: "service", Kind: "registration_accepted", OccurredAt: now, SyncID: syncID, Result: "accepted",
	}}
	if after.Candidate.Revision != "" && before.Candidate.Revision != after.Candidate.Revision {
		oldEndpoint := before.Candidate.Endpoint
		if oldEndpoint == "" {
			oldEndpoint = before.Public
		}
		events = append(events, endpointaudit.Event{
			Version: 1, EventID: endpointaudit.StableID("candidate", nodeID, after.Candidate.Revision),
			NetworkID: networkID, NodeID: nodeID, Origin: "service", Kind: "endpoint_candidate_changed", OccurredAt: now,
			SyncID: syncID, Revision: after.Candidate.Revision, Endpoint: after.Candidate.Endpoint, OldEndpoint: oldEndpoint,
			Source: after.Candidate.Source, ObservedAt: after.Candidate.ObservedAt,
		})
	}
	return events
}
