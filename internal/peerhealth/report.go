package peerhealth

import "time"

const Lifetime = time.Minute
const VerificationWindow = 3 * time.Minute

type Path struct {
	PeerID                string    `json:"peer_id"`
	PublicKey             string    `json:"peer_public_key,omitempty"`
	State                 string    `json:"state"`
	Evidence              string    `json:"evidence"`
	LastVerifiedHandshake time.Time `json:"last_verified_handshake,omitzero"`
	ObservedEndpoint      string    `json:"observed_endpoint,omitempty"`
}

type Report struct {
	Version    int       `json:"version"`
	PublicKey  string    `json:"public_key,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
	Paths      []Path    `json:"paths"`
}

type Received struct {
	Report
	NodeID     string    `json:"node_id"`
	ReceivedAt time.Time `json:"received_at"`
}

type Registration struct {
	PublicKey    string    `json:"public_key"`
	RegisteredAt time.Time `json:"registered_at"`
}
