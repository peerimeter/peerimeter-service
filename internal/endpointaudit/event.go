package endpointaudit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

const SyncHeader = "X-Peerimeter-Sync-ID"

type syncKey struct{}

func WithSyncID(ctx context.Context, value string) context.Context {
	return context.WithValue(ctx, syncKey{}, value)
}

func SyncID(ctx context.Context) string {
	value, _ := ctx.Value(syncKey{}).(string)
	return value
}

func ValidID(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 16 && value == strings.ToLower(value)
}

const Retention = 30 * 24 * time.Hour
const MaxRange = 7 * 24 * time.Hour
const MaxPage = 200
const MaxAgentEventsPerMinute = 2048

var ErrRateLimited = errors.New("audit event ingestion limit reached")

type Event struct {
	ID                int64     `json:"id,omitempty"`
	Version           int       `json:"version"`
	EventID           string    `json:"event_id"`
	Kind              string    `json:"kind"`
	Origin            string    `json:"origin"`
	NetworkID         string    `json:"network_id"`
	NodeID            string    `json:"node_id"`
	PeerID            string    `json:"peer_node_id,omitempty"`
	Direction         string    `json:"direction,omitempty"`
	OccurredAt        time.Time `json:"occurred_at"`
	ReceivedAt        time.Time `json:"received_at"`
	SyncID            string    `json:"sync_id,omitempty"`
	AttemptID         string    `json:"attempt_id,omitempty"`
	PreviousAttemptID string    `json:"previous_attempt_id,omitempty"`
	Revision          string    `json:"endpoint_revision,omitempty"`
	PeerRevision      string    `json:"peer_endpoint_revision,omitempty"`
	PeerList          string    `json:"peer_list_revision,omitempty"`
	Result            string    `json:"result,omitempty"`
	State             string    `json:"state,omitempty"`
	PreviousState     string    `json:"previous_state,omitempty"`
	Evidence          string    `json:"evidence,omitempty"`
	Endpoint          string    `json:"endpoint,omitempty"`
	OldEndpoint       string    `json:"old_endpoint,omitempty"`
	Source            string    `json:"source,omitempty"`
	ObservedAt        time.Time `json:"observed_at,omitzero"`
	Handshake         time.Time `json:"handshake_at,omitzero"`
	NodeKeyID         string    `json:"node_key_id,omitempty"`
	PeerKeyID         string    `json:"peer_key_id,omitempty"`
}

type RecoveryPeerFilter struct {
	PeerKeyID        string `json:"peer_key_id"`
	EndpointRevision string `json:"endpoint_revision"`
	PeerRevision     string `json:"peer_endpoint_revision"`
}

type RecoveryFilter struct {
	NodeKeyID string                        `json:"node_key_id"`
	Peers     map[string]RecoveryPeerFilter `json:"peers"`
}

type Query struct {
	NetworkID, NodeID, PeerID string
	From, To                  time.Time
	After, Before, Until      int64
	Descending                bool
	Limit                     int
}

type Page struct {
	Version    int     `json:"version"`
	Events     []Event `json:"events"`
	NextAfter  int64   `json:"next_after"`
	NextBefore int64   `json:"next_before,omitempty"`
	Until      int64   `json:"until"`
	More       bool    `json:"more"`
}

func StableID(fields ...string) string {
	hash := sha256.Sum256([]byte(strings.Join(fields, "\x00")))
	return hex.EncodeToString(hash[:16])
}

func (event Event) Producer() string {
	if event.Origin == "service" {
		return "service"
	}
	return event.NodeID
}

func Pair(node, peer string) (string, string) {
	if peer == "" {
		return "", ""
	}
	if node > peer {
		return peer, node
	}
	return node, peer
}
