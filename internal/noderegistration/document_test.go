package noderegistration

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestDocumentSetsLastActive(t *testing.T) {
	before := time.Now().UTC()
	got, err := Document("node-a", json.RawMessage(`{"public_key":"key-a"}`), json.RawMessage(`{"cidr":"10.90.0.0/24"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		LastActive time.Time `json:"last_active"`
	}
	if err := json.Unmarshal(got, &document); err != nil {
		t.Fatal(err)
	}
	if document.LastActive.Before(before) || document.LastActive.After(time.Now().UTC()) {
		t.Fatalf("last_active = %s, want current UTC time", document.LastActive)
	}
}

func TestDocumentPreservesAddressOnRepeatRegistration(t *testing.T) {
	registrations := map[string]json.RawMessage{
		"node-a": json.RawMessage(`{"public_key":"key-a","tunnel_address":"10.90.0.7"}`),
	}
	got, err := Document("node-a", json.RawMessage(`{"public_key":"key-a"}`), json.RawMessage(`{"cidr":"10.90.0.0/24"}`), registrations)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Address string `json:"tunnel_address"`
	}
	if err := json.Unmarshal(got, &document); err != nil {
		t.Fatal(err)
	}
	if document.Address != "10.90.0.7" {
		t.Fatalf("tunnel address = %q, want preserved address", document.Address)
	}
}

func TestDocumentRejectsKeyAndNodeConflicts(t *testing.T) {
	registrations := map[string]json.RawMessage{
		"node-a": json.RawMessage(`{"public_key":"key-a","tunnel_address":"10.90.0.2"}`),
	}
	tests := []struct {
		name    string
		nodeID  string
		value   string
		wantErr error
	}{
		{name: "duplicate key", nodeID: "node-b", value: `{"public_key":"key-a"}`, wantErr: ErrDuplicateKey},
		{name: "node key changed", nodeID: "node-a", value: `{"public_key":"key-b"}`, wantErr: ErrNodeConflict},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := Document(test.nodeID, json.RawMessage(test.value), json.RawMessage(`{"cidr":"10.90.0.0/24"}`), registrations)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("error = %v, want %v", err, test.wantErr)
			}
		})
	}
}

func TestDocumentRejectsDuplicatePublicEndpointButAllowsSameNodeRefresh(t *testing.T) {
	const endpoint = `"203.0.113.5:62000"`
	registrations := map[string]json.RawMessage{
		"node-a": json.RawMessage(`{"public_key":"key-a","public_endpoint":` + endpoint + `,"tunnel_address":"10.90.0.2"}`),
	}
	if _, err := Document("node-b", json.RawMessage(`{"public_key":"key-b","public_endpoint":`+endpoint+`}`), json.RawMessage(`{"cidr":"10.90.0.0/24"}`), registrations); !errors.Is(err, ErrDuplicateEndpoint) {
		t.Fatalf("duplicate endpoint error = %v, want %v", err, ErrDuplicateEndpoint)
	}
	if _, err := Document("node-a", json.RawMessage(`{"public_key":"key-a","public_endpoint":`+endpoint+`}`), json.RawMessage(`{"cidr":"10.90.0.0/24"}`), registrations); err != nil {
		t.Fatalf("same-node endpoint refresh: %v", err)
	}
	if _, err := Document("node-b", json.RawMessage(`{"public_key":"key-b"}`), json.RawMessage(`{"cidr":"10.90.0.0/24"}`), registrations); err != nil {
		t.Fatalf("registration without a public endpoint: %v", err)
	}
}

func TestDocumentComparesDecodedPublicKeys(t *testing.T) {
	const metadata = `{"cidr":"10.90.0.0/24"}`
	registrations := map[string]json.RawMessage{
		"node-a": json.RawMessage(`{"public_key":"\u006bey-a","tunnel_address":"10.90.0.7"}`),
	}

	got, err := Document("node-a", json.RawMessage(`{"public_key":"key-a"}`), json.RawMessage(metadata), registrations)
	if err != nil {
		t.Fatalf("repeat registration with equivalent JSON encoding: %v", err)
	}
	var document struct {
		Address string `json:"tunnel_address"`
	}
	if err := json.Unmarshal(got, &document); err != nil {
		t.Fatal(err)
	}
	if document.Address != "10.90.0.7" {
		t.Fatalf("tunnel address = %q, want preserved address", document.Address)
	}

	if _, err := Document("node-b", json.RawMessage(`{"public_key":"key-a"}`), json.RawMessage(metadata), registrations); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("equivalent key encoding error = %v, want %v", err, ErrDuplicateKey)
	}
}

func TestSamePublicKeyFallsBackToRawBytesForInvalidJSON(t *testing.T) {
	if !samePublicKey(json.RawMessage(`not-json`), json.RawMessage(`not-json`)) {
		t.Fatal("same invalid public-key bytes should retain raw comparison behavior")
	}
	if samePublicKey(json.RawMessage(`not-json`), json.RawMessage(`different`)) {
		t.Fatal("different invalid public-key bytes should not match")
	}
}
