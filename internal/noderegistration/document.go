package noderegistration

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/networking"
)

var (
	ErrInvalidRegistration   = errors.New("invalid node registration")
	ErrDuplicateKey          = errors.New("WireGuard public key is already registered in this network")
	ErrDuplicateEndpoint     = errors.New("public endpoint is already registered in this network")
	ErrNodeConflict          = errors.New("node ID is already registered with a different public key")
	ErrRevocationKeyConflict = errors.New("node revocation key cannot be changed by network registration")
	ErrNoAddress             = errors.New("network has no available node addresses")
	ErrInvalidAddressPool    = errors.New("network has no valid address pool")
	ErrInvalidTunnelAddress  = errors.New("tunnel address is not a valid host address in the network CIDR")
	ErrAddressConflict       = errors.New("tunnel address is already assigned to another node")
)

const maximumRegistrations = 1024

// Document applies the registration rules shared by the persistence backends.
func Document(nodeID string, value, metadata json.RawMessage, registrations map[string]json.RawMessage) (json.RawMessage, error) {
	var current map[string]json.RawMessage
	if err := json.Unmarshal(value, &current); err != nil || current == nil {
		return nil, ErrInvalidRegistration
	}
	var publicKey string
	if err := json.Unmarshal(current["public_key"], &publicKey); err != nil || strings.TrimSpace(publicKey) == "" {
		return nil, ErrInvalidRegistration
	}
	var previousDocument map[string]json.RawMessage
	if previous, exists := registrations[nodeID]; exists {
		_ = json.Unmarshal(previous, &previousDocument)
	}
	if len(current[candidateField]) != 0 {
		if previousDocument == nil {
			return nil, ErrInvalidRegistration
		}
		delete(current, "public_endpoint")
		if previousEndpoint := previousDocument["public_endpoint"]; len(previousEndpoint) != 0 {
			current["public_endpoint"] = previousEndpoint
		}
	}

	for registeredNodeID, previous := range registrations {
		if registeredNodeID == nodeID {
			continue
		}
		var old map[string]json.RawMessage
		if json.Unmarshal(previous, &old) != nil {
			continue
		}
		if samePublicKey(old["public_key"], current["public_key"]) {
			return nil, ErrDuplicateKey
		}
		if hasNonEmptyString(current["maintenance_public_key"]) && samePublicKey(old["maintenance_public_key"], current["maintenance_public_key"]) {
			return nil, ErrDuplicateKey
		}
		if hasNonEmptyString(current["maintenance_tunnel_address"]) && samePublicKey(old["maintenance_tunnel_address"], current["maintenance_tunnel_address"]) {
			return nil, ErrAddressConflict
		}
		if hasSamePublicEndpoint(old, current) {
			return nil, ErrDuplicateEndpoint
		}
	}

	if previous, exists := registrations[nodeID]; exists {
		if !hasMatchingPublicKey(current, previous) {
			return nil, ErrNodeConflict
		}
		var old map[string]json.RawMessage
		_ = json.Unmarshal(previous, &old)
		var oldKey, nextKey string
		_ = json.Unmarshal(old["revocation_key"], &oldKey)
		_ = json.Unmarshal(current["revocation_key"], &nextKey)
		if oldKey != "" && nextKey != "" && oldKey != nextKey {
			return nil, ErrRevocationKeyConflict
		}
		if oldKey != "" && nextKey == "" {
			current["revocation_key"] = append(json.RawMessage(nil), old["revocation_key"]...)
		}
		if oldKey == "" && nextKey != "" {
			return nil, ErrRevocationKeyConflict
		}
		preserveExistingAddress(current, previous)
		if _, hasBastion := current["maintenance_bastion"]; !hasBastion && len(old["maintenance_bastion"]) > 0 {
			current["maintenance_bastion"] = append(json.RawMessage(nil), old["maintenance_bastion"]...)
		}
		if _, hasDesired := current["maintenance_desired_state"]; !hasDesired && len(old["maintenance_desired_state"]) > 0 {
			current["maintenance_desired_state"] = append(json.RawMessage(nil), old["maintenance_desired_state"]...)
		}
		if !hasNonEmptyString(current["maintenance_tunnel_address"]) && hasNonEmptyString(old["maintenance_tunnel_address"]) &&
			hasNonEmptyString(current["maintenance_public_key"]) && samePublicKey(old["maintenance_public_key"], current["maintenance_public_key"]) {
			current["maintenance_tunnel_address"] = append(json.RawMessage(nil), old["maintenance_tunnel_address"]...)
		}
	} else {
		address, err := nextAvailableAddress(metadata, registrations)
		if err != nil {
			return nil, err
		}
		encodedAddress, _ := json.Marshal(address.String())
		current["tunnel_address"] = encodedAddress
	}
	encodedNodeID, _ := json.Marshal(nodeID)
	current["node_id"] = encodedNodeID
	now := time.Now().UTC()
	if err := applyCandidate(current, previousDocument, now); err != nil {
		return nil, err
	}
	encodedLastActive, _ := json.Marshal(now.Format(time.RFC3339Nano))
	current["last_active"] = encodedLastActive
	return json.Marshal(current)
}

func hasSamePublicEndpoint(first, second map[string]json.RawMessage) bool {
	var firstRaw, secondRaw string
	if json.Unmarshal(first["public_endpoint"], &firstRaw) != nil || firstRaw == "" ||
		json.Unmarshal(second["public_endpoint"], &secondRaw) != nil || secondRaw == "" {
		return false
	}
	firstEndpoint, firstErr := netip.ParseAddrPort(firstRaw)
	secondEndpoint, secondErr := netip.ParseAddrPort(secondRaw)
	return firstErr == nil && secondErr == nil && firstEndpoint == secondEndpoint
}

func hasMatchingPublicKey(current map[string]json.RawMessage, previous json.RawMessage) bool {
	var old map[string]json.RawMessage
	if err := json.Unmarshal(previous, &old); err != nil {
		return true
	}
	return samePublicKey(old["public_key"], current["public_key"])
}

func samePublicKey(first, second json.RawMessage) bool {
	var firstValue, secondValue string
	firstErr := json.Unmarshal(first, &firstValue)
	secondErr := json.Unmarshal(second, &secondValue)
	if firstErr != nil || secondErr != nil {
		return bytes.Equal(first, second)
	}
	return firstValue == secondValue
}

func hasNonEmptyString(raw json.RawMessage) bool {
	var v string
	return len(raw) > 0 && json.Unmarshal(raw, &v) == nil && strings.TrimSpace(v) != ""
}

// AssignMaintenanceAddress allocates or preserves a non-overlapping IPv4 address
// from maintenanceMetadata for a node that registered a maintenance_public_key.
func AssignMaintenanceAddress(doc json.RawMessage, maintenanceMetadata json.RawMessage, registrations map[string]json.RawMessage, nodeID string) (json.RawMessage, error) {
	var current map[string]json.RawMessage
	if err := json.Unmarshal(doc, &current); err != nil || current == nil {
		return nil, ErrInvalidRegistration
	}
	if !hasNonEmptyString(current["maintenance_public_key"]) {
		delete(current, "maintenance_tunnel_address")
		return json.Marshal(current)
	}
	prefix, err := networking.NetworkPrefix(maintenanceMetadata)
	if err != nil {
		return nil, ErrInvalidAddressPool
	}
	if previous, exists := registrations[nodeID]; exists {
		var old map[string]json.RawMessage
		if json.Unmarshal(previous, &old) == nil && len(old["maintenance_tunnel_address"]) > 0 {
			var addrStr string
			if json.Unmarshal(old["maintenance_tunnel_address"], &addrStr) == nil {
				if addr, parseErr := netip.ParseAddr(addrStr); parseErr == nil && networking.ValidHostAddress(prefix, addr) {
					current["maintenance_tunnel_address"] = old["maintenance_tunnel_address"]
					return json.Marshal(current)
				}
			}
		}
	}
	used := make(map[netip.Addr]bool, len(registrations))
	for otherID, previous := range registrations {
		if otherID == nodeID {
			continue
		}
		var old map[string]json.RawMessage
		if json.Unmarshal(previous, &old) != nil {
			continue
		}
		var addrStr string
		if json.Unmarshal(old["maintenance_tunnel_address"], &addrStr) != nil {
			continue
		}
		if addr, parseErr := netip.ParseAddr(addrStr); parseErr == nil {
			used[addr] = true
		}
	}
	addr, ok := networking.NextAddress(prefix, used)
	if !ok {
		return nil, ErrNoAddress
	}
	encoded, _ := json.Marshal(addr.String())
	current["maintenance_tunnel_address"] = encoded
	return json.Marshal(current)
}

// UpdateMaintenanceBastion sets or clears the maintenance_bastion flag on a registration document.
func UpdateMaintenanceBastion(doc json.RawMessage, bastion bool) (json.RawMessage, error) {
	var current map[string]json.RawMessage
	if err := json.Unmarshal(doc, &current); err != nil || current == nil {
		return nil, ErrInvalidRegistration
	}
	encoded, err := json.Marshal(bastion)
	if err != nil {
		return nil, err
	}
	current["maintenance_bastion"] = encoded
	return json.Marshal(current)
}

// UpdateMaintenanceDesiredState sets maintenance_desired_state ("running" or "stopped") on a registration document.
func UpdateMaintenanceDesiredState(doc json.RawMessage, desiredState string) (json.RawMessage, error) {
	var current map[string]json.RawMessage
	if err := json.Unmarshal(doc, &current); err != nil || current == nil {
		return nil, ErrInvalidRegistration
	}
	if !hasNonEmptyString(current["maintenance_public_key"]) || !hasNonEmptyString(current["maintenance_tunnel_address"]) {
		return nil, ErrInvalidRegistration
	}
	encoded, err := json.Marshal(desiredState)
	if err != nil {
		return nil, err
	}
	current["maintenance_desired_state"] = encoded
	return json.Marshal(current)
}

func preserveExistingAddress(current map[string]json.RawMessage, previous json.RawMessage) {
	var old map[string]json.RawMessage
	if err := json.Unmarshal(previous, &old); err == nil && len(old["tunnel_address"]) > 0 {
		current["tunnel_address"] = old["tunnel_address"]
	}
}

func nextAvailableAddress(metadata json.RawMessage, registrations map[string]json.RawMessage) (netip.Addr, error) {
	if len(registrations) >= maximumRegistrations {
		return netip.Addr{}, ErrNoAddress
	}
	prefix, err := networking.NetworkPrefix(metadata)
	if err != nil {
		return netip.Addr{}, ErrInvalidAddressPool
	}
	used := make(map[netip.Addr]bool, len(registrations))
	for _, registration := range registrations {
		var document map[string]json.RawMessage
		if json.Unmarshal(registration, &document) != nil {
			continue
		}
		var address string
		if json.Unmarshal(document["tunnel_address"], &address) != nil {
			continue
		}
		parsedAddress, err := netip.ParseAddr(address)
		if err == nil {
			used[parsedAddress] = true
		}
	}
	address, ok := networking.NextAddress(prefix, used)
	if !ok {
		return netip.Addr{}, ErrNoAddress
	}
	return address, nil
}

// UpdateAddress validates and updates a registered node's tunnel_address.
func UpdateAddress(nodeID string, address netip.Addr, metadata json.RawMessage, registrations map[string]json.RawMessage) (json.RawMessage, error) {
	existing, ok := registrations[nodeID]
	if !ok {
		return nil, ErrInvalidRegistration
	}
	prefix, err := networking.NetworkPrefix(metadata)
	if err != nil {
		return nil, ErrInvalidAddressPool
	}
	if !networking.ValidHostAddress(prefix, address) {
		return nil, ErrInvalidTunnelAddress
	}
	for otherID, registration := range registrations {
		if otherID == nodeID {
			continue
		}
		var doc map[string]json.RawMessage
		if json.Unmarshal(registration, &doc) != nil {
			continue
		}
		var raw string
		if json.Unmarshal(doc["tunnel_address"], &raw) != nil {
			continue
		}
		if parsed, err := netip.ParseAddr(raw); err == nil && parsed == address {
			return nil, ErrAddressConflict
		}
	}
	var current map[string]json.RawMessage
	if err := json.Unmarshal(existing, &current); err != nil || current == nil {
		return nil, ErrInvalidRegistration
	}
	encoded, _ := json.Marshal(address.String())
	current["tunnel_address"] = encoded
	return json.Marshal(current)
}

// MergeNodeSettings merges optional MTU and keepalive overrides into an existing node config JSON document.
func MergeNodeSettings(existing json.RawMessage, mtu, keepAlive *int) (json.RawMessage, error) {
	configMap := map[string]json.RawMessage{"version": json.RawMessage("1")}
	if len(existing) > 0 {
		var decoded map[string]json.RawMessage
		if json.Unmarshal(existing, &decoded) == nil && decoded != nil {
			configMap = decoded
			configMap["version"] = json.RawMessage("1")
		}
	}
	if mtu != nil {
		configMap["mtu"], _ = json.Marshal(*mtu)
	}
	if keepAlive != nil {
		configMap["keepalive"], _ = json.Marshal(*keepAlive)
	}
	return json.Marshal(configMap)
}
