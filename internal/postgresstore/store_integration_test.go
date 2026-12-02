package postgresstore

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/configstore"
)

func TestPostgresPersistenceAndConcurrentRegistration(t *testing.T) {
	dsn := os.Getenv("PEERIMETER_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set PEERIMETER_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	store, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	networkID := fmt.Sprintf("test-%d", time.Now().UnixNano())
	ctx := context.Background()
	metadata := json.RawMessage(fmt.Sprintf(`{"id":%q,"name":"Integration test","cidr":"10.252.0.0/24"}`, networkID))
	if err := store.CreateNetwork(ctx, networkID, metadata); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.db.Exec("DELETE FROM networks WHERE id = ?", networkID) })
	if err := store.PutNetwork(ctx, networkID, json.RawMessage(`{"version":1,"nodes":[]}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetNetwork(context.Background(), networkID); err != nil {
		t.Fatalf("network config was not persisted: %v", err)
	}

	const count = 12
	var wg sync.WaitGroup
	errCh := make(chan error, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := json.RawMessage(fmt.Sprintf(`{"public_key":"test-key-%d","listen_port":51820}`, i))
			if _, err := store.RegisterNode(ctx, networkID, fmt.Sprintf("node-%d", i), body); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
	registrations, err := store.ListRegisteredNodes(context.Background(), networkID)
	if err != nil {
		t.Fatal(err)
	}
	if len(registrations) != count {
		t.Fatalf("got %d registrations, want %d", len(registrations), count)
	}
	const endpoint = "203.0.113.5:62000"
	if _, err := store.RegisterNode(ctx, networkID, "endpoint-owner", json.RawMessage(fmt.Sprintf(`{"public_key":"endpoint-owner-key","public_endpoint":%q}`, endpoint))); err != nil {
		t.Fatalf("register endpoint owner: %v", err)
	}
	duplicateDocument := fmt.Sprintf(`{"public_key":"endpoint-bypass-key","public_endpoint":%q}`, endpoint)
	if err := store.db.Exec("INSERT INTO registrations (network_id, node_id, public_key, document) VALUES (?, ?, ?, ?)", networkID, "endpoint-bypass", "endpoint-bypass-key", duplicateDocument).Error; err == nil {
		t.Fatal("database accepted a duplicate public endpoint in the same network")
	}
	addresses := make(map[string]bool)
	for _, raw := range registrations {
		var row struct {
			TunnelAddress string `json:"tunnel_address"`
		}
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		if row.TunnelAddress == "" || addresses[row.TunnelAddress] {
			t.Fatalf("missing or duplicate allocated address %q", row.TunnelAddress)
		}
		addresses[row.TunnelAddress] = true
	}
	if err := store.PutNode(ctx, networkID, "node-0", json.RawMessage(`{"version":1,"name":"persisted"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetNode(context.Background(), networkID, "node-0"); err != nil {
		t.Fatalf("node config was not persisted: %v", err)
	}
	if err := store.PutNode(ctx, networkID, "node-0", json.RawMessage(`{"version":1,"name":"display-only","private_key":"must-not-leak"}`)); err != nil {
		t.Fatalf("write node display name: %v", err)
	}
	names, err := store.ListNodeNames(ctx, networkID)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names["node-0"] != "display-only" {
		t.Fatalf("node names = %#v", names)
	}
	if _, err := store.ListNodeNames(ctx, "missing-network"); err != configstore.ErrNotFound {
		t.Fatalf("missing network error = %v, want ErrNotFound", err)
	}
}
