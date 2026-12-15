package postgresstore

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEndpointRecoveryRegistrationCacheExpiresEntries(t *testing.T) {
	var cache endpointRecoveryRegistrationCache
	now := time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)
	cache.set("network-a", map[string]json.RawMessage{"node-a": json.RawMessage(`{"public_key":"key-a"}`)}, now)

	if _, _, ok := cache.get("network-a", now.Add(endpointRecoveryRegistrationCacheTTL-time.Nanosecond)); !ok {
		t.Fatal("cache entry expired before its TTL")
	}
	if _, _, ok := cache.get("network-a", now.Add(endpointRecoveryRegistrationCacheTTL)); ok {
		t.Fatal("cache entry remained available at its expiration time")
	}
}

func TestEndpointRecoveryRegistrationCacheClonesDataAndInvalidates(t *testing.T) {
	var cache endpointRecoveryRegistrationCache
	loads := 0
	load := func(context.Context, string) (map[string]json.RawMessage, error) {
		loads++
		return map[string]json.RawMessage{"node-a": json.RawMessage(`{"revision":"current"}`)}, nil
	}

	first, err := cache.load(context.Background(), "network-a", load)
	if err != nil {
		t.Fatal(err)
	}
	first["node-a"][2] = 'x'
	second, err := cache.load(context.Background(), "network-a", load)
	if err != nil {
		t.Fatal(err)
	}
	if loads != 1 || string(second["node-a"]) != `{"revision":"current"}` {
		t.Fatalf("cached result = %s after %d loads, want unchanged data after one load", second["node-a"], loads)
	}

	cache.invalidate("network-a")
	if _, err := cache.load(context.Background(), "network-a", load); err != nil {
		t.Fatal(err)
	}
	if loads != 2 {
		t.Fatalf("loads after invalidation = %d, want 2", loads)
	}
}

func TestEndpointRecoveryRegistrationCacheBoundsEntries(t *testing.T) {
	var cache endpointRecoveryRegistrationCache
	base := time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)
	for index := 0; index < endpointRecoveryRegistrationCacheCapacity; index++ {
		cache.set(fmt.Sprintf("network-%03d", index), nil, base.Add(time.Duration(index)*time.Nanosecond))
	}
	cache.set("network-overflow", nil, base.Add(endpointRecoveryRegistrationCacheCapacity*time.Nanosecond))

	if len(cache.items) != endpointRecoveryRegistrationCacheCapacity {
		t.Fatalf("cache size = %d, want %d", len(cache.items), endpointRecoveryRegistrationCacheCapacity)
	}
	if _, _, ok := cache.get("network-000", base.Add(time.Second)); ok {
		t.Fatal("least recently used entry was not evicted")
	}
	if _, _, ok := cache.get("network-overflow", base.Add(time.Second)); !ok {
		t.Fatal("new entry was evicted instead of the least recently used entry")
	}
}

func TestEndpointRecoveryRegistrationCacheCoalescesConcurrentMisses(t *testing.T) {
	var cache endpointRecoveryRegistrationCache
	var loads atomic.Int32
	start := make(chan struct{})
	var wait sync.WaitGroup
	for range 12 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			_, err := cache.load(context.Background(), "network-a", func(context.Context, string) (map[string]json.RawMessage, error) {
				loads.Add(1)
				time.Sleep(10 * time.Millisecond)
				return map[string]json.RawMessage{"node-a": json.RawMessage(`{"public_key":"key-a"}`)}, nil
			})
			if err != nil {
				t.Errorf("load registration projection: %v", err)
			}
		}()
	}
	close(start)
	wait.Wait()
	if got := loads.Load(); got != 1 {
		t.Fatalf("concurrent database loads = %d, want 1", got)
	}
}

func TestEndpointRecoveryRegistrationCacheInvalidationDoesNotWaitForLoad(t *testing.T) {
	var cache endpointRecoveryRegistrationCache
	started := make(chan struct{})
	release := make(chan struct{})
	loads := atomic.Int32{}
	result := make(chan map[string]json.RawMessage, 1)
	loadErr := make(chan error, 1)
	go func() {
		registrations, err := cache.load(context.Background(), "network-a", func(context.Context, string) (map[string]json.RawMessage, error) {
			if loads.Add(1) == 1 {
				close(started)
				<-release
				return map[string]json.RawMessage{"node-a": json.RawMessage(`{"revision":"stale"}`)}, nil
			}
			return map[string]json.RawMessage{"node-a": json.RawMessage(`{"revision":"fresh"}`)}, nil
		})
		result <- registrations
		loadErr <- err
	}()
	<-started

	cache.invalidate("network-a")
	close(release)
	if err := <-loadErr; err != nil {
		t.Fatal(err)
	}
	if got := string((<-result)["node-a"]); got != `{"revision":"fresh"}` {
		t.Fatalf("registration after invalidation = %s, want fresh data", got)
	}
	if got := loads.Load(); got != 2 {
		t.Fatalf("database loads after invalidation = %d, want 2", got)
	}
}

func TestEndpointRecoveryRegistrationCacheReturnsIndependentLoadDeadline(t *testing.T) {
	var cache endpointRecoveryRegistrationCache
	loads := 0
	_, err := cache.load(context.Background(), "network-a", func(context.Context, string) (map[string]json.RawMessage, error) {
		loads++
		return nil, context.DeadlineExceeded
	})
	if err != context.DeadlineExceeded {
		t.Fatalf("load error = %v, want context.DeadlineExceeded", err)
	}
	if loads != 1 {
		t.Fatalf("loader calls = %d, want one", loads)
	}
}

func TestEndpointRecoveryRegistrationCacheInvalidationIsNetworkScoped(t *testing.T) {
	var cache endpointRecoveryRegistrationCache
	started := make(chan struct{})
	release := make(chan struct{})
	result := make(chan map[string]json.RawMessage, 1)
	loadErr := make(chan error, 1)
	loads := atomic.Int32{}
	go func() {
		registrations, err := cache.load(context.Background(), "network-b", func(context.Context, string) (map[string]json.RawMessage, error) {
			loads.Add(1)
			close(started)
			<-release
			return map[string]json.RawMessage{"node-b": json.RawMessage(`{"public_key":"key-b"}`)}, nil
		})
		result <- registrations
		loadErr <- err
	}()
	<-started
	cache.invalidate("network-a")
	close(release)

	if err := <-loadErr; err != nil {
		t.Fatal(err)
	}
	if got := string((<-result)["node-b"]); got != `{"public_key":"key-b"}` {
		t.Fatalf("network B registration = %s", got)
	}
	if got := loads.Load(); got != 1 {
		t.Fatalf("network B database loads = %d, want 1", got)
	}
}

func TestEndpointRecoveryRegistrationCacheHonorsCanceledWaiter(t *testing.T) {
	var cache endpointRecoveryRegistrationCache
	started := make(chan struct{})
	release := make(chan struct{})
	go func() {
		_, _ = cache.load(context.Background(), "network-a", func(context.Context, string) (map[string]json.RawMessage, error) {
			close(started)
			<-release
			return map[string]json.RawMessage{"node-a": json.RawMessage(`{"public_key":"key-a"}`)}, nil
		})
	}()
	<-started

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	waiterDone := make(chan error, 1)
	go func() {
		_, err := cache.load(ctx, "network-a", func(context.Context, string) (map[string]json.RawMessage, error) {
			t.Error("canceled waiter started a duplicate load")
			return nil, nil
		})
		waiterDone <- err
	}()
	select {
	case err := <-waiterDone:
		if err != context.Canceled {
			t.Fatalf("canceled waiter error = %v, want context.Canceled", err)
		}
	case <-time.After(100 * time.Millisecond):
		close(release)
		t.Fatal("canceled waiter remained blocked behind another load")
	}
	close(release)
}

func TestEndpointRecoveryRegistrationCacheRetriesCanceledSharedLoad(t *testing.T) {
	var cache endpointRecoveryRegistrationCache
	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderStarted := make(chan struct{})
	leaderDone := make(chan error, 1)
	go func() {
		_, err := cache.load(leaderCtx, "network-a", func(ctx context.Context, _ string) (map[string]json.RawMessage, error) {
			close(leaderStarted)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		leaderDone <- err
	}()
	<-leaderStarted

	var waiterLoads atomic.Int32
	waiterResult := make(chan map[string]json.RawMessage, 1)
	waiterErr := make(chan error, 1)
	go func() {
		registrations, err := cache.load(context.Background(), "network-a", func(context.Context, string) (map[string]json.RawMessage, error) {
			waiterLoads.Add(1)
			return map[string]json.RawMessage{"node-a": json.RawMessage(`{"public_key":"key-a"}`)}, nil
		})
		waiterResult <- registrations
		waiterErr <- err
	}()
	time.Sleep(10 * time.Millisecond)
	cancelLeader()

	if err := <-waiterErr; err != nil {
		t.Fatal(err)
	}
	if err := <-leaderDone; err != context.Canceled {
		t.Fatalf("leader load error = %v, want context.Canceled", err)
	}
	if got := string((<-waiterResult)["node-a"]); got != `{"public_key":"key-a"}` {
		t.Fatalf("waiter result = %s", got)
	}
	if got := waiterLoads.Load(); got != 1 {
		t.Fatalf("waiter loader calls = %d, want one", got)
	}
}
