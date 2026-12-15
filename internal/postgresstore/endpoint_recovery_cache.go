package postgresstore

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

const (
	endpointRecoveryRegistrationCacheTTL      = 5 * time.Second
	endpointRecoveryRegistrationCacheCapacity = 128
)

var errEndpointRecoveryRegistrationLoadCanceled = errors.New("shared recovery registration load canceled")

type endpointRecoveryRegistrationCacheEntry struct {
	registrations map[string]json.RawMessage
	expiresAt     time.Time
	lastUsedAt    time.Time
}

type endpointRecoveryRegistrationLoad struct {
	registrations map[string]json.RawMessage
	generation    uint64
}

type endpointRecoveryRegistrationCache struct {
	mu          sync.Mutex
	refresh     singleflight.Group
	activeLoads map[string]int
	generations map[string]uint64
	items       map[string]endpointRecoveryRegistrationCacheEntry
}

func (cache *endpointRecoveryRegistrationCache) load(
	ctx context.Context,
	networkID string,
	load func(context.Context, string) (map[string]json.RawMessage, error),
) (map[string]json.RawMessage, error) {
	cache.retain(networkID)
	defer cache.release(networkID)

	for {
		if registrations, _, ok := cache.get(networkID, time.Now()); ok {
			return registrations, nil
		}

		resultCh := cache.refresh.DoChan(networkID, func() (any, error) {
			cache.retain(networkID)
			defer cache.release(networkID)

			if registrations, generation, ok := cache.get(networkID, time.Now()); ok {
				return endpointRecoveryRegistrationLoad{registrations: registrations, generation: generation}, nil
			}

			cache.mu.Lock()
			generation := cache.generations[networkID]
			cache.mu.Unlock()

			registrations, err := load(ctx, networkID)
			if err != nil {
				if loadContextErr := ctx.Err(); loadContextErr != nil && errors.Is(err, loadContextErr) {
					return nil, errors.Join(errEndpointRecoveryRegistrationLoadCanceled, err)
				}
				return nil, err
			}

			cachedRegistrations := cloneRecoveryRegistrations(registrations)
			cache.mu.Lock()
			if generation == cache.generations[networkID] {
				cache.setLocked(networkID, cachedRegistrations, time.Now())
			}
			cache.mu.Unlock()
			return endpointRecoveryRegistrationLoad{registrations: cloneRecoveryRegistrations(registrations), generation: generation}, nil
		})

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case result := <-resultCh:
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if result.Err != nil {
				if errors.Is(result.Err, errEndpointRecoveryRegistrationLoadCanceled) {
					continue
				}
				return nil, result.Err
			}
			loaded := result.Val.(endpointRecoveryRegistrationLoad)
			cache.mu.Lock()
			generation := cache.generations[networkID]
			cache.mu.Unlock()
			if loaded.generation != generation {
				continue
			}
			return cloneRecoveryRegistrations(loaded.registrations), nil
		}
	}
}

func (cache *endpointRecoveryRegistrationCache) invalidate(networkID string) {
	cache.mu.Lock()
	if cache.activeLoads[networkID] > 0 {
		if cache.generations == nil {
			cache.generations = make(map[string]uint64)
		}
		cache.generations[networkID]++
	}
	delete(cache.items, networkID)
	cache.mu.Unlock()
}

func (cache *endpointRecoveryRegistrationCache) retain(networkID string) {
	cache.mu.Lock()
	if cache.activeLoads == nil {
		cache.activeLoads = make(map[string]int)
	}
	cache.activeLoads[networkID]++
	cache.mu.Unlock()
}

func (cache *endpointRecoveryRegistrationCache) release(networkID string) {
	cache.mu.Lock()
	if cache.activeLoads[networkID] <= 1 {
		delete(cache.activeLoads, networkID)
		delete(cache.generations, networkID)
	} else {
		cache.activeLoads[networkID]--
	}
	cache.mu.Unlock()
}

func (cache *endpointRecoveryRegistrationCache) get(networkID string, now time.Time) (map[string]json.RawMessage, uint64, bool) {
	cache.mu.Lock()
	entry, ok := cache.items[networkID]
	if !ok {
		generation := cache.generations[networkID]
		cache.mu.Unlock()
		return nil, generation, false
	}
	if !now.Before(entry.expiresAt) {
		delete(cache.items, networkID)
		generation := cache.generations[networkID]
		cache.mu.Unlock()
		return nil, generation, false
	}
	entry.lastUsedAt = now
	cache.items[networkID] = entry
	generation := cache.generations[networkID]
	registrations := entry.registrations
	cache.mu.Unlock()
	return cloneRecoveryRegistrations(registrations), generation, true
}

func (cache *endpointRecoveryRegistrationCache) set(networkID string, registrations map[string]json.RawMessage, now time.Time) {
	cachedRegistrations := cloneRecoveryRegistrations(registrations)
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.setLocked(networkID, cachedRegistrations, now)
}

func (cache *endpointRecoveryRegistrationCache) setLocked(networkID string, registrations map[string]json.RawMessage, now time.Time) {
	if cache.items == nil {
		cache.items = make(map[string]endpointRecoveryRegistrationCacheEntry)
	}
	cache.removeExpired(now)
	if _, exists := cache.items[networkID]; !exists && len(cache.items) >= endpointRecoveryRegistrationCacheCapacity {
		cache.evictLeastRecentlyUsed()
	}
	cache.items[networkID] = endpointRecoveryRegistrationCacheEntry{
		registrations: registrations,
		expiresAt:     now.Add(endpointRecoveryRegistrationCacheTTL),
		lastUsedAt:    now,
	}
}

func (cache *endpointRecoveryRegistrationCache) removeExpired(now time.Time) {
	for networkID, entry := range cache.items {
		if !now.Before(entry.expiresAt) {
			delete(cache.items, networkID)
		}
	}
}

func (cache *endpointRecoveryRegistrationCache) evictLeastRecentlyUsed() {
	var oldestNetworkID string
	var oldestUse time.Time
	for networkID, entry := range cache.items {
		if oldestNetworkID == "" || entry.lastUsedAt.Before(oldestUse) {
			oldestNetworkID, oldestUse = networkID, entry.lastUsedAt
		}
	}
	delete(cache.items, oldestNetworkID)
}

func cloneRecoveryRegistrations(registrations map[string]json.RawMessage) map[string]json.RawMessage {
	cloned := make(map[string]json.RawMessage, len(registrations))
	for nodeID, registration := range registrations {
		cloned[nodeID] = append(json.RawMessage(nil), registration...)
	}
	return cloned
}
