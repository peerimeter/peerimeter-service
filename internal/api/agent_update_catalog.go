package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/agentupdate"
	"golang.org/x/sync/singleflight"
)

const (
	agentReleaseEndpoint = "https://api.github.com/repos/peerimeter/peerimeter-agent/releases?per_page=100"
	agentReleaseCacheTTL = 15 * time.Minute
	agentReleaseTimeout  = 12 * time.Second
)

var stableAgentTag = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

type releaseCatalogCache struct {
	mu        sync.Mutex
	refresh   singleflight.Group
	client    *http.Client
	endpoint  string
	cacheTTL  time.Duration
	fetchedAt time.Time
	catalog   agentupdate.Catalog
}

func newReleaseCatalogCache() *releaseCatalogCache {
	return &releaseCatalogCache{
		client: &http.Client{Timeout: agentReleaseTimeout}, endpoint: agentReleaseEndpoint,
		cacheTTL: agentReleaseCacheTTL,
	}
}

type catalogLoadMode uint8

const (
	catalogUseCache catalogLoadMode = iota
	catalogForceRefresh
)

func (cache *releaseCatalogCache) get(ctx context.Context, now time.Time) agentupdate.Catalog {
	return cache.load(ctx, now, catalogUseCache)
}

func (cache *releaseCatalogCache) forceRefresh(ctx context.Context, now time.Time) agentupdate.Catalog {
	return cache.load(ctx, now, catalogForceRefresh)
}

func (cache *releaseCatalogCache) load(ctx context.Context, now time.Time, mode catalogLoadMode) agentupdate.Catalog {
	if mode == catalogUseCache {
		if catalog, fresh := cache.cachedCatalog(now); fresh {
			return catalog
		}
	}
	refreshResult := cache.refresh.DoChan("refresh", func() (any, error) {
		if mode == catalogUseCache {
			if catalog, fresh := cache.cachedCatalog(now); fresh {
				return catalog, nil
			}
		}
		refreshCtx, cancel := context.WithTimeout(context.Background(), agentReleaseTimeout)
		defer cancel()
		catalog, err := cache.fetch(refreshCtx, now)
		cache.mu.Lock()
		defer cache.mu.Unlock()
		if err == nil {
			cache.catalog, cache.fetchedAt = catalog, now
			return catalog, nil
		}
		if cache.catalog.Available {
			stale := cache.catalog
			stale.Stale = true
			stale.Error = "release catalog refresh failed; showing cached releases"
			return stale, nil
		}
		return unavailableAgentReleaseCatalog(), nil
	})
	select {
	case <-ctx.Done():
		return cache.staleCatalog("release catalog refresh is still in progress; showing cached releases")
	case result := <-refreshResult:
		if catalog, ok := result.Val.(agentupdate.Catalog); ok {
			return catalog
		}
		return unavailableAgentReleaseCatalog()
	}
}

func (cache *releaseCatalogCache) cachedCatalog(now time.Time) (agentupdate.Catalog, bool) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if !cache.catalog.Available || now.Sub(cache.fetchedAt) >= cache.cacheTTL {
		return agentupdate.Catalog{}, false
	}
	catalog := cache.catalog
	catalog.Stale = false
	return catalog, true
}

func (cache *releaseCatalogCache) staleCatalog(message string) agentupdate.Catalog {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.catalog.Available {
		stale := cache.catalog
		stale.Stale = true
		stale.Error = message
		return stale
	}
	return unavailableAgentReleaseCatalog()
}

func unavailableAgentReleaseCatalog() agentupdate.Catalog {
	return agentupdate.Catalog{Version: agentupdate.APIVersion, Stale: true, Available: false, Releases: []agentupdate.Release{}, Error: "release catalog is unavailable"}
}

func (cache *releaseCatalogCache) fetch(ctx context.Context, now time.Time) (agentupdate.Catalog, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, cache.endpoint, nil)
	if err != nil {
		return agentupdate.Catalog{}, err
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("User-Agent", "peerimeter-service-release-catalog")
	response, err := cache.client.Do(request)
	if err != nil {
		return agentupdate.Catalog{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return agentupdate.Catalog{}, fmt.Errorf("release catalog returned HTTP %d", response.StatusCode)
	}
	var upstream []githubRelease
	data, err := io.ReadAll(io.LimitReader(response.Body, (4<<20)+1))
	if err != nil {
		return agentupdate.Catalog{}, err
	}
	if len(data) > 4<<20 {
		return agentupdate.Catalog{}, errors.New("release catalog response exceeds the expected limit")
	}
	if err := json.Unmarshal(data, &upstream); err != nil {
		return agentupdate.Catalog{}, err
	}
	if len(upstream) > 100 {
		return agentupdate.Catalog{}, errors.New("release catalog response exceeds the expected limit")
	}
	releases := make([]agentupdate.Release, 0, len(upstream))
	for _, candidate := range upstream {
		if candidate.Draft || candidate.Prerelease || !validStableAgentTag(candidate.TagName) {
			continue
		}
		publishedAt, err := time.Parse(time.RFC3339, candidate.PublishedAt)
		if err != nil || publishedAt.IsZero() {
			continue
		}
		assets := stableAgentAssets(candidate.Assets)
		if len(assets) == 0 {
			continue
		}
		releases = append(releases, agentupdate.Release{Tag: candidate.TagName, PublishedAt: publishedAt.UTC(), Assets: assets})
	}
	sort.Slice(releases, func(i, j int) bool { return releases[i].PublishedAt.After(releases[j].PublishedAt) })
	if len(releases) > 10 {
		releases = releases[:10]
	}
	if len(releases) == 0 {
		return agentupdate.Catalog{}, errors.New("no stable releases with supported artifacts")
	}
	return agentupdate.Catalog{Version: agentupdate.APIVersion, LatestTag: latestStableTag(releases), FetchedAt: now.UTC(), Available: true, Releases: releases}, nil
}

type githubRelease struct {
	TagName     string        `json:"tag_name"`
	PublishedAt string        `json:"published_at"`
	Draft       bool          `json:"draft"`
	Prerelease  bool          `json:"prerelease"`
	Assets      []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

func stableAgentAssets(upstream []githubAsset) []agentupdate.Asset {
	assets := make([]agentupdate.Asset, 0, 6)
	for _, osName := range []string{"linux", "darwin", "windows"} {
		for _, arch := range []string{"amd64", "arm64"} {
			assetName := agentAssetName(osName, arch)
			for _, asset := range upstream {
				if asset.Name == assetName && validSHA256Digest(asset.Digest) {
					assets = append(assets, agentupdate.Asset{OS: osName, Arch: arch, Name: assetName, SHA256: asset.Digest})
					break
				}
			}
		}
	}
	return assets
}

func agentAssetName(osName, arch string) string {
	if arch == "amd64" {
		arch = "x86_64"
	} else {
		arch = "aarch64"
	}
	extension := ""
	if osName == "windows" {
		extension = ".zip"
	}
	return "peerimeter-agent-" + osName + "-" + arch + extension
}

func validSHA256Digest(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+64 {
		return false
	}
	for _, char := range value[len("sha256:"):] {
		if !strings.ContainsRune("0123456789abcdef", char) {
			return false
		}
	}
	return true
}

func validStableAgentTag(tag string) bool {
	return stableAgentTag.MatchString(tag)
}

func latestStableTag(releases []agentupdate.Release) string {
	latest := releases[0].Tag
	for _, release := range releases[1:] {
		if compareStableAgentTags(release.Tag, latest) > 0 {
			latest = release.Tag
		}
	}
	return latest
}

func compareStableAgentTags(left, right string) int {
	leftParts, rightParts := strings.Split(strings.TrimPrefix(left, "v"), "."), strings.Split(strings.TrimPrefix(right, "v"), ".")
	for index := range leftParts {
		leftNumber, _ := strconv.ParseUint(leftParts[index], 10, 64)
		rightNumber, _ := strconv.ParseUint(rightParts[index], 10, 64)
		if leftNumber < rightNumber {
			return -1
		}
		if leftNumber > rightNumber {
			return 1
		}
	}
	return 0
}
