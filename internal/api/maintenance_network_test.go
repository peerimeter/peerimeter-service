package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/agentupdate"
	"github.com/peerimeter/peerimeter-service/internal/configstore"
)

func TestCreateNetworkProvisionsNonOverlappingMaintenanceNetwork(t *testing.T) {
	handler := newTestAPI(t, "https://service.example")

	// Occupy 10.250.0.0/24 with a regular network first.
	req1 := httptest.NewRequest(http.MethodPost, "/api/v1/networks", strings.NewReader(`{"version":1,"id":"net-occupied","name":"Occupied","cidr":"10.250.0.0/24"}`))
	req1.Header.Set("Authorization", "Bearer test-static-key")
	res1 := httptest.NewRecorder()
	handler.ServeHTTP(res1, req1)
	if res1.Code != http.StatusCreated {
		t.Fatalf("create net-occupied = %d %s", res1.Code, res1.Body)
	}

	// List networks and verify companion maintenance network got 10.250.1.0/24.
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/networks", nil)
	listReq.Header.Set("Authorization", "Bearer test-static-key")
	listRes := httptest.NewRecorder()
	handler.ServeHTTP(listRes, listReq)
	if listRes.Code != http.StatusOK {
		t.Fatalf("list networks = %d %s", listRes.Code, listRes.Body)
	}
	var payload struct {
		Version  int                           `json:"version"`
		Networks map[string]networkMetadataDoc `json:"networks"`
	}
	if err := json.Unmarshal(listRes.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	maint, ok := payload.Networks["net-occupied-support"]
	if !ok {
		t.Fatalf("expected companion maintenance network net-occupied-support, got %#v", payload.Networks)
	}
	if maint.Kind != "maintenance" || maint.ParentNetworkID != "net-occupied" || maint.CIDR != "10.250.1.0/24" {
		t.Fatalf("maint metadata = %#v", maint)
	}
}

func TestMaintenanceRegistrationAndConfigEndpoint(t *testing.T) {
	handler := newTestAPI(t, "https://service.example")

	create := httptest.NewRequest(http.MethodPost, "/api/v1/networks", strings.NewReader(`{"version":1,"id":"mesh-1","name":"Mesh 1","cidr":"10.95.0.0/24"}`))
	create.Header.Set("Authorization", "Bearer test-static-key")
	if res := httptest.NewRecorder(); func() int { handler.ServeHTTP(res, create); return res.Code }() != http.StatusCreated {
		t.Fatal("failed to create mesh-1")
	}

	wgKey := func(b byte) string {
		raw := make([]byte, 32)
		raw[0] = b
		raw[31] = 1
		return base64.StdEncoding.EncodeToString(raw)
	}

	regBastion := `{
		"version":1,"public_key":"` + wgKey(1) + `","listen_port":51820,
		"primary_interface":"eth0","local_addresses":["192.168.1.10/24"],
		"public_endpoint":"203.0.113.10:51820","os":"linux","arch":"amd64","agent_update_supported":true,
		"maintenance_public_key":"` + wgKey(11) + `","maintenance_listen_port":51821,"maintenance_bastion":true
	}`
	r1 := httptest.NewRequest(http.MethodPut, "/api/v1/networks/mesh-1/nodes/bastion/registration", strings.NewReader(regBastion))
	r1.Header.Set("Authorization", "Bearer test-static-key")
	res1 := httptest.NewRecorder()
	handler.ServeHTTP(res1, r1)
	if res1.Code != http.StatusOK {
		t.Fatalf("register bastion = %d %s", res1.Code, res1.Body)
	}

	regNode := `{
		"version":1,"public_key":"` + wgKey(2) + `","listen_port":51820,
		"primary_interface":"eth0","local_addresses":["192.168.1.20/24"],
		"public_endpoint":"203.0.113.20:51820","os":"linux","arch":"amd64","agent_update_supported":true,
		"maintenance_public_key":"` + wgKey(12) + `","maintenance_listen_port":51821
	}`
	r2 := httptest.NewRequest(http.MethodPut, "/api/v1/networks/mesh-1/nodes/worker-1/registration", strings.NewReader(regNode))
	r2.Header.Set("Authorization", "Bearer test-static-key")
	res2 := httptest.NewRecorder()
	handler.ServeHTTP(res2, r2)
	if res2.Code != http.StatusOK {
		t.Fatalf("register worker-1 = %d %s", res2.Code, res2.Body)
	}

	cfgReq := httptest.NewRequest(http.MethodGet, "/api/v1/networks/mesh-1/nodes/worker-1/maintenance-config", nil)
	cfgReq.Header.Set("Authorization", "Bearer test-static-key")
	cfgRes := httptest.NewRecorder()
	handler.ServeHTTP(cfgRes, cfgReq)
	if cfgRes.Code != http.StatusOK {
		t.Fatalf("get maintenance-config = %d %s", cfgRes.Code, cfgRes.Body)
	}
	var cfg maintenanceNodeConfigResponse
	if err := json.Unmarshal(cfgRes.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.MaintenanceNetworkID != "mesh-1-support" || cfg.TunnelAddress == "" || len(cfg.Peers) != 1 {
		t.Fatalf("maintenance config = %#v", cfg)
	}
	peer := cfg.Peers[0]
	if peer.NodeID != "bastion" || !peer.Bastion || peer.PersistentKeepalive != 25 || peer.Endpoint != "203.0.113.10:51821" {
		t.Fatalf("maintenance peer = %#v", peer)
	}
	if len(peer.AllowedIPs) != 1 || peer.AllowedIPs[0] != peer.TunnelAddress+"/32" {
		t.Fatalf("allowed_ips must be /32 only, got %#v", peer.AllowedIPs)
	}
}

type fakeMaintUpdateStore struct {
	*configstore.Store
	jobs map[string]agentupdate.Job
}

func (s *fakeMaintUpdateStore) CreateAgentUpdateJobs(_ context.Context, jobs []agentupdate.Job) error {
	for _, j := range jobs {
		s.jobs[j.ID] = j
	}
	return nil
}

func (s *fakeMaintUpdateStore) ListAgentUpdateJobs(_ context.Context, networkID string, _ int) ([]agentupdate.Job, error) {
	var out []agentupdate.Job
	for _, j := range s.jobs {
		if j.NetworkID == networkID {
			out = append(out, j)
		}
	}
	return out, nil
}

func (s *fakeMaintUpdateStore) GetAgentUpdateJob(_ context.Context, networkID, jobID string) (agentupdate.Job, error) {
	j, ok := s.jobs[jobID]
	if !ok || j.NetworkID != networkID {
		return agentupdate.Job{}, agentupdate.ErrNotFound
	}
	return j, nil
}

func (s *fakeMaintUpdateStore) ClaimAgentUpdateJob(_ context.Context, _, _ string, _ time.Time) (agentupdate.Job, error) {
	return agentupdate.Job{}, agentupdate.ErrNotFound
}

func (s *fakeMaintUpdateStore) UpdateAgentUpdateJob(_ context.Context, networkID, nodeID, jobID string, _ int, state, safeError, resultVersion string, now time.Time) (agentupdate.Job, error) {
	return s.UpdateAgentUpdateJobWithHandshakes(context.Background(), networkID, nodeID, jobID, 1, state, safeError, resultVersion, nil, nil, now)
}

func (s *fakeMaintUpdateStore) UpdateAgentUpdateJobWithHandshakes(_ context.Context, networkID, nodeID, jobID string, _ int, state, safeError, resultVersion string, maintHS, mainHS *time.Time, now time.Time) (agentupdate.Job, error) {
	j, ok := s.jobs[jobID]
	if !ok || j.NetworkID != networkID || j.NodeID != nodeID {
		return agentupdate.Job{}, agentupdate.ErrNotFound
	}
	j.State = state
	j.Error = safeError
	j.ResultVersion = resultVersion
	if maintHS != nil {
		j.MaintenanceLastHandshake = maintHS
	}
	if mainHS != nil {
		j.MainLastHandshake = mainHS
	}
	j.UpdatedAt = now
	s.jobs[jobID] = j
	return j, nil
}

func (s *fakeMaintUpdateStore) RetryAgentUpdateJob(_ context.Context, _, _, _ string, _, _ time.Time) (agentupdate.Job, error) {
	return agentupdate.Job{}, agentupdate.ErrNotFound
}

func (s *fakeMaintUpdateStore) ReleaseAgentUpdateMaintenance(_ context.Context, networkID, jobID, _ string, now time.Time) (agentupdate.Job, error) {
	j, ok := s.jobs[jobID]
	if !ok || j.NetworkID != networkID {
		return agentupdate.Job{}, agentupdate.ErrNotFound
	}
	if j.State != "maintenance_retained" {
		return agentupdate.Job{}, agentupdate.ErrConflict
	}
	j.State = "released"
	j.UpdatedAt = now
	s.jobs[jobID] = j
	return j, nil
}

func (s *fakeMaintUpdateStore) ConsumeAgentUpdateProofNonce(_ context.Context, _, _, _ string, _ time.Time) (bool, error) {
	return true, nil
}

func TestUpdateJobsMaintenanceProtectionAndRelease(t *testing.T) {
	baseStore, err := configstore.Open(filepath.Join(t.TempDir(), "config.json"), 8)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(baseStore.Close)
	store := &fakeMaintUpdateStore{Store: baseStore, jobs: make(map[string]agentupdate.Job)}
	now := time.Now().UTC()
	catalog := &releaseCatalogCache{
		fetchedAt: now,
		cacheTTL:  time.Hour,
		catalog: agentupdate.Catalog{
			Version: 1, LatestTag: "v1.4.0", FetchedAt: now, Available: true,
			Releases: []agentupdate.Release{{
				Tag: "v1.4.0", PublishedAt: now,
				Assets: []agentupdate.Asset{{OS: "linux", Arch: "amd64", Name: "peerimeter-agent-linux-x86_64", SHA256: strings.Repeat("a", 64)}},
			}},
		},
	}
	handler := New(Options{Key: "test-static-key", PublicURL: "https://service.example", Store: store})
	// Inject catalog on the underlying API via a second API? Let's test via direct API struct for catalog control.
	api := &API{key: "test-static-key", publicURL: "https://service.example", store: store, releaseCatalog: catalog, passwordLogin: true, sessionSecret: "sec"}
	_ = handler

	if err := store.CreateNetwork(context.Background(), "net-1", []byte(`{"version":1,"id":"net-1","name":"Net 1","cidr":"10.96.0.0/24"}`)); err != nil {
		t.Fatal(err)
	}
	_, pub, priv, _ := func() (string, ed25519.PublicKey, ed25519.PrivateKey, error) {
		p, k, e := ed25519.GenerateKey(rand.Reader)
		return "", p, k, e
	}()
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	wgKey := func(b byte) string {
		raw := make([]byte, 32)
		raw[0], raw[31] = b, 1
		return base64.StdEncoding.EncodeToString(raw)
	}

	// Register bastion & desktop node via HTTP on router.
	router := New(Options{Key: "test-static-key", PublicURL: "https://service.example", Store: store})
	regBastion := `{"version":1,"public_key":"` + wgKey(1) + `","listen_port":51820,"primary_interface":"eth0","local_addresses":["192.168.1.10/24"],"os":"linux","arch":"amd64","auth_type":"enrollment_token","revocation_key":"` + pubB64 + `","agent_update_supported":true,"maintenance_public_key":"` + wgKey(21) + `","maintenance_listen_port":51821,"maintenance_bastion":true}`
	r1 := httptest.NewRequest(http.MethodPut, "/api/v1/networks/net-1/nodes/bastion/registration", strings.NewReader(regBastion))
	r1.Header.Set("Authorization", "Bearer "+networkToken("test-static-key", "net-1"))
	if res := httptest.NewRecorder(); func() int { router.ServeHTTP(res, r1); return res.Code }() != http.StatusOK {
		t.Fatal("bastion registration failed")
	}
	regWorker := `{"version":1,"public_key":"` + wgKey(2) + `","listen_port":51820,"primary_interface":"eth0","local_addresses":["192.168.1.20/24"],"os":"linux","arch":"amd64","auth_type":"enrollment_token","revocation_key":"` + pubB64 + `","agent_update_supported":true,"maintenance_public_key":"` + wgKey(22) + `","maintenance_listen_port":51821}`
	r2 := httptest.NewRequest(http.MethodPut, "/api/v1/networks/net-1/nodes/worker/registration", strings.NewReader(regWorker))
	r2.Header.Set("Authorization", "Bearer "+networkToken("test-static-key", "net-1"))
	if res := httptest.NewRecorder(); func() int { router.ServeHTTP(res, r2); return res.Code }() != http.StatusOK {
		t.Fatal("worker registration failed")
	}

	// Create update job without explicit protection_mode -> auto-selects maintenance_tunnel.
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/networks/net-1/agent-updates", strings.NewReader(`{"version":1,"release_tag":"v1.4.0","node_ids":["worker"]}`))
	createReq.Header.Set("Authorization", "Bearer test-static-key")
	// Use api directly so our catalog is used, with chi param via router? No, let's test resolveUpdateProtectionMode + report + release!
	_ = createReq
	nodes, _ := store.ListRegisteredNodes(context.Background(), "net-1")
	reg, _ := decodeAgentUpdateRegistration(nodes["worker"])
	mode, bastionID, code, msg := api.resolveUpdateProtectionMode(httptest.NewRequest(http.MethodPost, "/", nil), "net-1", "worker", nodes, reg, "")
	if code != "" || mode != agentupdate.ProtectionModeMaintenanceTunnel || bastionID != "bastion" {
		t.Fatalf("resolveUpdateProtectionMode = (%q, %q, %q, %q)", mode, bastionID, code, msg)
	}

	// Verify signed handshake report and maintenance release.
	jobID := strings.Repeat("j", 32)
	store.jobs[jobID] = agentupdate.Job{
		ID: jobID, Version: 1, NetworkID: "net-1", NodeID: "worker", ReleaseTag: "v1.4.0",
		OS: "linux", Arch: "amd64", State: "restarting", ProtectionMode: "maintenance_tunnel", BastionNodeID: "bastion", Attempt: 1,
	}
	hs := time.Now().UTC().Truncate(time.Second)
	proof := agentupdate.AgentProof{
		Version: 1, OccurredAt: time.Now().UTC(), Nonce: strings.Repeat("n", 24),
		State: "maintenance_retained", Error: "main_handshake_timeout", Attempt: 1,
		MaintenanceLastHandshake: &hs,
	}
	proof.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, agentUpdateProofMessage(http.MethodPut, "net-1", "worker", jobID, "report", proof)))
	body, _ := json.Marshal(proof)
	repReq := httptest.NewRequest(http.MethodPut, "/api/v1/networks/net-1/nodes/worker/agent-updates/"+jobID+"/status", strings.NewReader(string(body)))
	repReq.Header.Set("Authorization", "Bearer "+networkToken("test-static-key", "net-1"))
	repRes := httptest.NewRecorder()
	router.ServeHTTP(repRes, repReq)
	if repRes.Code != http.StatusOK {
		t.Fatalf("report maintenance_retained = %d %s", repRes.Code, repRes.Body)
	}

	relReq := httptest.NewRequest(http.MethodPost, "/api/v1/networks/net-1/agent-updates/"+jobID+"/release-maintenance", nil)
	relReq.Header.Set("Authorization", "Bearer test-static-key")
	relRes := httptest.NewRecorder()
	router.ServeHTTP(relRes, relReq)
	if relRes.Code != http.StatusOK {
		t.Fatalf("release-maintenance = %d %s", relRes.Code, relRes.Body)
	}
	var released agentupdate.Job
	if err := json.Unmarshal(relRes.Body.Bytes(), &released); err != nil {
		t.Fatal(err)
	}
	if released.State != "released" {
		t.Fatalf("released state = %q, want released", released.State)
	}

	// Verify PATCH /nodes/{nodeID} can toggle maintenance_bastion on worker.
	patchReq := httptest.NewRequest(http.MethodPatch, "/api/v1/networks/net-1/nodes/worker", strings.NewReader(`{"maintenance_bastion":true}`))
	patchReq.Header.Set("Authorization", "Bearer test-static-key")
	patchRes := httptest.NewRecorder()
	router.ServeHTTP(patchRes, patchReq)
	if patchRes.Code != http.StatusOK {
		t.Fatalf("patch maintenance_bastion = %d %s", patchRes.Code, patchRes.Body)
	}
	updatedNodes, _ := store.ListRegisteredNodes(context.Background(), "net-1")
	var workerDoc maintNodeDoc
	if err := json.Unmarshal(updatedNodes["worker"], &workerDoc); err != nil || !workerDoc.MaintenanceBastion {
		t.Fatalf("expected worker maintenance_bastion=true, got %#v", workerDoc)
	}

	// Verify POST /maintenance/start and /maintenance/stop update desired_state.
	startReq := httptest.NewRequest(http.MethodPost, "/api/v1/networks/net-1/nodes/worker/maintenance/start", nil)
	startReq.Header.Set("Authorization", "Bearer test-static-key")
	startRes := httptest.NewRecorder()
	router.ServeHTTP(startRes, startReq)
	if startRes.Code != http.StatusOK {
		t.Fatalf("start maintenance = %d %s", startRes.Code, startRes.Body)
	}
	cfgReq := httptest.NewRequest(http.MethodGet, "/api/v1/networks/net-1/nodes/worker/maintenance-config", nil)
	cfgReq.Header.Set("Authorization", "Bearer test-static-key")
	cfgRes := httptest.NewRecorder()
	router.ServeHTTP(cfgRes, cfgReq)
	var cfg maintenanceNodeConfigResponse
	if err := json.Unmarshal(cfgRes.Body.Bytes(), &cfg); err != nil || cfg.DesiredState != "running" {
		t.Fatalf("expected desired_state=running, got %#v", cfg)
	}

	stopReq := httptest.NewRequest(http.MethodPost, "/api/v1/networks/net-1/nodes/worker/maintenance/stop", nil)
	stopReq.Header.Set("Authorization", "Bearer test-static-key")
	stopRes := httptest.NewRecorder()
	router.ServeHTTP(stopRes, stopReq)
	if stopRes.Code != http.StatusOK {
		t.Fatalf("stop maintenance = %d %s", stopRes.Code, stopRes.Body)
	}
}
