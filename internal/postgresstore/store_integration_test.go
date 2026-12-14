package postgresstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/agentupdate"
	"github.com/peerimeter/peerimeter-service/internal/cliauth"
	"github.com/peerimeter/peerimeter-service/internal/configstore"
	"github.com/peerimeter/peerimeter-service/internal/peerhealth"
	"gorm.io/datatypes"
)

func TestCLICredentialLockKey(t *testing.T) {
	first, err := cliCredentialLockKey("ab", "c")
	if err != nil {
		t.Fatal(err)
	}
	same, err := cliCredentialLockKey("ab", "c")
	if err != nil {
		t.Fatal(err)
	}
	other, err := cliCredentialLockKey("a", "bc")
	if err != nil {
		t.Fatal(err)
	}
	if first != same || first == other || strings.ContainsRune(first, '\x00') {
		t.Fatalf("lock key encoding is not stable and unambiguous: first=%q same=%q other=%q", first, same, other)
	}
}

func TestPostgresAgentUpdateExpiryAndCredentialRevocation(t *testing.T) {
	dsn := os.Getenv("PEERIMETER_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set PEERIMETER_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	store, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	networkID := fmt.Sprintf("update-%d", now.UnixNano())
	nodeID := "node-a"
	deviceID := fmt.Sprintf("device-%d", now.UnixNano())
	credentialID := fmt.Sprintf("credential-%d", now.UnixNano())
	secondCredentialID := fmt.Sprintf("credential-second-%d", now.UnixNano())
	if err := store.CreateNetwork(ctx, networkID, json.RawMessage(fmt.Sprintf(`{"id":%q,"name":"Update test","cidr":"10.253.0.0/24"}`, networkID))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.db.Exec("DELETE FROM networks WHERE id = ?", networkID) })
	doc, _ := json.Marshal(map[string]string{"auth_type": "cli_credential", "cli_device_id": deviceID})
	if err := store.db.Create(&registrationRow{NetworkID: networkID, NodeID: nodeID, PublicKey: "test-key", Document: doc}).Error; err != nil {
		t.Fatal(err)
	}
	networkIDs, _ := json.Marshal([]string{networkID})
	credentialHash := func(id string) string {
		digest := sha256.Sum256([]byte(id))
		return hex.EncodeToString(digest[:])
	}
	if err := store.db.Create(&cliCredentialRow{ID: credentialID, DeviceID: deviceID, TokenHash: credentialHash(credentialID), Username: "operator", NetworkIDs: networkIDs, CreatedAt: now}).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.db.Create(&cliCredentialRow{ID: secondCredentialID, DeviceID: deviceID, TokenHash: credentialHash(secondCredentialID), Username: "other-operator", NetworkIDs: networkIDs, CreatedAt: now}).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		store.db.Exec("DELETE FROM cli_credentials WHERE id IN ?", []string{credentialID, secondCredentialID})
	})
	queued := agentupdate.Job{ID: "job-revocation-0000000000000001", NetworkID: networkID, NodeID: nodeID, ReleaseTag: "v1.2.0", OS: "linux", Arch: "amd64", ArtifactSHA: "sha256:test", State: "queued", RequestedBy: "operator", QueuedAt: now, ExpiresAt: now.Add(time.Hour), UpdatedAt: now}
	if err := store.CreateAgentUpdateJobs(ctx, []agentupdate.Job{queued}); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.GetAgentUpdateJob(ctx, networkID, queued.ID)
	if err != nil || loaded.ID != queued.ID {
		t.Fatalf("direct update job lookup = %#v, err=%v", loaded, err)
	}
	var revokeWG sync.WaitGroup
	revokeErrors := make(chan error, 2)
	for _, target := range []struct{ id, username string }{{credentialID, "operator"}, {secondCredentialID, "other-operator"}} {
		revokeWG.Add(1)
		go func(id, username string) {
			defer revokeWG.Done()
			revokeErrors <- store.RevokeCLICredential(ctx, id, username, now.Add(time.Second))
		}(target.id, target.username)
	}
	revokeWG.Wait()
	close(revokeErrors)
	for err := range revokeErrors {
		if err != nil {
			t.Fatal(err)
		}
	}
	jobs, err := store.ListAgentUpdateJobs(ctx, networkID, 10)
	jobs, err = store.ListAgentUpdateJobs(ctx, networkID, 10)
	if err != nil || len(jobs) != 1 || jobs[0].State != "failed" || jobs[0].Error != "credential_revoked" {
		t.Fatalf("revoked update job = %#v, err=%v", jobs, err)
	}
	var revokeAudits int64
	if err := store.db.Model(&agentUpdateAuditRow{}).Where("network_id = ? AND job_id = ? AND action = ?", networkID, queued.ID, "credential_revoked").Count(&revokeAudits).Error; err != nil || revokeAudits != 1 {
		t.Fatalf("credential revocation audit count = %d, err=%v", revokeAudits, err)
	}
	expired := agentupdate.Job{ID: "job-expired-00000000000000000001", NetworkID: networkID, NodeID: nodeID, ReleaseTag: "v1.2.0", OS: "linux", Arch: "amd64", ArtifactSHA: "sha256:test", State: "queued", RequestedBy: "operator", QueuedAt: now.Add(time.Second), ExpiresAt: now.Add(-time.Second), UpdatedAt: now}
	queuedReplacement := expired
	queuedReplacement.ID = "job-replacement-0000000000000001"
	queuedReplacement.QueuedAt = now.Add(2 * time.Second)
	queuedReplacement.ExpiresAt = now.Add(time.Hour)
	queuedReplacement.UpdatedAt = queuedReplacement.QueuedAt
	if err := store.CreateAgentUpdateJobs(ctx, []agentupdate.Job{expired, queuedReplacement}); err != nil {
		t.Fatal(err)
	}
	jobs, err = store.ListAgentUpdateJobs(ctx, networkID, 10)
	if err != nil || len(jobs) != 3 || jobs[0].State != "queued" || jobs[1].State != "expired" {
		t.Fatalf("expired and replacement update jobs = %#v, err=%v", jobs, err)
	}
	var expiryAudits int64
	if err := store.db.Model(&agentUpdateAuditRow{}).Where("network_id = ? AND job_id = ? AND action = ?", networkID, expired.ID, "expired").Count(&expiryAudits).Error; err != nil || expiryAudits != 1 {
		t.Fatalf("expiry audit count = %d, err=%v", expiryAudits, err)
	}
	claimTime := now.Add(3 * time.Hour)
	if _, err := store.ClaimAgentUpdateJob(ctx, networkID, nodeID, claimTime); !errors.Is(err, agentupdate.ErrNotFound) {
		t.Fatalf("claim with no eligible job error = %v, want ErrNotFound", err)
	}
	var afterClaim agentUpdateJobRow
	if err := store.db.Where("network_id = ? AND id = ?", networkID, queuedReplacement.ID).First(&afterClaim).Error; err != nil || afterClaim.State != "expired" {
		t.Fatalf("claim expiry did not commit: state=%q err=%v", afterClaim.State, err)
	}
	var claimExpiryAudits int64
	if err := store.db.Model(&agentUpdateAuditRow{}).Where("network_id = ? AND job_id = ? AND action = ?", networkID, queuedReplacement.ID, "expired").Count(&claimExpiryAudits).Error; err != nil || claimExpiryAudits != 1 {
		t.Fatalf("claim expiry audit count = %d, err=%v", claimExpiryAudits, err)
	}
	olderFailed := agentupdate.Job{ID: "job-older-failed-00000000001", NetworkID: networkID, NodeID: nodeID, ReleaseTag: "v1.2.0", OS: "linux", Arch: "amd64", ArtifactSHA: "sha256:test", State: "failed", RequestedBy: "operator", QueuedAt: now.Add(4 * time.Hour), ExpiresAt: now.Add(5 * time.Hour), UpdatedAt: now.Add(4 * time.Hour)}
	newerCompleted := olderFailed
	newerCompleted.ID = "job-newer-completed-00000001"
	newerCompleted.State = "succeeded"
	newerCompleted.QueuedAt = now.Add(4*time.Hour + time.Second)
	newerCompleted.UpdatedAt = newerCompleted.QueuedAt
	if err := store.CreateAgentUpdateJobs(ctx, []agentupdate.Job{olderFailed, newerCompleted}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RetryAgentUpdateJob(ctx, networkID, olderFailed.ID, "operator", now.Add(6*time.Hour), now.Add(30*24*time.Hour)); !errors.Is(err, agentupdate.ErrConflict) {
		t.Fatalf("retry superseded by newer job error = %v, want ErrConflict", err)
	}
}

func TestPostgresAgentPeerListRevisionTracksPeerData(t *testing.T) {
	dsn := os.Getenv("PEERIMETER_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set PEERIMETER_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	store, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	now := time.Now().UTC()
	networkID := fmt.Sprintf("etag-%d", now.UnixNano())
	if err := store.CreateNetwork(ctx, networkID, json.RawMessage(fmt.Sprintf(`{"id":%q,"name":"ETag test","cidr":"10.251.0.0/24"}`, networkID))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.db.Exec("DELETE FROM networks WHERE id = ?", networkID) })
	document := map[string]any{
		"version": 1, "node_id": "node-a", "public_key": "test-key", "registered_at": now.Format(time.RFC3339Nano),
		"tunnel_address": "10.251.0.2", "listen_port": 51820, "local_addresses": []string{"192.0.2.10/24"},
		"primary_interface": "eth0", "public_endpoint": "192.0.2.10:51820", "last_active": now.Format(time.RFC3339Nano),
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.db.Create(&registrationRow{NetworkID: networkID, NodeID: "node-a", PublicKey: "test-key", Document: encoded}).Error; err != nil {
		t.Fatal(err)
	}
	peerDocument, err := json.Marshal(map[string]any{
		"version": 1, "node_id": "peer-b", "public_key": "peer-key", "registered_at": now.Add(-time.Hour).Format(time.RFC3339Nano),
		"tunnel_address": "10.251.0.3", "listen_port": 51820,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.db.Create(&registrationRow{NetworkID: networkID, NodeID: "peer-b", PublicKey: "peer-key", Document: peerDocument}).Error; err != nil {
		t.Fatal(err)
	}
	initial, err := store.AgentPeerListETag(ctx, networkID, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	document["last_active"] = now.Add(time.Minute).Format(time.RFC3339Nano)
	encoded, _ = json.Marshal(document)
	if err := store.db.Model(&registrationRow{}).Where("network_id = ? AND node_id = ?", networkID, "node-a").UpdateColumn("document", datatypes.JSON(encoded)).Error; err != nil {
		t.Fatal(err)
	}
	activityOnly, err := store.AgentPeerListETag(ctx, networkID, "node-a")
	if err != nil || activityOnly != initial {
		t.Fatalf("last_active-only ETag = %q, err=%v; want unchanged %q", activityOnly, err, initial)
	}
	document["public_endpoint"] = "192.0.2.11:51820"
	encoded, _ = json.Marshal(document)
	if err := store.db.Model(&registrationRow{}).Where("network_id = ? AND node_id = ?", networkID, "node-a").UpdateColumn("document", datatypes.JSON(encoded)).Error; err != nil {
		t.Fatal(err)
	}
	registrationChanged, err := store.AgentPeerListETag(ctx, networkID, "node-a")
	if err != nil || registrationChanged == initial {
		t.Fatalf("registration change ETag = %q, err=%v; want a new revision", registrationChanged, err)
	}
	document["local_addresses"] = []string{"10.20.0.10/24"}
	encoded, _ = json.Marshal(document)
	if err := store.db.Model(&registrationRow{}).Where("network_id = ? AND node_id = ?", networkID, "node-a").UpdateColumn("document", datatypes.JSON(encoded)).Error; err != nil {
		t.Fatal(err)
	}
	underlayChanged, err := store.AgentPeerListETag(ctx, networkID, "node-a")
	if err != nil || underlayChanged == registrationChanged {
		t.Fatalf("underlay change ETag = %q, err=%v; want a new revision", underlayChanged, err)
	}
	report := peerhealth.Received{Report: peerhealth.Report{
		Version: 1, PublicKey: "test-key", ObservedAt: now,
		Paths: []peerhealth.Path{{PeerID: "peer-b", PublicKey: "peer-key", State: "healthy", Evidence: "recent_handshake", LastVerifiedHandshake: now, ObservedEndpoint: "8.8.8.8:51820"}},
	}, NodeID: "node-a", ReceivedAt: now}
	if err := store.PutPeerHealth(ctx, networkID, report); err != nil {
		t.Fatal(err)
	}
	healthA, err := store.AgentPeerListETag(ctx, networkID, "node-a")
	if err != nil || healthA == underlayChanged {
		t.Fatalf("health change ETag = %q, err=%v; want a new revision", healthA, err)
	}
	report.ObservedAt = now.Add(3 * time.Second)
	report.ReceivedAt = report.ObservedAt
	if err := store.PutPeerHealth(ctx, networkID, report); err != nil {
		t.Fatal(err)
	}
	unchangedHealth, err := store.AgentPeerListETag(ctx, networkID, "node-a")
	if err != nil || unchangedHealth != healthA {
		t.Fatalf("unchanged endpoint health ETag = %q, err=%v; want stable %q", unchangedHealth, err, healthA)
	}
	report.ObservedAt = now.Add(6 * time.Second)
	report.ReceivedAt = report.ObservedAt
	report.Paths[0].ObservedEndpoint = "1.1.1.1:51820"
	if err := store.PutPeerHealth(ctx, networkID, report); err != nil {
		t.Fatal(err)
	}
	report.ObservedAt = now.Add(9 * time.Second)
	report.ReceivedAt = report.ObservedAt
	report.Paths[0].ObservedEndpoint = "8.8.8.8:51820"
	if err := store.PutPeerHealth(ctx, networkID, report); err != nil {
		t.Fatal(err)
	}
	healthRestored, err := store.AgentPeerListETag(ctx, networkID, "node-a")
	if err != nil || healthRestored == healthA {
		t.Fatalf("A→B→A health revision = %q, err=%v; want monotonic change from %q", healthRestored, err, healthA)
	}
}

func TestPostgresAgentUpdateLifecycleAndNonceReplay(t *testing.T) {
	dsn := os.Getenv("PEERIMETER_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set PEERIMETER_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	store, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	networkID := fmt.Sprintf("update-life-%d", now.UnixNano())
	nodeID := "node-lifecycle"
	if err := store.CreateNetwork(ctx, networkID, json.RawMessage(fmt.Sprintf(`{"id":%q,"name":"Update lifecycle test","cidr":"10.254.0.0/24"}`, networkID))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.db.Exec("DELETE FROM networks WHERE id = ?", networkID) })
	if err := store.db.Create(&registrationRow{NetworkID: networkID, NodeID: nodeID, PublicKey: "lifecycle-key", Document: datatypes.JSON(`{"auth_type":"enrollment_token"}`)}).Error; err != nil {
		t.Fatal(err)
	}
	job := agentupdate.Job{
		ID: "job-lifecycle-000000000000000001", NetworkID: networkID, NodeID: nodeID,
		ReleaseTag: "v1.2.0", OS: "linux", Arch: "amd64", ArtifactSHA: "sha256:test",
		State: "queued", RequestedBy: "operator", QueuedAt: now, ExpiresAt: now.Add(time.Hour), UpdatedAt: now,
	}
	if err := store.CreateAgentUpdateJobs(ctx, []agentupdate.Job{job}); err != nil {
		t.Fatal(err)
	}
	claimed, err := store.ClaimAgentUpdateJob(ctx, networkID, nodeID, now.Add(time.Second))
	if err != nil || claimed.State != "downloading" || claimed.Attempt != 1 {
		t.Fatalf("claim = %#v, err=%v", claimed, err)
	}
	recovered, err := store.ClaimAgentUpdateJob(ctx, networkID, nodeID, now.Add(1500*time.Millisecond))
	if err != nil || recovered.ID != claimed.ID || recovered.State != "downloading" || recovered.Attempt != claimed.Attempt {
		t.Fatalf("repeat claim did not recover the claimed job: %#v, err=%v", recovered, err)
	}
	if _, err := store.UpdateAgentUpdateJob(ctx, networkID, nodeID, job.ID, 2, "failed", "stale_attempt", "", now.Add(1500*time.Millisecond)); !errors.Is(err, agentupdate.ErrConflict) {
		t.Fatalf("stale attempt report error = %v, want ErrConflict", err)
	}
	for index, state := range []string{"verifying", "installing", "restarting", "succeeded"} {
		resultVersion := ""
		if state == "installing" || state == "succeeded" {
			resultVersion = job.ReleaseTag
		}
		updated, err := store.UpdateAgentUpdateJob(ctx, networkID, nodeID, job.ID, 1, state, "", resultVersion, now.Add(time.Duration(index+2)*time.Second))
		if err != nil || updated.State != state {
			t.Fatalf("report %q = %#v, err=%v", state, updated, err)
		}
		if state == "restarting" && updated.ResultVersion != job.ReleaseTag {
			t.Fatalf("omitted result version did not preserve prior value: %#v", updated)
		}
		if state == "restarting" {
			duplicate, err := store.UpdateAgentUpdateJob(ctx, networkID, nodeID, job.ID, 1, "restarting", "", "", now.Add(9*time.Second))
			if err != nil || duplicate.State != "restarting" || duplicate.ResultVersion != job.ReleaseTag {
				t.Fatalf("idempotent restarting report with omitted result version = %#v, err=%v", duplicate, err)
			}
		}
	}
	updated, err := store.UpdateAgentUpdateJob(ctx, networkID, nodeID, job.ID, 1, "succeeded", "", job.ReleaseTag, now.Add(10*time.Second))
	if err != nil || updated.State != "succeeded" {
		t.Fatalf("identical terminal report = %#v, err=%v", updated, err)
	}
	if _, err := store.UpdateAgentUpdateJob(ctx, networkID, nodeID, job.ID, 1, "failed", "update_failed", "", now.Add(11*time.Second)); !errors.Is(err, agentupdate.ErrConflict) {
		t.Fatalf("terminal transition error = %v, want ErrConflict", err)
	}
	var succeededAudits int64
	if err := store.db.Model(&agentUpdateAuditRow{}).Where("network_id = ? AND job_id = ? AND action = ?", networkID, job.ID, "succeeded").Count(&succeededAudits).Error; err != nil || succeededAudits != 1 {
		t.Fatalf("succeeded audit count = %d, err=%v", succeededAudits, err)
	}
	used, err := store.ConsumeAgentUpdateProofNonce(ctx, networkID, nodeID, "lifecycle-nonce-000000000001", now)
	if err != nil || !used {
		t.Fatalf("first nonce use = %t, err=%v", used, err)
	}
	used, err = store.ConsumeAgentUpdateProofNonce(ctx, networkID, nodeID, "lifecycle-nonce-000000000001", now.Add(time.Second))
	if err != nil || used {
		t.Fatalf("replayed nonce use = %t, err=%v", used, err)
	}
}

func TestPostgresAgentUpdateRetryAndUnregisterUseConsistentLockOrder(t *testing.T) {
	dsn := os.Getenv("PEERIMETER_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set PEERIMETER_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	store, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	now := time.Now().UTC().Truncate(time.Microsecond)
	networkID := fmt.Sprintf("retry-lock-%d", now.UnixNano())
	nodeID := "node-retry-lock"
	if err := store.CreateNetwork(ctx, networkID, json.RawMessage(fmt.Sprintf(`{"id":%q,"name":"Retry lock test","cidr":"10.252.0.0/24"}`, networkID))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.db.Exec("DELETE FROM networks WHERE id = ?", networkID) })
	if err := store.db.Create(&registrationRow{NetworkID: networkID, NodeID: nodeID, PublicKey: "retry-lock-key", Document: datatypes.JSON(`{"auth_type":"enrollment_token"}`)}).Error; err != nil {
		t.Fatal(err)
	}
	job := agentupdate.Job{
		ID: fmt.Sprintf("job-retry-lock-%d", now.UnixNano()), NetworkID: networkID, NodeID: nodeID,
		ReleaseTag: "v1.2.0", OS: "linux", Arch: "amd64", ArtifactSHA: "sha256:test",
		State: "failed", RequestedBy: "operator", QueuedAt: now, ExpiresAt: now.Add(time.Hour), UpdatedAt: now,
	}
	if err := store.CreateAgentUpdateJobs(ctx, []agentupdate.Job{job}); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	go func() {
		<-start
		_, err := store.RetryAgentUpdateJob(ctx, networkID, job.ID, "operator", now.Add(time.Second), now.Add(30*24*time.Hour))
		results <- err
	}()
	go func() {
		<-start
		results <- store.DeleteNode(ctx, networkID, nodeID)
	}()
	close(start)
	for i := 0; i < 2; i++ {
		select {
		case err := <-results:
			if err != nil && !errors.Is(err, agentupdate.ErrNotFound) {
				t.Fatalf("concurrent retry/unregister error = %v", err)
			}
		case <-ctx.Done():
			t.Fatalf("concurrent retry/unregister did not finish: %v", ctx.Err())
		}
	}
}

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

func TestPostgresCLIAuthCodeIsOneTimeAndCredentialsRotateByDevice(t *testing.T) {
	dsn := os.Getenv("PEERIMETER_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set PEERIMETER_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	store, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	for _, table := range []string{"cli_authorizations", "cli_credentials"} {
		var rowSecurity bool
		if err := store.db.Raw("SELECT c.relrowsecurity FROM pg_class c WHERE c.oid = to_regclass(?)", "public."+table).Scan(&rowSecurity).Error; err != nil {
			t.Fatalf("read %s row-level security: %v", table, err)
		}
		if !rowSecurity {
			t.Fatalf("row-level security is disabled for %s", table)
		}
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	deviceID := fmt.Sprintf("device-%d", now.UnixNano())
	t.Cleanup(func() {
		store.db.Exec("DELETE FROM cli_credentials WHERE username = ? AND device_id = ?", "operator", deviceID)
	})
	request := cliauth.Request{
		ID: fmt.Sprintf("request-%d", now.UnixNano()), DeviceID: deviceID,
		CallbackURI: "http://127.0.0.1:41231/callback", State: "state", CodeChallenge: "challenge",
		DeviceName: "Integration CLI", Status: "pending", ExpiresAt: now.Add(time.Minute),
	}
	if err := store.CreateCLIAuthorization(ctx, request); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.db.Exec("DELETE FROM cli_authorizations WHERE id = ?", request.ID) })
	pending := request
	pending.ID += "-second-pending"
	if err := store.CreateCLIAuthorization(ctx, pending); err != nil {
		t.Fatalf("create second pending authorization: %v", err)
	}
	t.Cleanup(func() { store.db.Exec("DELETE FROM cli_authorizations WHERE id = ?", pending.ID) })
	if err := store.ApproveCLIAuthorization(ctx, request.ID, "operator", "First name", []string{"network-a"}, "code-hash-one", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	first, err := store.ExchangeCLIAuthCode(ctx, "code-hash-one", "challenge", request.CallbackURI, "credential-one", "token-hash-one", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ExchangeCLIAuthCode(ctx, "code-hash-one", "challenge", request.CallbackURI, "credential-replay", "token-hash-replay", now); !errors.Is(err, cliauth.ErrNotFound) {
		t.Fatalf("replayed authorization code error = %v", err)
	}

	rotation := request
	rotation.ID = fmt.Sprintf("request-%d", now.UnixNano()+1)
	rotation.DeviceName = "Renamed CLI"
	rotation.Status = "pending"
	if err := store.CreateCLIAuthorization(ctx, rotation); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.db.Exec("DELETE FROM cli_authorizations WHERE id = ?", rotation.ID) })
	if err := store.ApproveCLIAuthorization(ctx, rotation.ID, "operator", rotation.DeviceName, []string{"network-b"}, "code-hash-two", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	second, err := store.ExchangeCLIAuthCode(ctx, "code-hash-two", "challenge", rotation.CallbackURI, "credential-two", "token-hash-two", now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != first.ID || second.Name != "Renamed CLI" || len(second.NetworkIDs) != 1 || second.NetworkIDs[0] != "network-b" {
		t.Fatalf("rotated credential = %#v; want stable ID and updated scope", second)
	}
	if valid, err := store.AuthenticateCLICredential(ctx, "token-hash-one", "network-a", now); err != nil || valid {
		t.Fatalf("old credential remained active after rotation: valid=%t err=%v", valid, err)
	}
	if valid, err := store.AuthenticateCLICredential(ctx, "token-hash-two", "network-a", now); err != nil || valid {
		t.Fatalf("rotated credential exceeded its scope: valid=%t err=%v", valid, err)
	}
	if valid, err := store.AuthenticateCLICredential(ctx, "token-hash-two", "network-b", now); err != nil || !valid {
		t.Fatalf("rotated credential failed for approved network: valid=%t err=%v", valid, err)
	}
	var used cliCredentialRow
	if err := store.db.First(&used, "token_hash = ?", "token-hash-two").Error; err != nil || used.LastUsedAt == nil {
		t.Fatalf("read initial CLI credential use: row=%#v err=%v", used, err)
	}
	initialLastUsed := *used.LastUsedAt
	if valid, err := store.AuthenticateCLICredential(ctx, "token-hash-two", "network-b", now.Add(30*time.Second)); err != nil || !valid {
		t.Fatalf("authenticate within last-used window: valid=%t err=%v", valid, err)
	}
	if err := store.db.First(&used, "token_hash = ?", "token-hash-two").Error; err != nil || used.LastUsedAt == nil || !used.LastUsedAt.Equal(initialLastUsed) {
		t.Fatalf("last-used timestamp changed within one minute: got=%v want=%v err=%v", used.LastUsedAt, initialLastUsed, err)
	}
	if valid, err := store.AuthenticateCLICredential(ctx, "token-hash-two", "network-b", now.Add(time.Minute+time.Second)); err != nil || !valid {
		t.Fatalf("authenticate after last-used window: valid=%t err=%v", valid, err)
	}
	if err := store.db.First(&used, "token_hash = ?", "token-hash-two").Error; err != nil || used.LastUsedAt == nil || !used.LastUsedAt.Equal(now.Add(time.Minute+time.Second)) {
		t.Fatalf("last-used timestamp did not refresh after one minute: got=%v err=%v", used.LastUsedAt, err)
	}

	renewed, err := store.RotateCLICredential(ctx, "token-hash-two", "token-hash-three", "rotation-000000000001", "network-b", now.Add(2*time.Minute))
	if err != nil || renewed.ID != first.ID || len(renewed.NetworkIDs) != 1 || renewed.NetworkIDs[0] != "network-b" {
		t.Fatalf("renew credential = %#v, err=%v", renewed, err)
	}
	if valid, err := store.AuthenticateCLICredential(ctx, "token-hash-two", "network-b", now.Add(2*time.Minute+time.Second)); err != nil || !valid {
		t.Fatalf("previous token did not remain valid during rotation grace: valid=%t err=%v", valid, err)
	}
	if valid, err := store.AuthenticateCLICredential(ctx, "token-hash-three", "network-b", now.Add(2*time.Minute+time.Second)); err != nil || !valid {
		t.Fatalf("renewed token was not active: valid=%t err=%v", valid, err)
	}
	activeHashes, err := store.ActiveCLICredentialTokenHashes(ctx, 10)
	if err != nil {
		t.Fatalf("restore active credential hashes: %v", err)
	}
	if !hasCredentialHash(activeHashes, "token-hash-three", time.Time{}) || !hasCredentialHash(activeHashes, "token-hash-two", now.Add(2*time.Minute+cliauth.CredentialRotationGrace)) {
		t.Fatalf("restored token hashes omit the active token or grace-period previous token: %#v", activeHashes)
	}
	retry, err := store.RotateCLICredential(ctx, "token-hash-two", "token-hash-three", "rotation-000000000001", "network-b", now.Add(2*time.Minute+2*time.Second))
	if err != nil || retry.ID != first.ID {
		t.Fatalf("idempotent renewal retry = %#v, err=%v", retry, err)
	}
	if _, err := store.RotateCLICredential(ctx, "token-hash-two", "token-hash-four", "rotation-000000000002", "network-b", now.Add(2*time.Minute+3*time.Second)); !errors.Is(err, cliauth.ErrNotFound) {
		t.Fatalf("previous token started a different rotation: err=%v", err)
	}
	if valid, err := store.AuthenticateCLICredential(ctx, "token-hash-two", "network-b", now.Add(2*time.Minute+cliauth.CredentialRotationGrace+time.Second)); err != nil || valid {
		t.Fatalf("previous token remained valid after grace: valid=%t err=%v", valid, err)
	}
	if _, err := store.RotateCLICredential(ctx, "token-hash-two", "token-hash-three", "rotation-000000000001", "network-b", now.Add(24*time.Hour)); err != nil {
		t.Fatalf("exact rotation replay failed after grace: %v", err)
	}
}

func hasCredentialHash(hashes []cliauth.CredentialTokenHash, hash string, expiry time.Time) bool {
	for _, candidate := range hashes {
		if candidate.Hash != hash {
			continue
		}
		if expiry.IsZero() {
			return candidate.ExpiresAt.IsZero()
		}
		delta := candidate.ExpiresAt.Sub(expiry)
		if delta >= -time.Millisecond && delta <= time.Millisecond {
			return true
		}
	}
	return false
}
