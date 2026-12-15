package postgresstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/api"
	"github.com/peerimeter/peerimeter-service/internal/endpointaudit"
)

func TestPostgresEndpointRecoveryContract(t *testing.T) {
	dsn := os.Getenv("PEERIMETER_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set PEERIMETER_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	store, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	network := fmt.Sprintf("endpoint-%d", time.Now().UnixNano())
	ctx := context.Background()
	if err := store.CreateNetwork(ctx, network, json.RawMessage(fmt.Sprintf(`{"id":%q,"name":"Recovery test","cidr":"10.253.1.0/24"}`, network))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.db.Exec("DELETE FROM networks WHERE id = ?", network) })
	handler := api.New(api.Options{Key: "test-only-key", PublicURL: "https://service.example.test", Store: store, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), RequireHTTPS: true})
	prefix := "/api/v1/networks/" + network
	call := func(method, suffix string, body any, want int) []byte {
		t.Helper()
		input, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(method, prefix+suffix, bytes.NewReader(input))
		request.Header.Set("Authorization", "Bearer test-only-key")
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("%s %s = %d, want %d: %s", method, suffix, response.Code, want, response.Body.String())
		}
		return response.Body.Bytes()
	}
	now := time.Now().UTC()
	key := func(value byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32)) }
	registration := func(key byte, endpoint string) map[string]any {
		return map[string]any{
			"version": 1, "public_key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{key}, 32)),
			"primary_interface": "eth0", "local_addresses": []string{"192.168.0.4/24"},
			"public_endpoint": endpoint, "listen_port": 51820,
		}
	}
	a := registration(1, "198.51.100.1:51820")
	b := registration(2, "198.51.100.2:51820")
	call(http.MethodPut, "/nodes/a/registration", a, http.StatusOK)
	call(http.MethodPut, "/nodes/b/registration", b, http.StatusOK)
	a["endpoint_candidate"] = map[string]any{"endpoint": "198.51.100.3:42000", "wireguard_endpoint": "198.51.100.3:51820", "source": "wireguard_socket_stun", "observed_at": now}
	var node struct {
		Public    string `json:"public_endpoint"`
		Candidate struct {
			Endpoint          string `json:"endpoint"`
			WireGuardEndpoint string `json:"wireguard_endpoint"`
			Revision          string `json:"revision"`
			Source            string `json:"source"`
		} `json:"endpoint_candidate"`
	}
	response := call(http.MethodPut, "/nodes/a/registration", a, http.StatusOK)
	if err := json.Unmarshal(response, &node); err != nil || node.Public != a["public_endpoint"] || node.Candidate.Revision == "" || node.Candidate.Source != "wireguard_socket_stun" {
		t.Fatalf("candidate replaced the advertised fallback or lacks revision: %s", response)
	}
	candidateAuditQuery := url.Values{"node_id": {"a"}, "from": {now.Add(-time.Minute).Format(time.RFC3339Nano)},
		"to": {time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)}}
	candidateAudit := call(http.MethodGet, "/audit-events?"+candidateAuditQuery.Encode(), nil, http.StatusOK)
	if !bytes.Contains(candidateAudit, []byte(`"kind":"endpoint_candidate_changed"`)) || !bytes.Contains(candidateAudit, []byte(`"source":"wireguard_socket_stun"`)) {
		t.Fatalf("WireGuard socket candidate source missing from audit: %s", candidateAudit)
	}
	firstRevision := node.Candidate.Revision
	projectedNodes, err := store.ListEndpointRecoveryRegistrations(ctx, network)
	if err != nil {
		t.Fatal(err)
	}
	var projectedRegistration map[string]json.RawMessage
	if err := json.Unmarshal(projectedNodes["a"], &projectedRegistration); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"public_key", "registered_at", "endpoint_candidate"} {
		if _, ok := projectedRegistration[field]; !ok {
			t.Errorf("recovery projection omitted %q: %s", field, projectedNodes["a"])
		}
	}
	for _, field := range []string{"primary_interface", "local_addresses", "public_endpoint", "listen_port"} {
		if _, ok := projectedRegistration[field]; ok {
			t.Errorf("recovery projection included unrelated %q: %s", field, projectedNodes["a"])
		}
	}
	var projectedCandidate map[string]json.RawMessage
	if err := json.Unmarshal(projectedRegistration["endpoint_candidate"], &projectedCandidate); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"revision", "wireguard_endpoint", "received_at"} {
		if _, ok := projectedCandidate[field]; !ok {
			t.Errorf("candidate projection omitted %q: %s", field, projectedRegistration["endpoint_candidate"])
		}
	}
	for _, field := range []string{"endpoint", "source", "observed_at", "latest_observed_at"} {
		if _, ok := projectedCandidate[field]; ok {
			t.Errorf("candidate projection included unrelated %q: %s", field, projectedRegistration["endpoint_candidate"])
		}
	}
	a["public_endpoint"] = "198.51.100.20:51820"
	a["endpoint_candidate"] = map[string]any{"endpoint": "198.51.100.3:42000", "wireguard_endpoint": "198.51.100.3:51820", "source": "standalone_stun", "observed_at": now.Add(time.Second)}
	response = call(http.MethodPut, "/nodes/a/registration", a, http.StatusOK)
	if err := json.Unmarshal(response, &node); err != nil || node.Public != "198.51.100.1:51820" ||
		node.Candidate.Revision != firstRevision || node.Candidate.Endpoint != "198.51.100.3:42000" ||
		node.Candidate.WireGuardEndpoint != "198.51.100.3:51820" {
		t.Fatalf("unchanged candidate cooldown or fallback was bypassed: %s", response)
	}
	var attempt string
	for _, id := range []string{"a", "b"} {
		response := call(http.MethodGet, "/nodes/"+id+"/endpoint-recovery", nil, http.StatusOK)
		var plan struct {
			Offers []struct {
				Attempt string `json:"attempt_id"`
			}
		}
		if err := json.Unmarshal(response, &plan); err != nil || len(plan.Offers) != 1 || plan.Offers[0].Attempt == "" {
			t.Fatalf("recovery plan: %s", response)
		}
		if attempt != "" && attempt != plan.Offers[0].Attempt {
			t.Fatalf("rendezvous IDs differ: %q and %q", attempt, plan.Offers[0].Attempt)
		}
		attempt = plan.Offers[0].Attempt
	}
	sampled := time.Now().UTC()
	healthBody := map[string]any{"version": 1, "public_key": key(1), "observed_at": sampled, "paths": []map[string]any{{
		"peer_id": "b", "peer_public_key": key(2), "state": "healthy", "evidence": "recent_handshake", "last_verified_handshake": sampled,
	}}}
	call(http.MethodPut, "/nodes/a/peer-health", healthBody, http.StatusNoContent)
	report := call(http.MethodGet, "/peer-health", nil, http.StatusOK)
	if !bytes.Contains(report, []byte(`"state":"healthy"`)) || !bytes.Contains(report, []byte(`"node_id":"a"`)) {
		t.Fatalf("health not visible: %s", report)
	}
	event := map[string]any{"event_id": endpointaudit.StableID("integration-report"), "occurred_at": now, "peer_node_id": "b",
		"kind": "peer_verification_reported", "attempt_id": attempt, "result": "unverified"}
	for range 2 {
		call(http.MethodPut, "/nodes/a/audit-events", map[string]any{"version": 1, "events": []any{event}}, http.StatusNoContent)
	}
	query := url.Values{"node_id": {"b"}, "peer_id": {"a"}, "from": {now.Add(-time.Minute).Format(time.RFC3339Nano)},
		"to": {time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)}}
	encoded := call(http.MethodGet, "/audit-events?"+query.Encode(), nil, http.StatusOK)
	var page endpointaudit.Page
	if err := json.Unmarshal(encoded, &page); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, event := range page.Events {
		kinds[event.Kind]++
	}
	if kinds["attempt_requested"] != 1 || kinds["attempt_delivered"] != 2 || kinds["peer_verification_reported"] != 1 {
		t.Fatalf("unexpected pair timeline: %v", kinds)
	}
	event["event_id"], event["result"], event["handshake_at"] = endpointaudit.StableID("integration-verified"), "verified", sampled
	event["occurred_at"], event["endpoint"] = time.Now().UTC(), "198.51.100.8:62350"
	event["node_public_key"], event["peer_public_key"] = key(1), key(2)
	call(http.MethodPut, "/nodes/a/audit-events", map[string]any{"version": 1, "events": []any{event}}, http.StatusNoContent)
	if err := store.db.Exec(`UPDATE registrations SET document = jsonb_set(document, '{endpoint_candidate,received_at}', to_jsonb(CAST(? AS text)))
		WHERE network_id = ? AND node_id = 'a'`, now.Add(-time.Minute).Format(time.RFC3339Nano), network).Error; err != nil {
		t.Fatal(err)
	}
	store.recoveryRegistrationCache.invalidate(network)
	history := call(http.MethodGet, "/nodes/a/endpoint-recovery?history=1", nil, http.StatusOK)
	if !bytes.Contains(history, []byte(`"peer_endpoint":"198.51.100.8:62350"`)) {
		t.Fatalf("verified path unavailable for startup revalidation: %s", history)
	}
	b["endpoint_candidate"] = map[string]any{"endpoint": "198.51.100.4:42000", "wireguard_endpoint": "198.51.100.4:51820", "source": "wireguard_socket_stun", "observed_at": time.Now().UTC()}
	response = call(http.MethodPut, "/nodes/b/registration", b, http.StatusOK)
	var peerNode struct {
		Candidate struct {
			Revision string `json:"revision"`
		} `json:"endpoint_candidate"`
	}
	if err := json.Unmarshal(response, &peerNode); err != nil || peerNode.Candidate.Revision == "" {
		t.Fatalf("peer endpoint candidate missing revision: %s", response)
	}
	projectedNodes, err = store.ListEndpointRecoveryRegistrations(ctx, network)
	if err != nil {
		t.Fatal(err)
	}
	var projectedPeer struct {
		Candidate struct {
			Revision string `json:"revision"`
		} `json:"endpoint_candidate"`
	}
	if err := json.Unmarshal(projectedNodes["b"], &projectedPeer); err != nil || projectedPeer.Candidate.Revision != peerNode.Candidate.Revision {
		t.Fatalf("registration cache did not refresh after update: projected=%s response=%s", projectedNodes["b"], response)
	}
	attemptID := endpointaudit.StableID("unverified-recovery-attempt")
	completedAt := time.Now().UTC().Add(-65 * time.Second)
	call(http.MethodPut, "/nodes/a/audit-events", map[string]any{"version": 1, "events": []any{map[string]any{
		"event_id": endpointaudit.StableID("unverified-recovery-report"), "occurred_at": completedAt,
		"peer_node_id": "b", "kind": "peer_verification_reported", "attempt_id": attemptID,
		"endpoint_revision": firstRevision, "peer_endpoint_revision": peerNode.Candidate.Revision,
		"result": "unverified", "endpoint": "198.51.100.8:62350",
		"node_public_key": key(1), "peer_public_key": key(2),
	}, map[string]any{
		"event_id": endpointaudit.StableID("newer-invalid-key-report"), "occurred_at": completedAt.Add(time.Second),
		"peer_node_id": "b", "kind": "peer_verification_reported", "attempt_id": endpointaudit.StableID("newer-invalid-key-attempt"),
		"endpoint_revision": firstRevision, "peer_endpoint_revision": peerNode.Candidate.Revision,
		"result": "unverified", "endpoint": "198.51.100.8:62350",
		"node_public_key": key(3), "peer_public_key": key(2),
	}, map[string]any{
		"event_id": endpointaudit.StableID("newer-missing-attempt-report"), "occurred_at": completedAt.Add(2 * time.Second),
		"peer_node_id": "b", "kind": "peer_verification_reported",
		"endpoint_revision": firstRevision, "peer_endpoint_revision": peerNode.Candidate.Revision,
		"result": "unverified", "endpoint": "198.51.100.8:62350",
		"node_public_key": key(1), "peer_public_key": key(2),
	}}}, http.StatusNoContent)
	history = call(http.MethodGet, "/nodes/a/endpoint-recovery?history=1", nil, http.StatusOK)
	var retryPlan struct {
		History []struct {
			AttemptID         string    `json:"attempt_id"`
			PreviousAttemptID string    `json:"previous_attempt_id"`
			DelayedAttemptID  string    `json:"delayed_attempt_id"`
			CompletedAt       time.Time `json:"previous_completed_at"`
			DelayedEndpoint   string    `json:"delayed_endpoint"`
		} `json:"revalidation_offers"`
	}
	if err := json.Unmarshal(history, &retryPlan); err != nil {
		t.Fatal(err)
	}
	var retryOffer struct {
		AttemptID string `json:"attempt_id"`
	}
	for _, offer := range retryPlan.History {
		if offer.DelayedAttemptID == attemptID {
			if offer.AttemptID == attemptID || offer.PreviousAttemptID != attemptID || !offer.CompletedAt.Equal(completedAt) || offer.DelayedEndpoint != "198.51.100.8:62350" {
				t.Fatalf("retry offer lost original attempt evidence: %+v", offer)
			}
			retryOffer.AttemptID = offer.AttemptID
		}
	}
	if retryOffer.AttemptID == "" {
		t.Fatalf("recent unverified attempt did not produce retry offer: %s", history)
	}
	call(http.MethodPut, "/nodes/a/audit-events", map[string]any{"version": 1, "events": []any{map[string]any{
		"event_id": endpointaudit.StableID("unverified-recovery-retry-request"), "occurred_at": time.Now().UTC(),
		"peer_node_id": "b", "kind": "attempt_retry_requested", "attempt_id": retryOffer.AttemptID,
		"previous_attempt_id": attemptID, "endpoint_revision": firstRevision,
		"peer_endpoint_revision": peerNode.Candidate.Revision,
	}, map[string]any{
		"event_id": endpointaudit.StableID("unverified-retry-result-without-link"), "occurred_at": time.Now().UTC(),
		"peer_node_id": "b", "kind": "peer_verification_reported", "attempt_id": retryOffer.AttemptID,
		"endpoint_revision": firstRevision, "peer_endpoint_revision": peerNode.Candidate.Revision,
		"result": "unverified", "endpoint": "198.51.100.8:62350",
		"node_public_key": key(1), "peer_public_key": key(2),
	}}}, http.StatusNoContent)
	history = call(http.MethodGet, "/nodes/a/endpoint-recovery?history=1", nil, http.StatusOK)
	if bytes.Contains(history, []byte(`"delayed_attempt_id":"`+attemptID+`"`)) {
		t.Fatalf("retry offer was repeated after retry audit: %s", history)
	}
	call(http.MethodDelete, "/nodes/b", nil, http.StatusNoContent)
	call(http.MethodPut, "/nodes/b/registration", registration(3, "198.51.100.4:51820"), http.StatusOK)
	report = call(http.MethodGet, "/peer-health", nil, http.StatusOK)
	if bytes.Contains(report, []byte(`"state":"healthy"`)) {
		t.Fatalf("old peer key remained healthy after re-enrollment: %s", report)
	}
	history = call(http.MethodGet, "/nodes/a/endpoint-recovery?history=1", nil, http.StatusOK)
	if bytes.Contains(history, []byte(`"revalidation_offers"`)) {
		t.Fatalf("old peer key remained eligible for revalidation: %s", history)
	}

	pagedEvents := make([]endpointaudit.Event, 205)
	for i := range pagedEvents {
		pagedEvents[i] = endpointaudit.Event{
			Version: 1, EventID: endpointaudit.StableID("descending-page", fmt.Sprint(i)), Kind: "sync_started",
			Origin: "service", NetworkID: network, NodeID: "desc-pagination", OccurredAt: time.Now().UTC(),
		}
	}
	if err := store.AppendAudit(ctx, network, pagedEvents); err != nil {
		t.Fatal(err)
	}
	descendingQuery := url.Values{
		"from":    {time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)},
		"to":      {time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)},
		"node_id": {"desc-pagination"},
		"order":   {"desc"},
	}
	var newest endpointaudit.Page
	if err := json.Unmarshal(call(http.MethodGet, "/audit-events?"+descendingQuery.Encode(), nil, http.StatusOK), &newest); err != nil {
		t.Fatal(err)
	}
	if len(newest.Events) != endpointaudit.MaxPage || !newest.More || newest.NextBefore != newest.Events[len(newest.Events)-1].ID {
		t.Fatalf("descending first page cursor = %+v", newest)
	}
	for i := 1; i < len(newest.Events); i++ {
		if newest.Events[i-1].ID <= newest.Events[i].ID {
			t.Fatalf("descending page is not newest first: %d then %d", newest.Events[i-1].ID, newest.Events[i].ID)
		}
	}
	descendingQuery.Set("before", fmt.Sprint(newest.NextBefore))
	descendingQuery.Set("until", fmt.Sprint(newest.Until))
	var older endpointaudit.Page
	if err := json.Unmarshal(call(http.MethodGet, "/audit-events?"+descendingQuery.Encode(), nil, http.StatusOK), &older); err != nil {
		t.Fatal(err)
	}
	if len(older.Events) != 5 || older.Events[0].ID >= newest.Events[len(newest.Events)-1].ID || older.More {
		t.Fatalf("descending continuation page = %+v", older)
	}
}
