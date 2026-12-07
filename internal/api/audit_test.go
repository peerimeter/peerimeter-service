package api

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/peerimeter/peerimeter-service/internal/endpointaudit"
)

type auditQueryStore struct {
	ConfigStore
	query endpointaudit.Query
}

func (store *auditQueryStore) AppendAudit(context.Context, string, []endpointaudit.Event) error {
	return nil
}

func (store *auditQueryStore) QueryAudit(_ context.Context, query endpointaudit.Query) (endpointaudit.Page, error) {
	store.query = query
	return endpointaudit.Page{Version: 1, Events: []endpointaudit.Event{}, Until: query.Until}, nil
}

func TestGetAuditEventsSupportsDescendingCursor(t *testing.T) {
	store := &auditQueryStore{}
	handler := New(Options{
		Key: "test-key", PublicURL: "https://service.example.test", Store: store,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), RequireHTTPS: true,
	})
	from := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	to := time.Now().UTC().Format(time.RFC3339Nano)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/network-1/audit-events?from="+from+"&to="+to+"&order=desc&before=51&until=99", nil)
	request.Header.Set("Authorization", "Bearer test-key")
	request.Header.Set("X-Forwarded-Proto", "https")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET descending audit page = %d, want 200: %s", response.Code, response.Body)
	}
	if !store.query.Descending || store.query.Before != 51 || store.query.Until != 99 {
		t.Fatalf("descending audit cursor not passed to store: %+v", store.query)
	}
}

func TestGetAuditEventsRejectsDescendingAfterCursor(t *testing.T) {
	store := &auditQueryStore{}
	handler := New(Options{
		Key: "test-key", PublicURL: "https://service.example.test", Store: store,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), RequireHTTPS: true,
	})
	from := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	to := time.Now().UTC().Format(time.RFC3339Nano)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/networks/network-1/audit-events?from="+from+"&to="+to+"&order=desc&after=51", nil)
	request.Header.Set("Authorization", "Bearer test-key")
	request.Header.Set("X-Forwarded-Proto", "https")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("GET descending page with after cursor = %d, want 400: %s", response.Code, response.Body)
	}
}

func TestValidReportedEventAcceptsCandidateRetained(t *testing.T) {
	now := time.Now().UTC()
	event := reportedEvent{
		EventID:    "0123456789abcdef0123456789abcdef",
		Kind:       "recovery_finished",
		OccurredAt: now,
		SyncID:     "fedcba9876543210fedcba9876543210",
		Result:     "candidate_retained",
	}
	if !validReportedEvent(event, "node-1", now) {
		t.Fatalf("validReportedEvent(%+v) = false, want true", event)
	}
}
