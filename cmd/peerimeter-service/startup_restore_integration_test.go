package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/peerimeter/peerimeter-service/internal/api"
	"github.com/peerimeter/peerimeter-service/internal/config"
)

const (
	restoredAPIKey = "restore-smoke-test-key"
)

func TestStartupFromRestoredStorage(t *testing.T) {
	t.Run("file backup", testFileStartupFromRestoredBackup)
	t.Run("PostgreSQL backup", testPostgresStartupFromRestoredBackup)
}

func testFileStartupFromRestoredBackup(t *testing.T) {
	t.Helper()
	networkID, nodeID := restoredRecordIDs()
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	dataFile := filepath.Join(dataDir, "config.json")
	cfg := restoreTestConfig("file")
	cfg.DataFile = dataFile
	store, closeStore, err := openStore(cfg, restoreTestLogger())
	if err != nil {
		t.Fatalf("open source file store: %v", err)
	}
	seedRestoredRecords(t, store, networkID, nodeID)
	closeStore()

	restoredDir := filepath.Join(root, "restored")
	if err := copyDirectory(dataDir, restoredDir); err != nil {
		t.Fatalf("restore file backup: %v", err)
	}
	cfg.DataFile = filepath.Join(restoredDir, "config.json")
	restoredStore, closeRestoredStore, err := openStore(cfg, restoreTestLogger())
	if err != nil {
		t.Fatalf("open restored file store: %v", err)
	}
	defer closeRestoredStore()
	assertRestoredAPIData(t, cfg, restoredStore, networkID, nodeID)
}

func testPostgresStartupFromRestoredBackup(t *testing.T) {
	t.Helper()
	networkID, nodeID := restoredRecordIDs()
	sourceURL := os.Getenv("PEERIMETER_TEST_DATABASE_URL")
	if sourceURL == "" {
		t.Skip("set PEERIMETER_TEST_DATABASE_URL to run PostgreSQL restore smoke test")
	}
	parsedURL, err := url.Parse(sourceURL)
	if err != nil || (parsedURL.Scheme != "postgres" && parsedURL.Scheme != "postgresql") || parsedURL.Path == "" {
		t.Fatal("PEERIMETER_TEST_DATABASE_URL must be a PostgreSQL URL with a database name")
	}
	parsedURL.RawQuery = withoutDatabaseNameQuery(parsedURL.RawQuery)
	if _, err := exec.LookPath("pg_dump"); err != nil {
		t.Fatalf("pg_dump is required for the PostgreSQL restore smoke test: %v", err)
	}
	if _, err := exec.LookPath("pg_restore"); err != nil {
		t.Fatalf("pg_restore is required for the PostgreSQL restore smoke test: %v", err)
	}

	ctx := context.Background()
	baseConfig, err := pgx.ParseConfig(sourceURL)
	if err != nil {
		t.Fatalf("parse PostgreSQL URL: %v", err)
	}
	adminConfig := baseConfig.Copy()
	adminConfig.Database = "postgres"
	admin, err := pgx.ConnectConfig(ctx, adminConfig)
	if err != nil {
		t.Fatalf("connect to PostgreSQL maintenance database: %v", err)
	}

	databaseSuffix := time.Now().UnixNano()
	sourceDatabase := fmt.Sprintf("peerimeter_backup_%d", databaseSuffix)
	restoredDatabase := fmt.Sprintf("peerimeter_restore_%d", databaseSuffix)
	sourceIdentifier := pgx.Identifier{sourceDatabase}.Sanitize()
	restoredIdentifier := pgx.Identifier{restoredDatabase}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+sourceIdentifier); err != nil {
		t.Fatalf("create isolated backup database: %v", err)
	}
	restoredDatabaseCreated := false
	t.Cleanup(func() {
		if restoredDatabaseCreated {
			if _, err := admin.Exec(context.Background(), "DROP DATABASE "+restoredIdentifier+" WITH (FORCE)"); err != nil {
				t.Errorf("drop isolated restore database: %v", err)
			}
		}
		if _, err := admin.Exec(context.Background(), "DROP DATABASE "+sourceIdentifier+" WITH (FORCE)"); err != nil {
			t.Errorf("drop isolated backup database: %v", err)
		}
		if err := admin.Close(context.Background()); err != nil {
			t.Errorf("close PostgreSQL maintenance connection: %v", err)
		}
	})

	sourceParsedURL := *parsedURL
	sourceParsedURL.Path = "/" + sourceDatabase
	sourceParsedURL.RawPath = ""
	cfg := restoreTestConfig("postgres")
	cfg.DatabaseURL = sourceParsedURL.String()
	sourceStore, closeSourceStore, err := openStore(cfg, restoreTestLogger())
	if err != nil {
		t.Fatalf("open PostgreSQL source store: %v", err)
	}
	seedRestoredRecords(t, sourceStore, networkID, nodeID)
	closeSourceStore()

	backupPath := filepath.Join(t.TempDir(), "peerimeter.dump")
	dump := exec.CommandContext(ctx, "pg_dump", "--format=custom", "--no-owner", "--no-acl", "--file", backupPath, cfg.DatabaseURL)
	if output, err := dump.CombinedOutput(); err != nil {
		t.Fatalf("create PostgreSQL backup: %v\n%s", err, output)
	}
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+restoredIdentifier); err != nil {
		t.Fatalf("create isolated restore database: %v", err)
	}
	restoredDatabaseCreated = true

	restoredURL := *parsedURL
	restoredURL.Path = "/" + restoredDatabase
	restoredURL.RawPath = ""
	restoredCfg := cfg
	restoredCfg.DatabaseURL = restoredURL.String()
	restore := exec.CommandContext(ctx, "pg_restore", "--exit-on-error", "--no-owner", "--no-acl", "--dbname", restoredCfg.DatabaseURL, backupPath)
	if output, err := restore.CombinedOutput(); err != nil {
		t.Fatalf("restore PostgreSQL backup: %v\n%s", err, output)
	}

	restoredStore, closeRestoredStore, err := openStore(restoredCfg, restoreTestLogger())
	if err != nil {
		t.Fatalf("open restored PostgreSQL store: %v", err)
	}
	defer closeRestoredStore()
	assertRestoredAPIData(t, restoredCfg, restoredStore, networkID, nodeID)
}

func withoutDatabaseNameQuery(rawQuery string) string {
	parts := strings.Split(rawQuery, "&")
	filtered := parts[:0]
	for _, part := range parts {
		name, _, _ := strings.Cut(part, "=")
		decodedName, err := url.QueryUnescape(name)
		if err == nil && decodedName == "dbname" {
			continue
		}
		filtered = append(filtered, part)
	}
	return strings.Join(filtered, "&")
}

func TestWithoutDatabaseNameQuery(t *testing.T) {
	got := withoutDatabaseNameQuery("dbname=override&sslmode=verify-full&password=foo%20bar")
	want := "sslmode=verify-full&password=foo%20bar"
	if got != want {
		t.Fatalf("withoutDatabaseNameQuery() = %q, want %q", got, want)
	}
}

func restoredRecordIDs() (string, string) {
	uniqueSuffix := time.Now().UnixNano()
	return fmt.Sprintf("restore-smoke-%d", uniqueSuffix), fmt.Sprintf("node-%d", uniqueSuffix)
}

func restoreTestConfig(backend string) config.Config {
	return config.Config{
		APIKey: restoredAPIKey, StorageBackend: backend, AutoMigrate: true,
		ListenAddr: "127.0.0.1", Port: "8080", RequireHTTPS: false,
		PublicAPIURL: "http://127.0.0.1:8080",
	}
}

func restoreTestLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

func seedRestoredRecords(t *testing.T, store api.ConfigStore, networkID, nodeID string) {
	t.Helper()
	ctx := context.Background()
	metadata := json.RawMessage(fmt.Sprintf(`{"version":1,"id":%q,"name":"Restored network","cidr":"10.91.0.0/24"}`, networkID))
	if err := store.CreateNetwork(ctx, networkID, metadata); err != nil {
		t.Fatalf("create persisted network metadata: %v", err)
	}
	if err := store.PutNetwork(ctx, networkID, json.RawMessage(`{"version":1,"nodes":[]}`)); err != nil {
		t.Fatalf("persist network config: %v", err)
	}
	if err := store.PutNode(ctx, networkID, nodeID, json.RawMessage(`{"version":1,"name":"restored node"}`)); err != nil {
		t.Fatalf("persist node config: %v", err)
	}
}

func assertRestoredAPIData(t *testing.T, cfg config.Config, store api.ConfigStore, networkID, nodeID string) {
	t.Helper()
	handler := newAPIHandler(cfg, restoreTestLogger(), store)
	call := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+restoredAPIKey)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	health := httptest.NewRecorder()
	handler.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/health", nil))
	if health.Code != http.StatusOK || !strings.Contains(health.Body.String(), `"success":true`) {
		t.Fatalf("restored service readiness = %d %s", health.Code, health.Body.String())
	}

	network := call("/api/v1/networks/" + networkID + "/config")
	var networkConfig struct {
		Version int               `json:"version"`
		Nodes   []json.RawMessage `json:"nodes"`
	}
	if network.Code != http.StatusOK || json.Unmarshal(network.Body.Bytes(), &networkConfig) != nil || networkConfig.Version != 1 || len(networkConfig.Nodes) != 0 {
		t.Fatalf("restored network config = %d %s", network.Code, network.Body.String())
	}
	node := call("/api/v1/networks/" + networkID + "/nodes/" + nodeID + "/config")
	var nodeConfig struct {
		Name string `json:"name"`
	}
	if node.Code != http.StatusOK || json.Unmarshal(node.Body.Bytes(), &nodeConfig) != nil || nodeConfig.Name != "restored node" {
		t.Fatalf("restored node config = %d %s", node.Code, node.Body.String())
	}
}

func copyDirectory(source, destination string) error {
	return filepath.WalkDir(source, func(sourcePath string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relativePath, err := filepath.Rel(source, sourcePath)
		if err != nil {
			return err
		}
		destinationPath := filepath.Join(destination, relativePath)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.IsDir() {
			return os.MkdirAll(destinationPath, info.Mode().Perm())
		}
		data, err := os.ReadFile(sourcePath)
		if err != nil {
			return err
		}
		return os.WriteFile(destinationPath, data, info.Mode().Perm())
	})
}
