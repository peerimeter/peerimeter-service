package postgresstore

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

func TestPostgresDuplicateEndpointMigrationCanBeRetried(t *testing.T) {
	databaseURL := os.Getenv("PEERIMETER_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set PEERIMETER_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}

	ctx := context.Background()
	baseConfig, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		t.Fatalf("parse integration database URL: %v", err)
	}
	adminConfig := baseConfig.Copy()
	adminConfig.Database = "postgres"
	admin, err := pgx.ConnectConfig(ctx, adminConfig)
	if err != nil {
		t.Fatalf("connect to PostgreSQL maintenance database: %v", err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })

	databaseName := fmt.Sprintf("peerimeter_migration_%d", time.Now().UnixNano())
	identifier := pgx.Identifier{databaseName}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+identifier); err != nil {
		t.Fatalf("create isolated migration database: %v", err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(ctx, "DROP DATABASE "+identifier+" WITH (FORCE)"); err != nil {
			t.Errorf("drop isolated migration database: %v", err)
		}
	})

	targetConfig := baseConfig.Copy()
	targetConfig.Database = databaseName
	database := stdlib.OpenDB(*targetConfig)
	database.SetMaxOpenConns(2)
	gormDB, err := gorm.Open(postgres.New(postgres.Config{Conn: database}), &gorm.Config{
		Logger: gormlogger.Default.LogMode(gormlogger.Silent),
	})
	if err != nil {
		_ = database.Close()
		t.Fatalf("connect to isolated migration database: %v", err)
	}
	store := &Store{db: gormDB}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close isolated migration database: %v", err)
		}
	})

	provider, err := store.migrationProvider()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, 2); err != nil {
		t.Fatalf("apply migrations through version 002: %v", err)
	}

	const networkID = "legacy-network"
	if err := store.db.Exec(`INSERT INTO networks (id, metadata) VALUES (?, '{}'::jsonb)`, networkID).Error; err != nil {
		t.Fatalf("create legacy network: %v", err)
	}
	const endpoint = "203.0.113.20:51820"
	for _, nodeID := range []string{"legacy-a", "legacy-b"} {
		document := fmt.Sprintf(`{"public_endpoint":%q}`, endpoint)
		if err := store.db.Exec(`INSERT INTO registrations (network_id, node_id, public_key, document) VALUES (?, ?, ?, ?::jsonb)`,
			networkID, nodeID, nodeID+"-key", document).Error; err != nil {
			t.Fatalf("insert legacy registration %s: %v", nodeID, err)
		}
	}

	if err := store.migrate(); err == nil {
		t.Fatal("migration 003 succeeded with duplicate legacy endpoints")
	}
	var migrationVersion int64
	if err := store.db.Raw(`SELECT version_id FROM goose_db_version WHERE is_applied ORDER BY version_id DESC LIMIT 1`).Scan(&migrationVersion).Error; err != nil {
		t.Fatalf("read migration version after failed upgrade: %v", err)
	}
	if migrationVersion != 2 {
		t.Fatalf("migration version after failed upgrade = %d, want 2", migrationVersion)
	}

	if err := store.db.Exec(`DELETE FROM registrations WHERE network_id = ? AND node_id = 'legacy-b'`, networkID).Error; err != nil {
		t.Fatalf("resolve duplicate legacy registration: %v", err)
	}
	if err := store.migrate(); err != nil {
		t.Fatalf("retry migrations after resolving duplicates: %v", err)
	}

	duplicateDocument := fmt.Sprintf(`{"public_endpoint":%q}`, endpoint)
	if err := store.db.Exec(`INSERT INTO registrations (network_id, node_id, public_key, document) VALUES (?, ?, ?, ?::jsonb)`,
		networkID, "legacy-c", "legacy-c-key", duplicateDocument).Error; err == nil {
		t.Fatal("migration 003 did not reject a duplicate endpoint after retry")
	}
}
