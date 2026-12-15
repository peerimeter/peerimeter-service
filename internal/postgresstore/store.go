package postgresstore

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/peerimeter/peerimeter-service/internal/configstore"
	"github.com/peerimeter/peerimeter-service/internal/endpointaudit"
	"github.com/peerimeter/peerimeter-service/internal/networking"
	"github.com/peerimeter/peerimeter-service/internal/noderegistration"
	"github.com/peerimeter/peerimeter-service/internal/peerhealth"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
	"gorm.io/datatypes"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	gormlogger "gorm.io/gorm/logger"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

const advisoryLockKey int64 = 0x70656572696d6574

type Store struct {
	db                        *gorm.DB
	recoveryRegistrationCache endpointRecoveryRegistrationCache
}

// TLSOptions configures PostgreSQL certificate trust and explicit sslmode=require use.
type TLSOptions struct {
	CACertPEM           string
	AllowSSLModeRequire bool
}

type networkRow struct {
	ID       string `gorm:"primaryKey"`
	Metadata datatypes.JSON
	Config   datatypes.JSON
}

func (networkRow) TableName() string { return "networks" }

type nodeRow struct {
	NetworkID string `gorm:"primaryKey"`
	NodeID    string `gorm:"primaryKey"`
	Config    datatypes.JSON
}

func (nodeRow) TableName() string { return "nodes" }

type registrationRow struct {
	NetworkID string `gorm:"primaryKey"`
	NodeID    string `gorm:"primaryKey"`
	PublicKey string
	Document  datatypes.JSON
}

func (registrationRow) TableName() string { return "registrations" }

func Open(databaseURL string, options ...TLSOptions) (*Store, error) {
	return open(databaseURL, true, firstTLSOptions(options))
}

// OpenWithoutMigrations connects to PostgreSQL without applying schema changes.
func OpenWithoutMigrations(databaseURL string, options ...TLSOptions) (*Store, error) {
	return open(databaseURL, false, firstTLSOptions(options))
}

// Migrate applies all pending embedded PostgreSQL migrations.
func Migrate(databaseURL string, options ...TLSOptions) error {
	store, err := open(databaseURL, false, firstTLSOptions(options))
	if err != nil {
		return err
	}
	defer store.Close()
	return store.migrate()
}

func (s *Store) migrate() error {
	provider, err := s.migrationProvider()
	if err != nil {
		return err
	}
	if _, err := provider.Up(context.Background()); err != nil {
		return fmt.Errorf("apply PostgreSQL migrations: %w", err)
	}
	return nil
}

func (s *Store) migrationProvider() (*goose.Provider, error) {
	sqlDB, err := s.db.DB()
	if err != nil {
		return nil, fmt.Errorf("get PostgreSQL connection pool: %w", err)
	}
	migrations, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		return nil, fmt.Errorf("open embedded PostgreSQL migrations: %w", err)
	}
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return nil, fmt.Errorf("configure PostgreSQL migration lock: %w", err)
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations, goose.WithSessionLocker(locker))
	if err != nil {
		return nil, fmt.Errorf("configure PostgreSQL migrations: %w", err)
	}
	return provider, nil
}

func firstTLSOptions(options []TLSOptions) TLSOptions {
	if len(options) == 0 {
		return TLSOptions{}
	}
	return options[0]
}

func open(databaseURL string, autoMigrate bool, options TLSOptions) (*Store, error) {
	pgConfig, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		return nil, errors.New("PostgreSQL URL is invalid")
	}
	if err := validateTLSConfig(databaseURL, &pgConfig.Config, options.AllowSSLModeRequire); err != nil {
		return nil, err
	}
	if err := appendDatabaseCACert(&pgConfig.Config, options.CACertPEM); err != nil {
		return nil, err
	}
	dbLogger := gormlogger.New(log.New(io.Discard, "", 0), gormlogger.Config{
		LogLevel:                  gormlogger.Silent,
		IgnoreRecordNotFoundError: true,
		ParameterizedQueries:      true,
	})
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: stdlib.OpenDB(*pgConfig)}), &gorm.Config{Logger: dbLogger})
	if err != nil {
		return nil, fmt.Errorf("connect to PostgreSQL: %w", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("get PostgreSQL connection pool: %w", err)
	}
	if err := sqlDB.Ping(); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("ping PostgreSQL: %w", err)
	}
	store := &Store{db: db}
	if autoMigrate {
		if err := store.migrate(); err != nil {
			_ = sqlDB.Close()
			return nil, err
		}
	}
	return store, nil
}

func validateTLSConfig(databaseURL string, config *pgconn.Config, allowSSLModeRequire bool) error {
	endpoints := make([]pgEndpoint, 0, 1+len(config.Fallbacks))
	endpoints = append(endpoints, pgEndpoint{host: config.Host, tls: config.TLSConfig})
	for _, fallback := range config.Fallbacks {
		endpoints = append(endpoints, pgEndpoint{host: fallback.Host, tls: fallback.TLSConfig})
	}
	if len(endpoints) == 0 {
		return errors.New("PostgreSQL URL must include a valid host")
	}
	allTLSDisabled := true
	allTLSVerified := true
	allHostsLocal := true
	for _, endpoint := range endpoints {
		if endpoint.tls != nil {
			allTLSDisabled = false
			if endpoint.tls.InsecureSkipVerify || endpoint.tls.ServerName == "" {
				allTLSVerified = false
			}
		} else {
			allTLSVerified = false
		}
		if !isLocalDatabaseHost(endpoint.host) {
			allHostsLocal = false
		}
	}
	if allTLSDisabled && allHostsLocal {
		return nil
	}
	if allTLSVerified {
		return nil
	}
	if allowSSLModeRequire && databaseURLSSLMode(databaseURL) == "require" && allEndpointsUseTLS(endpoints) {
		return nil
	}
	return errors.New("PostgreSQL connections require sslmode=verify-full; sslmode=require needs PEERIMETER_DATABASE_ALLOW_SSLMODE_REQUIRE=true, and sslmode=disable is allowed only for local development hosts")
}

func validateTLSMode(databaseURL string) error {
	config, err := pgconn.ParseConfig(databaseURL)
	if err != nil {
		return errors.New("PostgreSQL URL is invalid")
	}
	return validateTLSConfig(databaseURL, config, false)
}

func allEndpointsUseTLS(endpoints []pgEndpoint) bool {
	for _, endpoint := range endpoints {
		if endpoint.tls == nil {
			return false
		}
	}
	return true
}

func databaseURLSSLMode(databaseURL string) string {
	if parsed, err := url.Parse(databaseURL); err == nil && parsed.Scheme != "" {
		return parsed.Query().Get("sslmode")
	}
	sslmode := ""
	for remaining := databaseURL; len(remaining) > 0; {
		key, value, rest, ok := nextKeywordValue(remaining)
		if !ok {
			return ""
		}
		if key == "sslmode" {
			sslmode = value
		}
		remaining = rest
	}
	return sslmode
}

func nextKeywordValue(remaining string) (key, value, rest string, ok bool) {
	eqIndex := strings.IndexByte(remaining, '=')
	if eqIndex < 0 {
		return "", "", "", false
	}
	key = strings.Trim(remaining[:eqIndex], " \t\n\r\v\f")
	remaining = strings.TrimLeft(remaining[eqIndex+1:], " \t\n\r\v\f")
	if len(remaining) > 0 && remaining[0] == '\'' {
		remaining = remaining[1:]
		end := 0
		for ; end < len(remaining); end++ {
			if remaining[end] == '\\' {
				end++
				continue
			}
			if remaining[end] == '\'' {
				break
			}
		}
		if end >= len(remaining) {
			return "", "", "", false
		}
		return key, unescapeKeywordValue(remaining[:end]), remaining[end+1:], true
	}
	end := 0
	for ; end < len(remaining); end++ {
		if strings.ContainsRune(" \t\n\r\v\f", rune(remaining[end])) {
			break
		}
		if remaining[end] == '\\' {
			end++
			if end == len(remaining) {
				return "", "", "", false
			}
		}
	}
	value = unescapeKeywordValue(remaining[:end])
	if end < len(remaining) {
		end++
	}
	return key, value, remaining[end:], true
}

func unescapeKeywordValue(value string) string {
	return strings.ReplaceAll(strings.ReplaceAll(value, "\\\\", "\\"), "\\'", "'")
}

func appendDatabaseCACert(config *pgconn.Config, certPEM string) error {
	if strings.TrimSpace(certPEM) == "" {
		return nil
	}
	if !x509.NewCertPool().AppendCertsFromPEM([]byte(certPEM)) {
		return errors.New("PEERIMETER_DATABASE_CA_CERT must contain a valid PEM certificate")
	}
	if config.TLSConfig != nil {
		roots, err := rootsWithDatabaseCACert(config.TLSConfig.RootCAs, certPEM)
		if err != nil {
			return err
		}
		config.TLSConfig.RootCAs = roots
	}
	for i, fallback := range config.Fallbacks {
		if fallback.TLSConfig == nil {
			continue
		}
		roots, err := rootsWithDatabaseCACert(fallback.TLSConfig.RootCAs, certPEM)
		if err != nil {
			return err
		}
		config.Fallbacks[i].TLSConfig.RootCAs = roots
	}
	return nil
}

func rootsWithDatabaseCACert(existing *x509.CertPool, certPEM string) (*x509.CertPool, error) {
	roots := existing
	if roots != nil {
		roots = roots.Clone()
	} else {
		var err error
		roots, err = x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
	}
	if !roots.AppendCertsFromPEM([]byte(certPEM)) {
		return nil, errors.New("PEERIMETER_DATABASE_CA_CERT must contain a valid PEM certificate")
	}
	return roots, nil
}

type pgEndpoint struct {
	host string
	tls  *tls.Config
}

func isLocalDatabaseHost(host string) bool {
	if filepath.IsAbs(host) {
		return true
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if hostPort := net.ParseIP(host); hostPort != nil {
		return hostPort.IsLoopback()
	}
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	if host == "localhost" || host == "postgres" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func (s *Store) Close() error {
	db, err := s.db.DB()
	if err != nil {
		return err
	}
	return db.Close()
}

// Ping checks that the PostgreSQL connection pool can reach the database.
func (s *Store) Ping(ctx context.Context) error {
	db, err := s.db.DB()
	if err != nil {
		return fmt.Errorf("get PostgreSQL connection pool: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("ping PostgreSQL: %w", err)
	}
	return nil
}

func (s *Store) GetNetwork(ctx context.Context, id string) (json.RawMessage, error) {
	if !networking.ValidID(id) {
		return nil, configstore.ErrInvalidID
	}
	var row networkRow
	err := s.db.WithContext(ctx).Where("id = ? AND config IS NOT NULL", id).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, configstore.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return json.RawMessage(row.Config), nil
}
func (s *Store) GetNetworkMetadata(ctx context.Context, id string) (json.RawMessage, error) {
	if !networking.ValidID(id) {
		return nil, configstore.ErrInvalidID
	}
	var row networkRow
	err := s.db.WithContext(ctx).Where("id = ? AND metadata IS NOT NULL", id).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, configstore.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return json.RawMessage(row.Metadata), nil
}
func (s *Store) GetNode(ctx context.Context, networkID, nodeID string) (json.RawMessage, error) {
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		return nil, configstore.ErrInvalidID
	}
	var row nodeRow
	err := s.db.WithContext(ctx).Where("network_id = ? AND node_id = ?", networkID, nodeID).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, configstore.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return json.RawMessage(row.Config), nil
}

func (s *Store) GetRegistration(ctx context.Context, networkID, nodeID string) (json.RawMessage, error) {
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		return nil, configstore.ErrInvalidID
	}
	var row registrationRow
	err := s.db.WithContext(ctx).Where("network_id = ? AND node_id = ?", networkID, nodeID).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, configstore.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return json.RawMessage(row.Document), nil
}
func (s *Store) ListRegisteredNodes(ctx context.Context, networkID string) (map[string]json.RawMessage, error) {
	if !networking.ValidID(networkID) {
		return nil, configstore.ErrInvalidID
	}
	type resultRow struct {
		NodeID   *string
		Document datatypes.JSON
	}
	var rows []resultRow
	if err := s.db.WithContext(ctx).Table("networks AS network").
		Select("registrations.node_id, registrations.document").
		Joins("LEFT JOIN registrations ON registrations.network_id = network.id").
		Where("network.id = ?", networkID).Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, configstore.ErrNotFound
	}
	result := make(map[string]json.RawMessage, len(rows))
	for _, row := range rows {
		if row.NodeID != nil {
			result[*row.NodeID] = json.RawMessage(row.Document)
		}
	}
	return result, nil
}

// ListEndpointRecoveryRegistrations projects only fields needed for recovery decisions.
func (s *Store) ListEndpointRecoveryRegistrations(ctx context.Context, networkID string) (map[string]json.RawMessage, error) {
	if !networking.ValidID(networkID) {
		return nil, configstore.ErrInvalidID
	}
	return s.recoveryRegistrationCache.load(ctx, networkID, s.queryEndpointRecoveryRegistrations)
}

func (s *Store) queryEndpointRecoveryRegistrations(ctx context.Context, networkID string) (map[string]json.RawMessage, error) {
	type resultRow struct {
		NodeID   *string
		Document datatypes.JSON
	}
	var rows []resultRow
	if err := s.db.WithContext(ctx).Table("networks AS network").
		Select(`registrations.node_id, jsonb_strip_nulls(jsonb_build_object(
			'public_key', registrations.document->'public_key',
			'registered_at', registrations.document->'registered_at',
			'endpoint_candidate', CASE
				WHEN jsonb_typeof(registrations.document->'endpoint_candidate') = 'object' THEN jsonb_build_object(
					'revision', registrations.document#>'{endpoint_candidate,revision}',
					'wireguard_endpoint', registrations.document#>'{endpoint_candidate,wireguard_endpoint}',
					'received_at', registrations.document#>'{endpoint_candidate,received_at}'
				)
				ELSE NULL
			END
		)) AS document`).
		Joins("LEFT JOIN registrations ON registrations.network_id = network.id").
		Where("network.id = ?", networkID).Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, configstore.ErrNotFound
	}
	result := make(map[string]json.RawMessage, len(rows))
	for _, row := range rows {
		if row.NodeID != nil {
			result[*row.NodeID] = json.RawMessage(row.Document)
		}
	}
	return result, nil
}

// ListAgentPeerRegistrations projects only fields consumed by the agent peer sync.
func (s *Store) ListAgentPeerRegistrations(ctx context.Context, networkID string) (map[string]json.RawMessage, error) {
	if !networking.ValidID(networkID) {
		return nil, configstore.ErrInvalidID
	}
	type resultRow struct {
		NodeID   *string
		Document datatypes.JSON
	}
	var rows []resultRow
	if err := s.db.WithContext(ctx).Table("networks AS network").
		Select(`registrations.node_id, jsonb_strip_nulls(jsonb_build_object(
			'version', registrations.document->'version',
			'node_id', registrations.document->'node_id',
			'public_key', registrations.document->'public_key',
			'registered_at', registrations.document->'registered_at',
			'tunnel_address', registrations.document->'tunnel_address',
			'listen_port', registrations.document->'listen_port',
			'local_addresses', registrations.document->'local_addresses',
			'primary_interface', registrations.document->'primary_interface',
			'public_endpoint', registrations.document->'public_endpoint',
			'endpoint_candidate', registrations.document->'endpoint_candidate',
			'maintenance_endpoint', registrations.document->'maintenance_endpoint'
		)) AS document`).
		Joins("LEFT JOIN registrations ON registrations.network_id = network.id").
		Where("network.id = ?", networkID).Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, configstore.ErrNotFound
	}
	result := make(map[string]json.RawMessage, len(rows))
	for _, row := range rows {
		if row.NodeID != nil {
			result[*row.NodeID] = json.RawMessage(row.Document)
		}
	}
	return result, nil
}

// AgentPeerListETag returns the registration revision and this agent's health-report revision.
func (s *Store) AgentPeerListETag(ctx context.Context, networkID, nodeID string) (string, error) {
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		return "", configstore.ErrInvalidID
	}
	var row struct {
		Version        int64
		HealthVersion  int64
		HealthDocument []byte
	}
	result := s.db.WithContext(ctx).Raw(`
		SELECT network.peer_list_version AS version,
		       COALESCE(health.peer_list_version, 0) AS health_version,
		       health.document AS health_document
		FROM networks AS network
		LEFT JOIN peer_health_reports AS health ON health.network_id = network.id AND health.node_id = ?
		WHERE network.id = ?`, nodeID, networkID).Scan(&row)
	if result.Error != nil {
		return "", result.Error
	}
	if result.RowsAffected == 0 {
		return "", configstore.ErrNotFound
	}
	healthRevision := "none"
	if len(row.HealthDocument) != 0 {
		report, err := agentPeerListHealthReport(row.HealthDocument)
		if err != nil {
			healthRevision = "invalid"
		} else {
			registrations, err := s.agentPeerHealthRegistrations(ctx, s.db, networkID, agentPeerHealthNodeIDs(report))
			if err != nil {
				return "", err
			}
			healthRevision = strconv.FormatInt(row.HealthVersion, 10) + ":" + agentPeerHealthListRevision(time.Now().UTC(), nodeID, report, registrations)
		}
	}
	return strconv.FormatInt(row.Version, 10) + ":" + healthRevision, nil
}

func agentPeerListHealthReport(document []byte) (peerhealth.Received, error) {
	var report peerhealth.Received
	if err := json.Unmarshal(document, &report); err != nil {
		return report, err
	}
	return report, nil
}

func agentPeerHealthNodeIDs(reports ...peerhealth.Received) []string {
	var nodeIDs []string
	seenNodeIDs := make(map[string]bool)
	for _, report := range reports {
		if !seenNodeIDs[report.NodeID] {
			nodeIDs = append(nodeIDs, report.NodeID)
			seenNodeIDs[report.NodeID] = true
		}
		for _, path := range report.Paths {
			if !seenNodeIDs[path.PeerID] {
				nodeIDs = append(nodeIDs, path.PeerID)
				seenNodeIDs[path.PeerID] = true
			}
		}
	}
	return nodeIDs
}

func (s *Store) agentPeerHealthRegistrations(ctx context.Context, db *gorm.DB, networkID string, nodeIDs []string) (map[string]peerhealth.Registration, error) {
	registrations := make(map[string]peerhealth.Registration, len(nodeIDs))
	if len(nodeIDs) == 0 {
		return registrations, nil
	}
	var rows []struct {
		NodeID   string
		Document []byte
	}
	if err := db.WithContext(ctx).Raw(`
		SELECT node_id, jsonb_build_object(
			'public_key', document->'public_key',
			'registered_at', document->'registered_at'
		) AS document
		FROM registrations
		WHERE network_id = ? AND node_id IN ?`, networkID, nodeIDs).Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, row := range rows {
		var registration peerhealth.Registration
		if err := json.Unmarshal(row.Document, &registration); err == nil && registration.PublicKey != "" {
			registrations[row.NodeID] = registration
		}
	}
	return registrations, nil
}

func agentPeerHealthListRevision(now time.Time, nodeID string, report peerhealth.Received, registrations map[string]peerhealth.Registration) string {
	if report.ObservedAt.Before(now.Add(-peerhealth.Lifetime)) || report.ObservedAt.After(now.Add(10*time.Second)) ||
		report.ReceivedAt.Before(now.Add(-peerhealth.Lifetime)) || report.ReceivedAt.After(now.Add(10*time.Second)) || report.NodeID != nodeID {
		return "inactive"
	}
	reporter, ok := registrations[report.NodeID]
	if !ok || reporter.PublicKey != report.PublicKey || report.ObservedAt.Before(reporter.RegisteredAt) {
		return "active:none"
	}
	observed := make(map[string]string, len(report.Paths))
	for _, path := range report.Paths {
		peer, exists := registrations[path.PeerID]
		if path.PeerID == report.NodeID || path.State != "healthy" || path.Evidence != "recent_handshake" ||
			!exists || peer.PublicKey != path.PublicKey || report.ObservedAt.Before(peer.RegisteredAt) ||
			path.LastVerifiedHandshake.IsZero() || path.LastVerifiedHandshake.After(report.ObservedAt) ||
			path.LastVerifiedHandshake.Before(now.Add(-peerhealth.VerificationWindow)) ||
			path.LastVerifiedHandshake.Before(reporter.RegisteredAt) || path.LastVerifiedHandshake.Before(peer.RegisteredAt) ||
			!validAgentObservedEndpoint(path.ObservedEndpoint) {
			continue
		}
		observed[path.PeerID] = path.ObservedEndpoint
	}
	peerIDs := make([]string, 0, len(observed))
	for peerID := range observed {
		peerIDs = append(peerIDs, peerID)
	}
	sort.Strings(peerIDs)
	var signature strings.Builder
	signature.WriteString(report.PublicKey)
	for _, peerID := range peerIDs {
		signature.WriteByte('\x00')
		signature.WriteString(peerID)
		signature.WriteByte('\x00')
		signature.WriteString(observed[peerID])
	}
	digest := sha256.Sum256([]byte(signature.String()))
	return "active:" + hex.EncodeToString(digest[:])
}

func validAgentObservedEndpoint(raw string) bool {
	endpoint, err := netip.ParseAddrPort(raw)
	if err != nil || endpoint.Port() == 0 {
		return false
	}
	address := endpoint.Addr()
	carrierGradeNAT := netip.MustParsePrefix("100.64.0.0/10")
	return address.IsGlobalUnicast() && !address.IsPrivate() && !carrierGradeNAT.Contains(address) &&
		!address.IsLinkLocalUnicast() && address.Zone() == "" && !address.Is4In6()
}

func (s *Store) ListPeerHealthRegistrations(ctx context.Context, networkID string) (map[string]peerhealth.Registration, error) {
	if !networking.ValidID(networkID) {
		return nil, configstore.ErrInvalidID
	}
	type resultRow struct {
		NodeID       *string
		PublicKey    *string
		RegisteredAt *string
	}
	var rows []resultRow
	if err := s.db.WithContext(ctx).Table("networks AS network").
		Select("registrations.node_id, registrations.public_key, registrations.document ->> 'registered_at' AS registered_at").
		Joins("LEFT JOIN registrations ON registrations.network_id = network.id").
		Where("network.id = ?", networkID).Scan(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, configstore.ErrNotFound
	}
	result := make(map[string]peerhealth.Registration, len(rows))
	for _, row := range rows {
		if row.NodeID == nil || row.PublicKey == nil {
			continue
		}
		registration := peerhealth.Registration{PublicKey: *row.PublicKey}
		if row.RegisteredAt != nil {
			registration.RegisteredAt, _ = time.Parse(time.RFC3339Nano, *row.RegisteredAt)
		}
		result[*row.NodeID] = registration
	}
	return result, nil
}

// ListNodeNames returns only display names in one query, never node configuration documents.
func (s *Store) ListNodeNames(ctx context.Context, networkID string) (map[string]string, error) {
	if !networking.ValidID(networkID) {
		return nil, configstore.ErrInvalidID
	}
	type resultRow struct {
		NodeID *string
		Name   *string
	}
	var rows []resultRow
	err := s.db.WithContext(ctx).Table("networks AS network").
		Select(`nodes.node_id, CASE WHEN jsonb_typeof(nodes.config) = 'object' THEN (
			SELECT field.value #>> '{}'
			FROM jsonb_each(nodes.config) AS field(key, value)
			WHERE lower(field.key) = 'name' AND jsonb_typeof(field.value) = 'string'
			ORDER BY (field.key = 'name') DESC, field.key
			LIMIT 1
		) END AS name`).
		Joins("LEFT JOIN nodes ON nodes.network_id = network.id").
		Where("network.id = ?", networkID).Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, configstore.ErrNotFound
	}
	names := make(map[string]string, len(rows))
	for _, row := range rows {
		if row.NodeID != nil && row.Name != nil && *row.Name != "" {
			names[*row.NodeID] = *row.Name
		}
	}
	return names, nil
}
func (s *Store) ListNetworks(ctx context.Context) (map[string]json.RawMessage, error) {
	var rows []networkRow
	if err := s.db.WithContext(ctx).Where("metadata IS NOT NULL").Find(&rows).Error; err != nil {
		return nil, err
	}
	result := make(map[string]json.RawMessage, len(rows))
	for _, row := range rows {
		result[row.ID] = json.RawMessage(row.Metadata)
	}
	return result, nil
}
func (s *Store) CreateNetwork(ctx context.Context, id string, value json.RawMessage) error {
	if !networking.ValidID(id) {
		return configstore.ErrInvalidID
	}
	prefix, err := networking.NetworkPrefix(value)
	if err != nil {
		return configstore.ErrInvalidNetwork
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", advisoryLockKey).Error; err != nil {
			return err
		}
		var rows []networkRow
		if err := tx.Where("metadata IS NOT NULL").Find(&rows).Error; err != nil {
			return err
		}
		metadata := make([]json.RawMessage, 0, len(rows))
		for _, row := range rows {
			if row.ID == id && len(row.Metadata) != 0 {
				return configstore.ErrExists
			}
			metadata = append(metadata, json.RawMessage(row.Metadata))
		}
		if networking.HasOverlappingNetwork(prefix, metadata) {
			return configstore.ErrCIDROverlap
		}
		return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, DoUpdates: clause.Assignments(map[string]any{"metadata": datatypes.JSON(value)})}).Create(&networkRow{ID: id, Metadata: datatypes.JSON(value)}).Error
	})
}
func (s *Store) RegisterNode(ctx context.Context, networkID, nodeID string, value json.RawMessage) (json.RawMessage, error) {
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		return nil, configstore.ErrInvalidID
	}
	var output json.RawMessage
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var network networkRow
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND metadata IS NOT NULL", networkID).First(&network).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			return configstore.ErrNotFound
		} else if err != nil {
			return err
		}
		var rows []registrationRow
		if err := tx.Where("network_id = ?", networkID).Find(&rows).Error; err != nil {
			return err
		}
		registrations := make(map[string]json.RawMessage, len(rows))
		for _, row := range rows {
			registrations[row.NodeID] = json.RawMessage(row.Document)
		}
		encoded, err := noderegistration.Document(nodeID, value, json.RawMessage(network.Metadata), registrations)
		if err != nil {
			return err
		}
		var registered map[string]json.RawMessage
		if err := json.Unmarshal(encoded, &registered); err != nil {
			return err
		}
		var previous map[string]json.RawMessage
		_ = json.Unmarshal(registrations[nodeID], &previous)
		registered["registered_at"] = previous["registered_at"]
		if len(registered["registered_at"]) == 0 {
			registered["registered_at"], _ = json.Marshal(time.Now().UTC())
		}
		encoded, err = json.Marshal(registered)
		if err != nil {
			return err
		}
		var publicKey string
		if err := json.Unmarshal(registered["public_key"], &publicKey); err != nil {
			return err
		}
		var prevKey string
		if len(previous["public_key"]) > 0 {
			_ = json.Unmarshal(previous["public_key"], &prevKey)
		}
		if prevKey != "" && prevKey != publicKey {
			if err := tx.Exec("DELETE FROM peer_health_reports WHERE network_id = ? AND node_id = ?", networkID, nodeID).Error; err != nil {
				return err
			}
		}
		output = encoded
		row := registrationRow{NetworkID: networkID, NodeID: nodeID, PublicKey: publicKey, Document: datatypes.JSON(encoded)}
		if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "network_id"}, {Name: "node_id"}}, DoUpdates: clause.AssignmentColumns([]string{"public_key", "document"})}).Create(&row).Error; err != nil {
			return err
		}
		events := noderegistration.RegistrationEvents(noderegistration.RegistrationEventInput{
			NetworkID: networkID, NodeID: nodeID, SyncID: endpointaudit.SyncID(ctx),
			Previous: registrations[nodeID], Current: encoded, Now: time.Now().UTC(),
		})
		return appendAudit(tx, networkID, events)
	})
	if isDuplicatePublicEndpointError(err) {
		return nil, configstore.ErrDuplicateEndpoint
	}
	if err == nil {
		s.recoveryRegistrationCache.invalidate(networkID)
	}
	return output, err
}

func isDuplicatePublicEndpointError(err error) bool {
	var postgresError *pgconn.PgError
	return errors.As(err, &postgresError) && postgresError.Code == "23505" &&
		postgresError.ConstraintName == "registrations_network_public_endpoint_unique"
}

func (s *Store) PutNetwork(ctx context.Context, id string, value json.RawMessage) error {
	if !networking.ValidID(id) {
		return configstore.ErrInvalidID
	}
	return s.db.WithContext(ctx).Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, DoUpdates: clause.Assignments(map[string]any{"config": datatypes.JSON(value)})}).Create(&networkRow{ID: id, Config: datatypes.JSON(value)}).Error
}
func (s *Store) PutNode(ctx context.Context, networkID, nodeID string, value json.RawMessage) error {
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		return configstore.ErrInvalidID
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var network networkRow
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ?", networkID).First(&network).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			return configstore.ErrNotFound
		} else if err != nil {
			return err
		}
		return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "network_id"}, {Name: "node_id"}}, DoUpdates: clause.AssignmentColumns([]string{"config"})}).Create(&nodeRow{NetworkID: networkID, NodeID: nodeID, Config: datatypes.JSON(value)}).Error
	})
}

// PatchNode atomically validates and updates a registered node's tunnel_address and/or config settings.
func (s *Store) PatchNode(ctx context.Context, networkID, nodeID string, address *netip.Addr, mtu, keepAlive *int) error {
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		return configstore.ErrInvalidID
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var network networkRow
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND metadata IS NOT NULL", networkID).First(&network).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			return configstore.ErrNotFound
		} else if err != nil {
			return err
		}
		var rows []registrationRow
		if err := tx.Where("network_id = ?", networkID).Find(&rows).Error; err != nil {
			return err
		}
		registrations := make(map[string]json.RawMessage, len(rows))
		for _, row := range rows {
			registrations[row.NodeID] = json.RawMessage(row.Document)
		}
		if len(registrations[nodeID]) == 0 {
			return configstore.ErrNotFound
		}
		if address != nil {
			updated, err := noderegistration.UpdateAddress(nodeID, *address, json.RawMessage(network.Metadata), registrations)
			if err != nil {
				return err
			}
			if err := tx.Model(&registrationRow{}).Where("network_id = ? AND node_id = ?", networkID, nodeID).Update("document", datatypes.JSON(updated)).Error; err != nil {
				return err
			}
		}
		if mtu != nil || keepAlive != nil {
			var existing nodeRow
			err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("network_id = ? AND node_id = ?", networkID, nodeID).First(&existing).Error
			if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
			merged, err := noderegistration.MergeNodeSettings(json.RawMessage(existing.Config), mtu, keepAlive)
			if err != nil {
				return err
			}
			if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "network_id"}, {Name: "node_id"}}, DoUpdates: clause.AssignmentColumns([]string{"config"})}).Create(&nodeRow{NetworkID: networkID, NodeID: nodeID, Config: datatypes.JSON(merged)}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) PatchNodeMaintenanceBastion(ctx context.Context, networkID, nodeID string, bastion bool) error {
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		return configstore.ErrInvalidID
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var network networkRow
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND metadata IS NOT NULL", networkID).First(&network).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			return configstore.ErrNotFound
		} else if err != nil {
			return err
		}
		var row registrationRow
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("network_id = ? AND node_id = ?", networkID, nodeID).First(&row).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			return configstore.ErrNotFound
		} else if err != nil {
			return err
		}
		updated, err := noderegistration.UpdateMaintenanceBastion(json.RawMessage(row.Document), bastion)
		if err != nil {
			return err
		}
		return tx.Model(&registrationRow{}).Where("network_id = ? AND node_id = ?", networkID, nodeID).Update("document", datatypes.JSON(updated)).Error
	})
}

func (s *Store) PatchNodeMaintenanceDesiredState(ctx context.Context, networkID, nodeID, desiredState string) error {
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		return configstore.ErrInvalidID
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var network networkRow
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND metadata IS NOT NULL", networkID).First(&network).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			return configstore.ErrNotFound
		} else if err != nil {
			return err
		}
		var row registrationRow
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("network_id = ? AND node_id = ?", networkID, nodeID).First(&row).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			return configstore.ErrNotFound
		} else if err != nil {
			return err
		}
		updated, err := noderegistration.UpdateMaintenanceDesiredState(json.RawMessage(row.Document), desiredState)
		if err != nil {
			return err
		}
		return tx.Model(&registrationRow{}).Where("network_id = ? AND node_id = ?", networkID, nodeID).Update("document", datatypes.JSON(updated)).Error
	})
}

func (s *Store) DeleteNode(ctx context.Context, networkID, nodeID string) error {
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) {
		return configstore.ErrInvalidID
	}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var network networkRow
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ?", networkID).First(&network).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			return configstore.ErrNotFound
		} else if err != nil {
			return err
		}
		var registration registrationRow
		registrationResult := tx.Where("network_id = ? AND node_id = ?", networkID, nodeID).Delete(&registration)
		if registrationResult.Error != nil {
			return registrationResult.Error
		}
		var node nodeRow
		nodeResult := tx.Where("network_id = ? AND node_id = ?", networkID, nodeID).Delete(&node)
		if nodeResult.Error != nil {
			return nodeResult.Error
		}
		if registrationResult.RowsAffected == 0 && nodeResult.RowsAffected == 0 {
			return configstore.ErrNotFound
		}
		return nil
	})
	if err == nil {
		s.recoveryRegistrationCache.invalidate(networkID)
	}
	return err
}

func (s *Store) DeleteNodeIfRevocationKey(ctx context.Context, networkID, nodeID, expectedKey string) error {
	if !networking.ValidID(networkID) || !networking.ValidID(nodeID) || expectedKey == "" {
		return configstore.ErrInvalidID
	}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var network networkRow
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND metadata IS NOT NULL", networkID).First(&network).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			return configstore.ErrNotFound
		} else if err != nil {
			return err
		}
		var registration registrationRow
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("network_id = ? AND node_id = ?", networkID, nodeID).First(&registration).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			return configstore.ErrNotFound
		} else if err != nil {
			return err
		}
		var document struct {
			RevocationKey string `json:"revocation_key"`
		}
		if err := json.Unmarshal(registration.Document, &document); err != nil || document.RevocationKey != expectedKey {
			return configstore.ErrRevocationKeyConflict
		}
		if err := tx.Delete(&registration).Error; err != nil {
			return err
		}
		var node nodeRow
		return tx.Where("network_id = ? AND node_id = ?", networkID, nodeID).Delete(&node).Error
	})
	if err == nil {
		s.recoveryRegistrationCache.invalidate(networkID)
	}
	return err
}
