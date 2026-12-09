package config

import "testing"

func TestLoadEnvironment(t *testing.T) {
	t.Setenv("PEERIMETER_API_KEY", "test-api-key")
	t.Setenv("PEERIMETER_DATA_FILE", "/tmp/config.json")
	t.Setenv("PEERIMETER_LISTEN_ADDR", "0.0.0.0")
	t.Setenv("PEERIMETER_PUBLIC_API_URL", "https://api.example.test")
	t.Setenv("PEERIMETER_REQUIRE_HTTPS", "true")
	t.Setenv("PEERIMETER_CORS_ALLOWED_ORIGINS", "https://dashboard.example.test, https://admin.example.test")
	t.Setenv("PEERIMETER_TRUSTED_PROXY_CIDRS", "192.0.2.0/24,2001:db8::/32")
	t.Setenv("PORT", "9090")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.APIKey != "test-api-key" || cfg.DataFile != "/tmp/config.json" || cfg.ListenAddr != "0.0.0.0" || cfg.PublicAPIURL != "https://api.example.test" || !cfg.RequireHTTPS || cfg.CORSAllowedOrigins != "https://dashboard.example.test, https://admin.example.test" || cfg.TrustedProxyCIDRs != "192.0.2.0/24,2001:db8::/32" || cfg.Port != "9090" {
		t.Fatalf("Load() = %#v, unexpected configuration", cfg)
	}
}

func TestLoadDefaults(t *testing.T) {
	t.Setenv("PEERIMETER_API_KEY", "test-api-key")
	t.Setenv("PEERIMETER_DATA_FILE", "")
	t.Setenv("PEERIMETER_LISTEN_ADDR", "")
	t.Setenv("PEERIMETER_PUBLIC_API_URL", "")
	t.Setenv("PEERIMETER_REQUIRE_HTTPS", "")
	t.Setenv("PEERIMETER_AUTO_MIGRATE", "")
	t.Setenv("PEERIMETER_CORS_ALLOWED_ORIGINS", "")
	t.Setenv("PORT", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.DataFile != "/var/lib/peerimeter/config.json" || cfg.ListenAddr != "127.0.0.1" || !cfg.RequireHTTPS || !cfg.AutoMigrate || cfg.Port != "8080" {
		t.Fatalf("Load() defaults = %#v, unexpected values", cfg)
	}
	if !cfg.IsPasswordLoginEnabled() {
		t.Fatal("password login default = false without SSO")
	}
}

func TestGitHubSSODisablesPasswordLoginByDefault(t *testing.T) {
	setGitHubSSOEnvironment(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.GitHubSSOEnabled() || cfg.IsPasswordLoginEnabled() {
		t.Fatalf("SSO/password defaults = %v/%v", cfg.GitHubSSOEnabled(), cfg.IsPasswordLoginEnabled())
	}
	t.Setenv("PEERIMETER_PASSWORD_LOGIN_ENABLED", "true")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.IsPasswordLoginEnabled() {
		t.Fatal("explicit password login was disabled")
	}
}

func TestLoadRejectsIncompleteGitHubSSO(t *testing.T) {
	t.Setenv("PEERIMETER_API_KEY", "test-api-key")
	t.Setenv("PEERIMETER_GITHUB_ORG", "peerimeter")
	if _, err := Load(); err == nil {
		t.Fatal("incomplete GitHub SSO configuration succeeded")
	}
}

func TestLoadRejectsShortSessionSecretWithoutSSO(t *testing.T) {
	t.Setenv("PEERIMETER_API_KEY", "test-api-key")
	t.Setenv("PEERIMETER_AUTH_SESSION_SECRET", "short")
	if _, err := Load(); err == nil {
		t.Fatal("short session secret was accepted")
	}
}

func setGitHubSSOEnvironment(t *testing.T) {
	t.Helper()
	t.Setenv("PEERIMETER_API_KEY", "test-api-key")
	t.Setenv("PEERIMETER_GITHUB_CLIENT_ID", "client-id")
	t.Setenv("PEERIMETER_GITHUB_CLIENT_SECRET", "client-secret")
	t.Setenv("PEERIMETER_GITHUB_ORG", "peerimeter")
	t.Setenv("PEERIMETER_GITHUB_TEAM", "home")
	t.Setenv("PEERIMETER_GITHUB_DASHBOARD_URL", "https://dashboard.example.test")
	t.Setenv("PEERIMETER_AUTH_SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("PEERIMETER_PUBLIC_API_URL", "https://service.example.test")
}

func TestLoadCanDisableAutomaticMigrations(t *testing.T) {
	t.Setenv("PEERIMETER_API_KEY", "test-api-key")
	t.Setenv("PEERIMETER_STORAGE_BACKEND", "postgres")
	t.Setenv("PEERIMETER_DATABASE_URL", "postgres://localhost/test")
	t.Setenv("PEERIMETER_AUTO_MIGRATE", "false")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoMigrate {
		t.Fatal("AutoMigrate = true, want false")
	}
}

func TestLoadCanDisableHTTPSRequirement(t *testing.T) {
	t.Setenv("PEERIMETER_API_KEY", "test-api-key")
	t.Setenv("PEERIMETER_REQUIRE_HTTPS", "false")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.RequireHTTPS {
		t.Fatal("RequireHTTPS = true, want false")
	}
}

func TestLoadRejectsInvalidCORSOrigins(t *testing.T) {
	t.Setenv("PEERIMETER_API_KEY", "test-api-key")
	for _, value := range []string{"*", "https://dashboard.example.test/path", "https://user:pass@example.test", "https://example.test?query=1", "https://example.test/#fragment", "https://example.test:", "https://example.test:0", "https://example.test:65536"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("PEERIMETER_CORS_ALLOWED_ORIGINS", value)
			if _, err := Load(); err == nil {
				t.Fatalf("Load() with CORS origins %q succeeded, want validation error", value)
			}
		})
	}
}

func TestLoadRejectsInvalidTrustedProxyCIDRs(t *testing.T) {
	t.Setenv("PEERIMETER_API_KEY", "test-api-key")
	for _, value := range []string{"not-a-cidr", "::ffff:192.0.2.0/120", "::/80"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("PEERIMETER_TRUSTED_PROXY_CIDRS", value)
			if _, err := Load(); err == nil {
				t.Fatalf("Load() accepted invalid trusted proxy CIDR %q", value)
			}
		})
	}
}

func TestLoadDashboardURL(t *testing.T) {
	t.Setenv("PEERIMETER_API_KEY", "test-api-key")
	t.Setenv("PEERIMETER_DASHBOARD_URL", "https://Dashboard.example.test:443/")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DashboardURL != "https://dashboard.example.test" {
		t.Fatalf("DashboardURL = %q", cfg.DashboardURL)
	}

	for _, value := range []string{"http://dashboard.example.test", "https://dashboard.example.test/path", "https://user:pass@dashboard.example.test"} {
		t.Setenv("PEERIMETER_DASHBOARD_URL", value)
		if _, err := Load(); err == nil {
			t.Errorf("Load() accepted unsafe dashboard URL %q", value)
		}
	}
	t.Setenv("PEERIMETER_DASHBOARD_URL", "http://127.0.0.1:5173")
	if cfg, err := Load(); err != nil || cfg.DashboardURL != "http://127.0.0.1:5173" {
		t.Fatalf("Load() local dashboard = %#v, %v", cfg, err)
	}
}

func TestLoadRequiresAPIKey(t *testing.T) {
	t.Setenv("PEERIMETER_API_KEY", "")

	if _, err := Load(); err == nil {
		t.Fatal("Load() error = nil, want required API key error")
	}
}

func TestLoadStorageBackendSelection(t *testing.T) {
	t.Setenv("PEERIMETER_API_KEY", "test-api-key")
	t.Setenv("PEERIMETER_STORAGE_BACKEND", "postgres")
	t.Setenv("PEERIMETER_DATABASE_URL", "postgres://localhost/test")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StorageBackend != "postgres" || cfg.DatabaseURL != "postgres://localhost/test" {
		t.Fatalf("storage config = %#v", cfg)
	}
	t.Setenv("PEERIMETER_STORAGE_BACKEND", "unknown")
	if _, err := Load(); err == nil {
		t.Fatal("unknown storage backend accepted")
	}
	t.Setenv("PEERIMETER_STORAGE_BACKEND", "postgres")
	t.Setenv("PEERIMETER_DATABASE_URL", "")
	if _, err := Load(); err == nil {
		t.Fatal("PostgreSQL backend without database URL accepted")
	}
}

func TestLoadLogLevel(t *testing.T) {
	t.Setenv("PEERIMETER_API_KEY", "test-api-key")
	t.Setenv("PEERIMETER_LOG_LEVEL", "")
	t.Setenv("LOG_LEVEL", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogLevel != "info" || cfg.SlogLevel().String() != "INFO" {
		t.Fatalf("default log level = %q (%v)", cfg.LogLevel, cfg.SlogLevel())
	}
	t.Setenv("PEERIMETER_LOG_LEVEL", "DEBUG")
	cfg, err = Load()
	if err != nil || cfg.LogLevel != "debug" || cfg.SlogLevel().String() != "DEBUG" {
		t.Fatalf("debug log level = %#v, %v", cfg, err)
	}
	t.Setenv("PEERIMETER_LOG_LEVEL", "trace")
	if _, err := Load(); err == nil {
		t.Fatal("invalid PEERIMETER_LOG_LEVEL accepted")
	}
}
