package config

import (
	"os"
	"testing"
	"time"
)

func TestLoadConfig(t *testing.T) {
	// Set mock env vars
	os.Setenv("PORT", "9090")
	os.Setenv("DB_HOST", "test-db")
	os.Setenv("JWT_ACCESS_EXPIRY", "30m")
	os.Setenv("JWT_REFRESH_EXPIRY", "24h")
	defer func() {
		os.Unsetenv("PORT")
		os.Unsetenv("DB_HOST")
		os.Unsetenv("JWT_ACCESS_EXPIRY")
		os.Unsetenv("JWT_REFRESH_EXPIRY")
	}()

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("failed to load config: %v", err)
	}

	if cfg.Port != "9090" {
		t.Errorf("expected PORT '9090', got %s", cfg.Port)
	}

	if cfg.DBHost != "test-db" {
		t.Errorf("expected DB_HOST 'test-db', got %s", cfg.DBHost)
	}

	if cfg.JWTAccessExpiry != 30*time.Minute {
		t.Errorf("expected JWTAccessExpiry '30m', got %v", cfg.JWTAccessExpiry)
	}

	if cfg.JWTRefreshExpiry != 24*time.Hour {
		t.Errorf("expected JWTRefreshExpiry '24h', got %v", cfg.JWTRefreshExpiry)
	}
}

func TestGetEnvFallback(t *testing.T) {
	val := getEnv("NON_EXISTENT_KEY", "fallback")
	if val != "fallback" {
		t.Errorf("expected fallback value, got %s", val)
	}
}
