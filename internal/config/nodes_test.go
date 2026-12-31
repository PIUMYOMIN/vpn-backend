package config

import (
	"testing"
	"time"
)

func TestNodeSettings(t *testing.T) {
	baseEnv(t)
	t.Setenv("NODE_HEALTH_INTERVAL", "")
	t.Setenv("NODE_ALLOW_INSECURE_HTTP", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NodeHealthInterval != 30*time.Second || cfg.NodeAllowInsecureHTTP {
		t.Fatalf("defaults: interval=%v insecure=%v (want 30s / false)", cfg.NodeHealthInterval, cfg.NodeAllowInsecureHTTP)
	}

	t.Setenv("NODE_HEALTH_INTERVAL", "1m")
	t.Setenv("NODE_ALLOW_INSECURE_HTTP", "true")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NodeHealthInterval != time.Minute || !cfg.NodeAllowInsecureHTTP {
		t.Fatalf("custom: interval=%v insecure=%v", cfg.NodeHealthInterval, cfg.NodeAllowInsecureHTTP)
	}
}

func TestNodeHealthIntervalRejectsNonsense(t *testing.T) {
	for _, bad := range []string{"fast", "0", "1s", "4s", "-1m"} {
		baseEnv(t)
		t.Setenv("NODE_HEALTH_INTERVAL", bad)
		if _, err := Load(); err == nil {
			t.Errorf("NODE_HEALTH_INTERVAL=%q accepted (probing a VPS every few seconds hammers it)", bad)
		}
	}
}
