package config

import (
	"testing"
	"time"
)

func TestGuestSessionSettings(t *testing.T) {
	baseEnv(t)
	t.Setenv("FALLBACK_PERCENT", "")
	t.Setenv("FALLBACK_MINUTES", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FallbackPercent != 100 || cfg.FallbackDuration != 30*time.Minute || cfg.FallbackCooldown != 24*time.Hour {
		t.Fatalf("defaults: percent=%d duration=%v cooldown=%v (want 100 / 30m / 24h)",
			cfg.FallbackPercent, cfg.FallbackDuration, cfg.FallbackCooldown)
	}

	t.Setenv("FALLBACK_PERCENT", " 25 ")
	t.Setenv("FALLBACK_MINUTES", "90")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.FallbackPercent != 25 || cfg.FallbackDuration != 90*time.Minute {
		t.Fatalf("custom: percent=%d duration=%v", cfg.FallbackPercent, cfg.FallbackDuration)
	}
}

func TestGuestSessionSettingsRejectNonsense(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"percent above 100": {"FALLBACK_PERCENT": "101"},
		"percent negative":  {"FALLBACK_PERCENT": "-1"},
		"percent text":      {"FALLBACK_PERCENT": "all"},
		"minutes zero":      {"FALLBACK_MINUTES": "0"},
		"minutes too long":  {"FALLBACK_MINUTES": "1441"},
		"minutes text":      {"FALLBACK_MINUTES": "half an hour"},
	} {
		t.Run(name, func(t *testing.T) {
			baseEnv(t)
			t.Setenv("FALLBACK_PERCENT", "")
			t.Setenv("FALLBACK_MINUTES", "")
			for k, v := range env {
				t.Setenv(k, v)
			}
			if _, err := Load(); err == nil {
				t.Fatalf("Load() accepted %v", env)
			}
		})
	}
	// 0% is a legitimate way to switch guest sessions off.
	baseEnv(t)
	t.Setenv("FALLBACK_PERCENT", "0")
	t.Setenv("FALLBACK_MINUTES", "")
	if _, err := Load(); err != nil {
		t.Fatalf("FALLBACK_PERCENT=0 must be allowed: %v", err)
	}
}
