package config

import (
	"testing"
	"time"
)

func TestLoadFallbackRateWindow(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://test:test@localhost/test")
	t.Setenv("JWT_SECRET", "01234567890123456789012345678901")
	t.Setenv("FALLBACK_COOLDOWN", "")

	tests := []struct {
		name    string
		value   string
		want    time.Duration
		wantErr bool
	}{
		{name: "default", value: "", want: time.Hour},
		{name: "custom", value: "2m", want: 2 * time.Minute},
		{name: "invalid", value: "soon", wantErr: true},
		{name: "non-positive", value: "0s", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("FALLBACK_RATE_WINDOW", tt.value)
			cfg, err := Load()
			if tt.wantErr {
				if err == nil {
					t.Fatal("Load() error = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if cfg.FallbackRateWindow != tt.want {
				t.Errorf("FallbackRateWindow = %s, want %s", cfg.FallbackRateWindow, tt.want)
			}
		})
	}
}

func TestLoadFallbackCooldown(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://test:test@localhost/test")
	t.Setenv("JWT_SECRET", "01234567890123456789012345678901")
	t.Setenv("FALLBACK_RATE_WINDOW", "")

	tests := []struct {
		name    string
		value   string
		want    time.Duration
		wantErr bool
	}{
		{name: "default", value: "", want: 24 * time.Hour},
		{name: "testing", value: "2m", want: 2 * time.Minute},
		{name: "invalid", value: "soon", wantErr: true},
		{name: "non-positive", value: "0s", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("FALLBACK_COOLDOWN", tt.value)
			cfg, err := Load()
			if tt.wantErr {
				if err == nil {
					t.Fatal("Load() error = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if cfg.FallbackCooldown != tt.want {
				t.Errorf("FallbackCooldown = %s, want %s", cfg.FallbackCooldown, tt.want)
			}
		})
	}
}
