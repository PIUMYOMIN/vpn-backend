package config

import "testing"

func baseEnv(t *testing.T) {
	t.Helper()
	t.Setenv("DATABASE_URL", "postgres://test:test@localhost/test")
	t.Setenv("JWT_SECRET", "01234567890123456789012345678901")
	t.Setenv("FALLBACK_RATE_WINDOW", "")
	t.Setenv("FALLBACK_COOLDOWN", "")
	t.Setenv("SSV_DEV_SKIP", "")
	t.Setenv("SSV_DEV_Skip", "")
	t.Setenv("APP_ENV", "")
}

func TestSSVDevSkipIsRefusedOutsideDev(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		wantErr bool
	}{
		{"default env, no skip", nil, false},
		{"production + skip=true", map[string]string{"SSV_DEV_SKIP": "true"}, true},
		{"production + skip=1", map[string]string{"SSV_DEV_SKIP": "1"}, true},
		{"production + legacy spelling", map[string]string{"SSV_DEV_Skip": "true"}, true},
		{"explicit production + skip", map[string]string{"APP_ENV": "production", "SSV_DEV_SKIP": "true"}, true},
		{"typo'd env + skip", map[string]string{"APP_ENV": "prod", "SSV_DEV_SKIP": "true"}, true},
		{"skip=false is fine", map[string]string{"SSV_DEV_SKIP": "false"}, false},
		{"dev + skip is allowed", map[string]string{"APP_ENV": "dev", "SSV_DEV_SKIP": "true"}, false},
		{"development + skip is allowed", map[string]string{"APP_ENV": "Development", "SSV_DEV_SKIP": "true"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			baseEnv(t)
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			_, err := Load()
			if (err != nil) != c.wantErr {
				t.Fatalf("Load() error = %v, wantErr %v", err, c.wantErr)
			}
		})
	}
}

func TestExposureSettings(t *testing.T) {
	baseEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Env != "production" || cfg.IsDev() {
		t.Errorf("default env = %q (dev=%v), want production", cfg.Env, cfg.IsDev())
	}
	if cfg.Host != "" || len(cfg.TrustedProxies) != 0 {
		t.Errorf("defaults: host=%q proxies=%v", cfg.Host, cfg.TrustedProxies)
	}

	t.Setenv("HOST", " 127.0.0.1 ")
	t.Setenv("TRUSTED_PROXIES", "127.0.0.1, 10.0.0.0/8 ,")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "127.0.0.1" {
		t.Errorf("Host = %q", cfg.Host)
	}
	if len(cfg.TrustedProxies) != 2 || cfg.TrustedProxies[1] != "10.0.0.0/8" {
		t.Errorf("TrustedProxies = %v", cfg.TrustedProxies)
	}
}
