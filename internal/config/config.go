package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

type Config struct {
	Port               string
	AppURL             string
	DatabaseURL        string
	JWTSecret          string
	JWTAccessTTL       string // e.g. "15m"
	JWTRefreshTTL      string // e.g. "720h"
	WGInterface        string // e.g. "wg0"
	WGNoop             bool
	WGPruneUnknown     bool // remove wg0 peers that are not active DB peers (startup sync)
	WGServerPublicKey  string
	WGEndpoint         string
	WGPort             int
	WGDNS              string
	FallbackRateWindow time.Duration
	FallbackCooldown   time.Duration
	ResendAPIKey       string
	EmailFrom          string // e.g. "VPN App <noreply@yourdomain.com>"

	// AdMob rewarded ad unit IDs whose server-side-verification callbacks are accepted
	// (comma separated; the numeric part or the full ca-app-pub-x/y form).
	AdMobRewardedAdUnitIDs []string
}

func Load() (*Config, error) {
	_ = godotenv.Load() // .env optional

	wgPort, _ := strconv.Atoi(getEnv("WG_PORT", "51820"))
	wgNoop, _ := strconv.ParseBool(getEnv("WG_NOOP", "false"))
	wgPrune, _ := strconv.ParseBool(getEnv("WG_PRUNE_UNKNOWN", "false"))
	fallbackRateWindow, err := time.ParseDuration(getEnv("FALLBACK_RATE_WINDOW", "1h"))
	if err != nil {
		return nil, fmt.Errorf("parse FALLBACK_RATE_WINDOW: %w", err)
	}
	if fallbackRateWindow <= 0 {
		return nil, fmt.Errorf("FALLBACK_RATE_WINDOW must be positive")
	}
	fallbackCooldown, err := time.ParseDuration(getEnv("FALLBACK_COOLDOWN", "24h"))
	if err != nil {
		return nil, fmt.Errorf("parse FALLBACK_COOLDOWN: %w", err)
	}
	if fallbackCooldown <= 0 {
		return nil, fmt.Errorf("FALLBACK_COOLDOWN must be positive")
	}

	cfg := &Config{
		Port:               getEnv("PORT", "8080"),
		AppURL:             getEnv("APP_URL", "http://localhost:8080"),
		DatabaseURL:        os.Getenv("DATABASE_URL"),
		JWTSecret:          os.Getenv("JWT_SECRET"),
		JWTAccessTTL:       getEnv("ACCESS_TOKEN_TTL", "15m"),
		JWTRefreshTTL:      getEnv("REFRESH_TOKEN_TTL", "720h"),
		WGInterface:        getEnv("WG_INTERFACE", "wg0"),
		WGNoop:             wgNoop,
		WGPruneUnknown:     wgPrune,
		WGServerPublicKey:  os.Getenv("WG_SERVER_PUBLIC_KEY"),
		WGEndpoint:         os.Getenv("WG_ENDPOINT"),
		WGPort:             wgPort,
		WGDNS:              getEnv("WG_DNS", "1.1.1.1"),
		FallbackRateWindow: fallbackRateWindow,
		FallbackCooldown:   fallbackCooldown,
		ResendAPIKey:       os.Getenv("RESEND_API_KEY"),
		EmailFrom:          getEnv("EMAIL_FROM", "VPN App <noreply@example.com>"),

		AdMobRewardedAdUnitIDs: splitCSV(getEnv("ADMOB_REWARDED_AD_UNIT_ID", "")),
	}

	if cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("DATABASE_URL is required")
	}
	if cfg.JWTSecret == "" {
		return nil, fmt.Errorf("JWT_SECRET is required")
	}
	if len(cfg.JWTSecret) < 32 {
		return nil, fmt.Errorf("JWT_SECRET must be at least 32 bytes")
	}
	return cfg, nil
}

func splitCSV(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
