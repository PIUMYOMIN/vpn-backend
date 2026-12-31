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
	// Env is APP_ENV ("production" by default). Dev-only shortcuts such as SSV_DEV_SKIP
	// are refused unless it is "dev".
	Env string
	// Host is the interface to listen on (HOST). Empty = all interfaces. Use 127.0.0.1
	// when everything reaches the server through a local proxy such as Tailscale Funnel.
	Host string
	// TrustedProxies (TRUSTED_PROXIES, comma separated IPs/CIDRs) may set X-Forwarded-For.
	// Empty = loopback only.
	TrustedProxies []string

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
	FallbackPercent    int           // % chance a guest-session request is granted (100 = always)
	FallbackDuration   time.Duration // length of a guest session
	ResendAPIKey       string
	EmailFrom          string // e.g. "VPN App <noreply@yourdomain.com>"

	// AdMob rewarded ad unit IDs whose server-side-verification callbacks are accepted
	// (comma separated; the numeric part or the full ca-app-pub-x/y form).
	AdMobRewardedAdUnitIDs []string

	// NodeHealthInterval: how often every server in the registry is health-checked.
	NodeHealthInterval time.Duration
	// NodeAllowInsecureHTTP lets a server's control_url use http:// (development only: the bearer token is sent in clear).
	NodeAllowInsecureHTTP bool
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
	fallbackPercent, err := strconv.Atoi(strings.TrimSpace(getEnv("FALLBACK_PERCENT", "100")))
	if err != nil || fallbackPercent < 0 || fallbackPercent > 100 {
		return nil, fmt.Errorf("FALLBACK_PERCENT must be a whole number from 0 to 100")
	}
	nodeHealth, err := time.ParseDuration(getEnv("NODE_HEALTH_INTERVAL", "30s"))
	if err != nil || nodeHealth < 5*time.Second {
		return nil, fmt.Errorf("NODE_HEALTH_INTERVAL must be a duration of at least 5s (e.g. 30s)")
	}
	nodeInsecure, _ := strconv.ParseBool(getEnv("NODE_ALLOW_INSECURE_HTTP", "false"))
	fallbackMinutes, err := strconv.Atoi(strings.TrimSpace(getEnv("FALLBACK_MINUTES", "30")))
	if err != nil || fallbackMinutes < 1 || fallbackMinutes > 24*60 {
		return nil, fmt.Errorf("FALLBACK_MINUTES must be a whole number from 1 to 1440")
	}

	cfg := &Config{
		Env:                strings.ToLower(strings.TrimSpace(getEnv("APP_ENV", "production"))),
		Host:               strings.TrimSpace(os.Getenv("HOST")),
		TrustedProxies:     splitCSV(os.Getenv("TRUSTED_PROXIES")),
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
		FallbackPercent:    fallbackPercent,
		FallbackDuration:   time.Duration(fallbackMinutes) * time.Minute,
		ResendAPIKey:       os.Getenv("RESEND_API_KEY"),
		EmailFrom:          getEnv("EMAIL_FROM", "VPN App <noreply@example.com>"),

		AdMobRewardedAdUnitIDs: splitCSV(getEnv("ADMOB_REWARDED_AD_UNIT_ID", "")),

		NodeHealthInterval:    nodeHealth,
		NodeAllowInsecureHTTP: nodeInsecure,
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
	// Fail closed: SSV_DEV_SKIP turns off the AdMob signature, ad-unit and timestamp checks,
	// so anyone who can reach /api/reward/ssv could mint free VPN time. It exists only for a
	// development machine that is NOT reachable from the internet.
	if ssvDevSkipRequested() && !cfg.IsDev() {
		return nil, fmt.Errorf("SSV_DEV_SKIP is set but APP_ENV is %q: refusing to start. "+
			"It disables AdMob verification and must never run on a reachable server; "+
			"unset it (use scripts/dev-grant.sh to give a test phone VPN time)", cfg.Env)
	}
	return cfg, nil
}

// IsDev reports whether APP_ENV marks a development machine.
func (c *Config) IsDev() bool {
	return c.Env == "dev" || c.Env == "development" || c.Env == "local"
}

// ssvDevSkipRequested mirrors services.ssvDevSkip (both spellings).
func ssvDevSkipRequested() bool {
	for _, k := range []string{"SSV_DEV_SKIP", "SSV_DEV_Skip"} {
		v := strings.ToLower(strings.TrimSpace(os.Getenv(k)))
		if v == "true" || v == "1" {
			return true
		}
	}
	return false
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
