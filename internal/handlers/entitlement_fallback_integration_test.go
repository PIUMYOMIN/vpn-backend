package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/piumyomin/vpn-backend/internal/auth"
)

// Integration test (needs a migrated Postgres; see jobs/wg_sync_integration_test.go).
type fallbackRig struct {
	t    *testing.T
	pool *pgxpool.Pool
	jwt  *auth.JWTService
}

func newFallbackRig(t *testing.T) *fallbackRig {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	r := &fallbackRig{t: t, pool: pool, jwt: auth.NewJWTService(strings.Repeat("s", 40), time.Minute, time.Hour, pool)}
	r.clean()
	t.Cleanup(r.clean)
	return r
}

func (r *fallbackRig) clean() {
	ctx := context.Background()
	_, _ = r.pool.Exec(ctx, `DELETE FROM fallback_attempts WHERE install_id IN (SELECT id FROM anonymous_installs WHERE install_id LIKE 'fbtest%')`)
	_, _ = r.pool.Exec(ctx, `DELETE FROM entitlements WHERE install_id IN (SELECT id FROM anonymous_installs WHERE install_id LIKE 'fbtest%')`)
	_, _ = r.pool.Exec(ctx, `DELETE FROM anonymous_installs WHERE install_id LIKE 'fbtest%'`)
	_, _ = r.pool.Exec(ctx, `DELETE FROM users WHERE email = 'fbtest-user@example.com'`)
}

func (r *fallbackRig) install(n int) string {
	id := fmt.Sprintf("fbtest%02d-0000-4000-8000-000000000000", n)
	if _, err := r.pool.Exec(context.Background(), `INSERT INTO anonymous_installs (install_id) VALUES ($1) ON CONFLICT DO NOTHING`, id); err != nil {
		r.t.Fatal(err)
	}
	return id
}

type fbResult struct {
	status int
	body   map[string]any
	header http.Header
}

func (r *fallbackRig) call(s FallbackSettings, installID, bearer string) fbResult {
	h := NewEntitlementHandler(r.pool, s)
	srv := auth.IdentityMiddleware(r.jwt, r.pool)(auth.RequireIdentity(http.HandlerFunc(h.TryFallback)))
	req := httptest.NewRequest(http.MethodPost, "/api/entitlement/fallback", nil)
	if installID != "" {
		req.Header.Set("X-Install-ID", installID)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	out := fbResult{status: rec.Code, header: rec.Header(), body: map[string]any{}}
	_ = json.Unmarshal(rec.Body.Bytes(), &out.body)
	return out
}

func (r *fallbackRig) count(q string, args ...any) int {
	var n int
	if err := r.pool.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

var guest = FallbackSettings{Cooldown: 24 * time.Hour, Percent: 100, Duration: 30 * time.Minute}

func TestGuestSessionGrantedForConfiguredDuration(t *testing.T) {
	r := newFallbackRig(t)
	id := r.install(1)

	res := r.call(guest, id, "")
	if res.status != 200 || res.body["active"] != true || res.body["granted_by"] != "fallback_free" {
		t.Fatalf("first guest request: %d %v", res.status, res.body)
	}
	secs, _ := res.body["remaining_seconds"].(float64)
	if secs < 1790 || secs > 1800 {
		t.Fatalf("remaining_seconds = %v, want ~1800 (30 minutes, not 1 hour)", secs)
	}
	if n := r.count(`SELECT COUNT(*) FROM entitlements e JOIN anonymous_installs a ON a.id=e.install_id WHERE a.install_id=$1 AND e.granted_by='fallback_free' AND e.duration_hours=1`, id); n != 1 {
		t.Fatalf("expected exactly one fallback_free entitlement (duration_hours rounded up to 1), got %d", n)
	}
}

func TestGuestSessionHasActiveTimeShortCircuit(t *testing.T) {
	r := newFallbackRig(t)
	id := r.install(2)
	if _, err := r.pool.Exec(context.Background(), `INSERT INTO entitlements (install_id, granted_by, expires_at) SELECT id,'rewarded_ad',NOW()+interval '5 hours' FROM anonymous_installs WHERE install_id=$1`, id); err != nil {
		t.Fatal(err)
	}

	res := r.call(guest, id, "")
	if res.status != 200 || res.body["active"] != true {
		t.Fatalf("expected the existing time to be reported: %d %v", res.status, res.body)
	}
	if n := r.count(`SELECT COUNT(*) FROM entitlements e JOIN anonymous_installs a ON a.id=e.install_id WHERE a.install_id=$1 AND e.granted_by='fallback_free'`, id); n != 0 {
		t.Fatalf("a guest session was granted on top of existing time (%d rows)", n)
	}
	if n := r.count(`SELECT COUNT(*) FROM fallback_attempts f JOIN anonymous_installs a ON a.id=f.install_id WHERE a.install_id=$1`, id); n != 0 {
		t.Fatalf("an attempt was consumed although the owner already had time (%d rows)", n)
	}
}

func TestGuestSessionCooldownReportsRetryTime(t *testing.T) {
	r := newFallbackRig(t)
	id := r.install(3)

	if res := r.call(guest, id, ""); res.status != 200 || res.body["active"] != true {
		t.Fatalf("setup grant failed: %d %v", res.status, res.body)
	}
	// the 30 minutes are used up, but the cooldown (24h) is not over
	if _, err := r.pool.Exec(context.Background(), `UPDATE entitlements SET expires_at = NOW() - interval '1 minute' WHERE install_id IN (SELECT id FROM anonymous_installs WHERE install_id=$1)`, id); err != nil {
		t.Fatal(err)
	}

	res := r.call(guest, id, "")
	if res.status != http.StatusTooManyRequests || res.body["error"] != "fallback_cooldown" {
		t.Fatalf("expected 429 fallback_cooldown, got %d %v", res.status, res.body)
	}
	retry, _ := res.body["retry_after_seconds"].(float64)
	if retry < 23*3600 || retry > 24*3600 {
		t.Fatalf("retry_after_seconds = %v, want just under 24h", retry)
	}
	if hdr, _ := strconv.Atoi(res.header.Get("Retry-After")); hdr < 23*3600 || hdr > 24*3600 {
		t.Fatalf("Retry-After header = %q", res.header.Get("Retry-After"))
	}

	// once the cooldown has elapsed a new session is granted again
	if _, err := r.pool.Exec(context.Background(), `UPDATE fallback_attempts SET attempted_at = NOW() - interval '25 hours' WHERE install_id IN (SELECT id FROM anonymous_installs WHERE install_id=$1)`, id); err != nil {
		t.Fatal(err)
	}
	if res := r.call(guest, id, ""); res.status != 200 || res.body["active"] != true {
		t.Fatalf("after the cooldown: %d %v", res.status, res.body)
	}
}

func TestGuestSessionZeroPercentNeverGrantsButStillCountsAsAnAttempt(t *testing.T) {
	r := newFallbackRig(t)
	id := r.install(4)
	off := FallbackSettings{Cooldown: time.Hour, Percent: 0, Duration: 30 * time.Minute}

	res := r.call(off, id, "")
	if res.status != 200 || res.body["active"] != false || res.body["error"] != "fallback_not_selected" {
		t.Fatalf("0%%: %d %v", res.status, res.body)
	}
	if n := r.count(`SELECT COUNT(*) FROM entitlements e JOIN anonymous_installs a ON a.id=e.install_id WHERE a.install_id=$1`, id); n != 0 {
		t.Fatalf("0%% granted something (%d rows)", n)
	}
	if res := r.call(off, id, ""); res.status != http.StatusTooManyRequests {
		t.Fatalf("second attempt inside the cooldown: %d %v", res.status, res.body)
	}
}

func TestGuestSessionForALoggedInAccount(t *testing.T) {
	r := newFallbackRig(t)
	var uid string
	if err := r.pool.QueryRow(context.Background(), `INSERT INTO users (email, password_hash, email_verified) VALUES ('fbtest-user@example.com','x',TRUE) RETURNING id`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	tok, _, err := r.jwt.GenerateAccessToken(uid, "user")
	if err != nil {
		t.Fatal(err)
	}

	res := r.call(guest, "", tok)
	if res.status != 200 || res.body["active"] != true {
		t.Fatalf("account guest session: %d %v", res.status, res.body)
	}
	if n := r.count(`SELECT COUNT(*) FROM entitlements WHERE user_id=$1 AND granted_by='fallback_free'`, uid); n != 1 {
		t.Fatalf("expected the grant on the user, got %d rows", n)
	}
	if res := r.call(guest, "", ""); res.status != http.StatusUnauthorized {
		t.Fatalf("no identity at all must be refused, got %d", res.status)
	}
}
