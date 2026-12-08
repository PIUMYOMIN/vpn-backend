package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type fakeSSV struct{ err error }

func (f fakeSSV) Verify(string, url.Values) error { return f.err }

// Integration test (needs a migrated Postgres; see jobs/wg_sync_integration_test.go).
// Drives the real handler: signature already "valid" (fake verifier), so only the
// ad-unit / freshness / idempotency decisions are under test.
func TestSSVCallbackScopeAndGrant(t *testing.T) {
	dburl := os.Getenv("TEST_DATABASE_URL")
	if dburl == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	t.Setenv("SSV_DEV_SKIP", "")
	t.Setenv("SSV_DEV_Skip", "")
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dburl)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	clean := func() {
		_, _ = pool.Exec(ctx, `DELETE FROM entitlements WHERE ad_transaction_id LIKE 'scope-%'`)
		_, _ = pool.Exec(ctx, `DELETE FROM anonymous_installs WHERE install_id LIKE 'scope-%'`)
	}
	clean()
	defer clean()

	h := NewRewardHandler(pool, fakeSSV{}, []string{"ca-app-pub-6761722362940534/6659533765"})
	nowMs := time.Now().UnixMilli()

	call := func(tx, adUnit, ts, owner string) {
		q := url.Values{}
		q.Set("ad_network", "5450213213286189855")
		if adUnit != "" {
			q.Set("ad_unit", adUnit)
		}
		q.Set("custom_data", owner)
		q.Set("reward_amount", "1")
		q.Set("reward_item", "vpn")
		if ts != "" {
			q.Set("timestamp", ts)
		}
		q.Set("transaction_id", tx)
		q.Set("signature", "AAA")
		q.Set("key_id", "1")
		req := httptest.NewRequest(http.MethodGet, "/api/reward/ssv?"+q.Encode(), nil)
		rec := httptest.NewRecorder()
		h.SSVCallback(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("tx %s: status %d (rejections must still answer 200 so Google stops retrying)", tx, rec.Code)
		}
	}
	granted := func(tx string) int {
		var n int
		_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM entitlements WHERE ad_transaction_id = $1`, tx).Scan(&n)
		return n
	}

	type tc struct {
		tx, adUnit, ts string
		want           int
	}
	cases := []tc{
		{"scope-ok-ms", "6659533765", strconv.FormatInt(nowMs, 10), 1},
		{"scope-ok-micros", "6659533765", strconv.FormatInt(nowMs*1000, 10), 1},
		{"scope-foreign-unit", "1111111111", strconv.FormatInt(nowMs, 10), 0},
		{"scope-no-unit", "", strconv.FormatInt(nowMs, 10), 0},
		{"scope-stale", "6659533765", strconv.FormatInt(nowMs-int64(72*time.Hour/time.Millisecond), 10), 0},
		{"scope-no-ts", "6659533765", "", 0},
	}
	for i, c := range cases {
		call(c.tx, c.adUnit, c.ts, fmt.Sprintf("install:scope-owner-%d", i))
		if got := granted(c.tx); got != c.want {
			t.Errorf("%s: %d entitlement row(s), want %d", c.tx, got, c.want)
		}
	}

	// Replaying an accepted callback must not grant twice.
	call("scope-ok-ms", "6659533765", strconv.FormatInt(nowMs, 10), "install:scope-owner-0")
	if got := granted("scope-ok-ms"); got != 1 {
		t.Errorf("replay granted again: %d rows", got)
	}

	// A failed signature still grants nothing.
	h.ssv = fakeSSV{err: fmt.Errorf("bad signature")}
	call("scope-badsig", "6659533765", strconv.FormatInt(nowMs, 10), "install:scope-owner-x")
	if got := granted("scope-badsig"); got != 0 {
		t.Errorf("bad signature granted %d rows", got)
	}
}
