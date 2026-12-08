package jobs

import (
	"context"
	"testing"
	"time"
)

// The grace period must keep a peer alive for a while AFTER its entitlement
// ends. The query used `expires_at > NOW() + grace`, i.e. it revoked peers
// `grace` BEFORE the entitlement ended (10-15 min of paid-for time lost, and
// the app still showing "Connected" on a dead tunnel).
func TestExpirePeersGraceIsAfterExpiryNotBefore(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()

	type tc struct {
		name      string
		expiresIn time.Duration // relative to now; negative = already expired
		wantLive  bool
	}
	cases := []tc{
		{"expires in 5 min (still valid)", 5 * time.Minute, true},
		{"expires in 2 h (still valid)", 2 * time.Hour, true},
		{"expired 5 min ago (inside 10 min grace)", -5 * time.Minute, true},
		{"expired 20 min ago (outside grace)", -20 * time.Minute, false},
	}
	for i, c := range cases {
		inst := seedInstall(t, pool, "grace-"+string(rune('a'+i)))
		seedPeer(t, pool, inst, "pub-"+c.name, "10.0.1."+string(rune('1'+i)), true, 0)
		if _, err := pool.Exec(ctx, `
			INSERT INTO entitlements (install_id, granted_by, expires_at)
			VALUES ($1, 'manual', NOW() + make_interval(secs => $2))`, inst, c.expiresIn.Seconds()); err != nil {
			t.Fatal(err)
		}
	}

	wg := &fakeWG{}
	if err := NewExpiryJob(pool, wg).expirePeers(ctx); err != nil {
		t.Fatal(err)
	}
	revoked := map[string]bool{}
	for _, k := range wg.removed {
		revoked[k] = true
	}
	for _, c := range cases {
		if got := !revoked["pub-"+c.name]; got != c.wantLive {
			t.Errorf("%s: peer live=%v, want %v", c.name, got, c.wantLive)
		}
	}
}
