package jobs

import (
	"context"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Integration tests: need a migrated Postgres. Example:
//
//	TEST_DATABASE_URL=postgres://user:pass@127.0.0.1:5432/vpntest go test ./internal/jobs/
//
// They DELETE all rows from vpn_peers / anonymous_installs, so never point
// this at a real database.

type fakeWG struct {
	onWG    []string // keys currently "on the interface"
	added   []string
	removed []string
}

func (f *fakeWG) AddPeer(pub, psk, ip string) error { f.added = append(f.added, pub); return nil }
func (f *fakeWG) RemovePeer(pub string) error       { f.removed = append(f.removed, pub); return nil }
func (f *fakeWG) ListPeerKeys() ([]string, error)   { return f.onWG, nil }

func testPool(t *testing.T) *pgxpool.Pool {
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
	if _, err := pool.Exec(context.Background(), `DELETE FROM vpn_peers`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(context.Background(), `DELETE FROM anonymous_installs`); err != nil {
		t.Fatal(err)
	}
	return pool
}

func seedPeer(t *testing.T, pool *pgxpool.Pool, installUUID, pub, ip string, active bool, age time.Duration) {
	t.Helper()
	// updated_at is set explicitly on INSERT (the BEFORE UPDATE trigger only
	// fires on updates, so this is the way to backdate a row).
	_, err := pool.Exec(context.Background(), `
		INSERT INTO vpn_peers (install_id, public_key, preshared_key, allowed_ip, client_private_key, is_active, updated_at)
		VALUES ($1, $2, 'psk', $3, 'priv', $4, NOW() - make_interval(secs => $5))
	`, installUUID, pub, ip, active, age.Seconds())
	if err != nil {
		t.Fatal(err)
	}
}

func seedInstall(t *testing.T, pool *pgxpool.Pool, name string) string {
	t.Helper()
	var id string
	if err := pool.QueryRow(context.Background(),
		`INSERT INTO anonymous_installs (install_id) VALUES ($1) RETURNING id`, name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func remainingKeys(t *testing.T, pool *pgxpool.Pool) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(), `SELECT public_key FROM vpn_peers`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		_ = rows.Scan(&k)
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func TestPurgeInactivePeers(t *testing.T) {
	pool := testPool(t)
	inst := seedInstall(t, pool, "purge-test")
	seedPeer(t, pool, inst, "pubActive", "10.0.0.2", true, 0)
	seedPeer(t, pool, inst, "pubOld", "10.0.0.3", false, 2*time.Hour)
	seedPeer(t, pool, inst, "pubRecent", "10.0.0.4", false, 5*time.Minute)

	wg := &fakeWG{}
	job := NewExpiryJob(pool, wg)
	if err := job.purgeInactivePeers(context.Background()); err != nil {
		t.Fatal(err)
	}

	got := remainingKeys(t, pool)
	want := []string{"pubActive", "pubRecent"}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("remaining = %v, want %v", got, want)
	}
	if len(wg.removed) != 1 || wg.removed[0] != "pubOld" {
		t.Fatalf("RemovePeer calls = %v, want [pubOld]", wg.removed)
	}
}

func TestSyncWireGuardReAddsMissingPeers(t *testing.T) {
	pool := testPool(t)
	inst := seedInstall(t, pool, "sync-test")
	seedPeer(t, pool, inst, "pubA", "10.0.0.2", true, 0)  // missing from wg0 -> must be re-added
	seedPeer(t, pool, inst, "pubB", "10.0.0.3", true, 0)  // already on wg0
	seedPeer(t, pool, inst, "pubX", "10.0.0.4", false, 0) // inactive -> must NOT be added

	wg := &fakeWG{onWG: []string{"pubB", "strayManualPeer"}}
	if err := SyncWireGuard(context.Background(), pool, wg, false); err != nil {
		t.Fatal(err)
	}
	if len(wg.added) != 1 || wg.added[0] != "pubA" {
		t.Fatalf("added = %v, want [pubA]", wg.added)
	}
	if len(wg.removed) != 0 {
		t.Fatalf("prune=false must not remove anything, removed %v", wg.removed)
	}
}

func TestSyncWireGuardPrunesStrayPeersWhenEnabled(t *testing.T) {
	pool := testPool(t)
	inst := seedInstall(t, pool, "prune-test")
	seedPeer(t, pool, inst, "pubB", "10.0.0.3", true, 0)

	wg := &fakeWG{onWG: []string{"pubB", "strayGhost"}}
	if err := SyncWireGuard(context.Background(), pool, wg, true); err != nil {
		t.Fatal(err)
	}
	if len(wg.removed) != 1 || wg.removed[0] != "strayGhost" {
		t.Fatalf("removed = %v, want [strayGhost]", wg.removed)
	}
}
