package handlers

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/piumyomin/vpn-backend/internal/auth"
	"github.com/piumyomin/vpn-backend/internal/services"
)

// Integration test: needs a migrated Postgres (see jobs/wg_sync_integration_test.go).
// It DELETEs all rows from vpn_peers / anonymous_installs.
func TestConcurrentPeerCreationGetsUniqueIPsAndRecycles(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	reset := func() {
		_, _ = pool.Exec(ctx, `DELETE FROM vpn_peers`)
		_, _ = pool.Exec(ctx, `DELETE FROM anonymous_installs`)
	}
	reset()
	defer reset()

	h := NewVPNHandler(pool, &services.NoopWireGuardService{}, VPNConfig{})

	const n = 40
	for i := 0; i < n; i++ {
		if _, err := pool.Exec(ctx,
			`INSERT INTO anonymous_installs (install_id) VALUES ($1)`, fmt.Sprintf("alloc-%d", i)); err != nil {
			t.Fatal(err)
		}
	}

	run := func() map[string]bool {
		var (
			wg   sync.WaitGroup
			mu   sync.Mutex
			ips  = map[string]bool{}
			errs []error
		)
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				p, err := h.getOrCreatePeer(ctx, auth.Identity{InstallID: fmt.Sprintf("alloc-%d", i)})
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					errs = append(errs, err)
					return
				}
				if ips[p.AllowedIP] {
					errs = append(errs, fmt.Errorf("duplicate IP %s", p.AllowedIP))
				}
				ips[p.AllowedIP] = true
			}(i)
		}
		wg.Wait()
		if len(errs) > 0 {
			t.Fatalf("errors: %v", errs)
		}
		return ips
	}

	if got := len(run()); got != n {
		t.Fatalf("got %d distinct IPs, want %d", got, n)
	}

	// Recycling: once the rows are gone (what purgeInactivePeers does) the
	// same addresses are handed out again instead of the pool draining.
	_, _ = pool.Exec(ctx, `DELETE FROM vpn_peers`)
	if got := len(run()); got != n {
		t.Fatalf("after purge got %d distinct IPs, want %d", got, n)
	}
	var maxIP string
	_ = pool.QueryRow(ctx, `SELECT MAX(allowed_ip) FROM vpn_peers`).Scan(&maxIP)
	// 40 peers starting at 10.0.0.2 -> highest is 10.0.0.41 (string max is "10.0.0.9")
	var cnt int
	_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM vpn_peers WHERE allowed_ip = '10.0.0.41'`).Scan(&cnt)
	if cnt != 1 {
		t.Fatalf("expected addresses to be recycled from 10.0.0.2..10.0.0.41, 10.0.0.41 count=%d", cnt)
	}
}

// Concurrent requests from the SAME owner must end up with exactly one peer.
func TestConcurrentRequestsSameOwnerCreateOnePeer(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	_, _ = pool.Exec(ctx, `DELETE FROM vpn_peers`)
	_, _ = pool.Exec(ctx, `DELETE FROM anonymous_installs`)
	defer pool.Exec(ctx, `DELETE FROM vpn_peers`)
	defer pool.Exec(ctx, `DELETE FROM anonymous_installs`)
	if _, err := pool.Exec(ctx, `INSERT INTO anonymous_installs (install_id) VALUES ('same-owner')`); err != nil {
		t.Fatal(err)
	}

	h := NewVPNHandler(pool, &services.NoopWireGuardService{}, VPNConfig{})
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := h.getOrCreatePeer(ctx, auth.Identity{InstallID: "same-owner"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	var n int
	_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM vpn_peers`).Scan(&n)
	if n != 1 {
		t.Fatalf("same owner ended up with %d peers, want 1", n)
	}
}
