package jobs

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/piumyomin/vpn-backend/internal/nodes"
)

// Integration tests for the multi-server jobs. Need a migrated Postgres, see wg_sync_integration_test.go.
// They DELETE all rows from vpn_peers / vpn_servers / anonymous_installs.

// liveWG is a stateful in-memory WireGuard interface.
type liveWG struct {
	mu      sync.Mutex
	peers   map[string]bool
	adds    int
	removes int
}

func newLiveWG() *liveWG { return &liveWG{peers: map[string]bool{}} }

func (w *liveWG) AddPeer(pub, psk, ip string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.peers[pub] = true
	w.adds++
	return nil
}

func (w *liveWG) RemovePeer(pub string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.peers, pub)
	w.removes++
	return nil
}

func (w *liveWG) ListPeerKeys() ([]string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var k []string
	for p := range w.peers {
		k = append(k, p)
	}
	sort.Strings(k)
	return k, nil
}

func (w *liveWG) has(pub string) bool { w.mu.Lock(); defer w.mu.Unlock(); return w.peers[pub] }

const jobToken = "0123456789abcdef0123456789abcdef-job-token"

func randKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

type jobRig struct {
	t      *testing.T
	pool   *pgxpool.Pool
	local  *liveWG
	remote *liveWG
	srv    *httptest.Server
	router *nodes.Router
	store  *nodes.Store
	n      int
}

func newJobRig(t *testing.T) *jobRig {
	t.Helper()
	p := testPool(t) // skips without TEST_DATABASE_URL; also clears vpn_peers and anonymous_installs
	if _, err := p.Exec(context.Background(), `DELETE FROM vpn_servers`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = p.Exec(context.Background(), `DELETE FROM vpn_peers`)
		_, _ = p.Exec(context.Background(), `DELETE FROM vpn_servers`)
	})
	_, subnet, _ := net.ParseCIDR("10.0.0.0/24")
	r := &jobRig{t: t, pool: p, local: newLiveWG(), remote: newLiveWG()}
	r.srv = httptest.NewServer(nodes.NewAgentHandler(r.remote, nodes.AgentConfig{Token: jobToken, Interface: "wg0", AllowedSubnet: subnet}))
	t.Cleanup(r.srv.Close)
	t.Setenv(nodes.TokenEnvName("J-REMOTE"), jobToken)
	t.Setenv(nodes.TokenEnvName("J-DEAD"), jobToken)
	r.router = nodes.NewRouter(p, r.local, true)
	r.store = nodes.NewStore(p)
	return r
}

type jsrv struct {
	status   string
	inactive bool
	max      int
	control  string
	code     string
}

func (r *jobRig) server(name string, o jsrv) string {
	r.t.Helper()
	r.n++
	if o.status == "" {
		o.status = "offline"
	}
	if o.max == 0 {
		o.max = 100
	}
	if o.code == "" {
		o.code = "J-" + name
	}
	var control any
	if o.control != "" {
		control = o.control
	}
	var id string
	err := r.pool.QueryRow(context.Background(), `
		INSERT INTO vpn_servers (name, server_code, country, country_code, hostname, public_ip, wg_endpoint,
			wg_port, wg_public_key, status, is_active, max_connections, control_url)
		VALUES ($1,$2,'Country','SG',$3,$4::inet,$5,51820,$6,$7,$8,$9,$10) RETURNING id::text`,
		name, o.code, name+".example", fmt.Sprintf("198.51.100.%d", r.n), fmt.Sprintf("198.51.100.%d:51820", r.n),
		randKey(), o.status, !o.inactive, o.max, control).Scan(&id)
	if err != nil {
		r.t.Fatal(err)
	}
	return id
}

// peer inserts a peer row for a fresh guest install. serverID "" = legacy (NULL).
func (r *jobRig) peer(serverID string, active bool, ip string) string {
	r.t.Helper()
	r.n++
	inst := fmt.Sprintf("hjtest-%d-0000-4000-8000-000000000000", r.n)
	ctx := context.Background()
	if _, err := r.pool.Exec(ctx, `INSERT INTO anonymous_installs (install_id) VALUES ($1)`, inst); err != nil {
		r.t.Fatal(err)
	}
	pub := randKey()
	var sid any
	if serverID != "" {
		sid = serverID
	}
	if _, err := r.pool.Exec(ctx, `INSERT INTO vpn_peers (install_id, public_key, preshared_key, allowed_ip, client_private_key, is_active, server_id)
		SELECT id, $2, $3, $4, 'priv', $5, $6::uuid FROM anonymous_installs WHERE install_id=$1`, inst, pub, randKey(), ip, active, sid); err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() {
		_, _ = r.pool.Exec(context.Background(), `DELETE FROM vpn_peers WHERE public_key=$1`, pub)
		_, _ = r.pool.Exec(context.Background(), `DELETE FROM anonymous_installs WHERE install_id=$1`, inst)
	})
	return pub
}

func (r *jobRig) row(id string) (status string, conns int, checked bool) {
	r.t.Helper()
	var ts *time.Time
	if err := r.pool.QueryRow(context.Background(), `SELECT status, current_connections, last_health_check FROM vpn_servers WHERE id=$1::uuid`, id).Scan(&status, &conns, &ts); err != nil {
		r.t.Fatal(err)
	}
	return status, conns, ts != nil
}

func TestServerHealthJobUpdatesStatusAndConnections(t *testing.T) {
	r := newJobRig(t)
	local := r.server("Local", jsrv{})
	remoteUp := r.server("RemoteUp", jsrv{control: r.srv.URL, code: "J-REMOTE"})
	dead := httptest.NewServer(nil)
	deadURL := dead.URL
	dead.Close()
	remoteDown := r.server("RemoteDown", jsrv{control: deadURL, code: "J-DEAD"})
	maint := r.server("Maint", jsrv{status: "maintenance"})
	hidden := r.server("Hidden", jsrv{inactive: true})
	capped := r.server("Capped", jsrv{max: 1, status: "online"})

	r.peer(local, true, "10.0.0.2")
	r.peer(local, true, "10.0.0.3")
	r.peer(local, false, "10.0.0.4") // inactive: not counted
	r.peer(remoteUp, true, "10.0.0.5")
	r.peer(capped, true, "10.0.0.6")
	r.peer(capped, true, "10.0.0.7") // 2 active but max_connections is 1: must clamp, not fail the CHECK

	job := NewServerHealthJob(r.store, r.router, time.Minute)
	job.RunOnce(context.Background())

	check := func(name, id, wantStatus string, wantConns int, wantChecked bool) {
		t.Helper()
		st, c, ch := r.row(id)
		if st != wantStatus || c != wantConns || ch != wantChecked {
			t.Errorf("%s: status=%s conns=%d checked=%v, want %s/%d/%v", name, st, c, ch, wantStatus, wantConns, wantChecked)
		}
	}
	check("local goes online with its peer count", local, "online", 2, true)
	check("remote node that answers goes online", remoteUp, "online", 1, true)
	check("remote node that is down goes offline", remoteDown, "offline", 0, true)
	check("maintenance is never overwritten", maint, "maintenance", 0, true)
	check("count is clamped to max_connections", capped, "online", 1, true)
	check("a switched-off server is not touched", hidden, "offline", 0, false)

	// a node that comes back is picked up on the next run
	r.router = nodes.NewRouter(r.pool, r.local, true)
	if _, err := r.pool.Exec(context.Background(), `UPDATE vpn_servers SET control_url=$2 WHERE id=$1::uuid`, remoteDown, r.srv.URL); err != nil {
		t.Fatal(err)
	}
	NewServerHealthJob(r.store, r.router, time.Minute).RunOnce(context.Background())
	check("recovered node", remoteDown, "online", 0, true)
}

func TestServerHealthJobReAddsPeersAMissingNodeLost(t *testing.T) {
	r := newJobRig(t)
	remoteID := r.server("RemoteUp", jsrv{control: r.srv.URL, code: "J-REMOTE", status: "online"})
	localID := r.server("Local", jsrv{status: "online"})

	want1 := r.peer(remoteID, true, "10.0.0.11")
	want2 := r.peer(remoteID, true, "10.0.0.12")
	gone := r.peer(remoteID, false, "10.0.0.13") // inactive: must NOT come back
	legacy := r.peer("", true, "10.0.0.14")      // legacy peers live on THIS host
	onLocal := r.peer(localID, true, "10.0.0.15")
	// the remote node starts empty, e.g. after a VPS reboot

	NewServerHealthJob(r.store, r.router, time.Minute).RunOnce(context.Background())

	if !r.remote.has(want1) || !r.remote.has(want2) {
		t.Errorf("the remote node must get its two active peers back (has=%v,%v)", r.remote.has(want1), r.remote.has(want2))
	}
	if r.remote.has(gone) {
		t.Error("an inactive peer was re-added")
	}
	if r.remote.has(legacy) || r.remote.has(onLocal) {
		t.Error("peers of the local server were pushed to the remote node")
	}
	if !r.local.has(legacy) || !r.local.has(onLocal) {
		t.Errorf("the local interface must get the legacy and local-server peers back (has=%v,%v)", r.local.has(legacy), r.local.has(onLocal))
	}
	if r.local.has(want1) || r.local.has(want2) {
		t.Error("remote peers were added to the LOCAL interface")
	}

	// a second run has nothing left to fix
	before := r.remote.adds
	NewServerHealthJob(r.store, r.router, time.Minute).RunOnce(context.Background())
	if r.remote.adds != before {
		t.Errorf("a healthy node was re-synced again (%d extra adds)", r.remote.adds-before)
	}
}

func TestServerHealthJobSkipsResyncOfTheDevNoopInterface(t *testing.T) {
	r := newJobRig(t)
	localID := r.server("Local", jsrv{status: "online"})
	r.peer(localID, true, "10.0.0.21")
	r.router.LocalIsNoop = true // WG_NOOP: there is no interface, ListPeerKeys is always empty

	NewServerHealthJob(r.store, r.router, time.Minute).RunOnce(context.Background())
	if r.local.adds != 0 {
		t.Errorf("the no-op interface was 'repaired' %d time(s) on every run", r.local.adds)
	}
	if st, _, _ := r.row(localID); st != "online" {
		t.Errorf("status = %s", st)
	}
}

func TestExpiryJobRevokesPeersOnTheirOwnNode(t *testing.T) {
	r := newJobRig(t)
	remoteID := r.server("RemoteUp", jsrv{control: r.srv.URL, code: "J-REMOTE", status: "online"})
	localID := r.server("Local", jsrv{status: "online"})
	pubRemote := r.peer(remoteID, true, "10.0.0.31")
	pubLocal := r.peer(localID, true, "10.0.0.32")
	_ = r.remote.AddPeer(pubRemote, "", "10.0.0.31")
	_ = r.local.AddPeer(pubLocal, "", "10.0.0.32")
	r.remote.adds, r.local.adds = 0, 0
	// both owners' VPN time ended 30 minutes ago (grace is 10)
	if _, err := r.pool.Exec(context.Background(), `INSERT INTO entitlements (install_id, granted_by, expires_at)
		SELECT p.install_id,'manual',NOW()-interval '30 minutes' FROM vpn_peers p WHERE p.public_key IN ($1,$2)`, pubRemote, pubLocal); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = r.pool.Exec(context.Background(), `DELETE FROM entitlements WHERE granted_by='manual' AND expires_at < NOW()`)
	})

	if err := NewExpiryJob(r.pool, r.router).expirePeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.remote.has(pubRemote) || r.local.has(pubLocal) {
		t.Fatalf("expired peers must be removed from the node that holds them (remote still has=%v, local still has=%v)", r.remote.has(pubRemote), r.local.has(pubLocal))
	}
	if r.remote.removes != 1 || r.local.removes != 1 {
		t.Errorf("each peer is removed exactly once, on its own node (remote=%d local=%d)", r.remote.removes, r.local.removes)
	}
	var active int
	_ = r.pool.QueryRow(context.Background(), `SELECT COUNT(*) FROM vpn_peers WHERE public_key IN ($1,$2) AND is_active`, pubRemote, pubLocal).Scan(&active)
	if active != 0 {
		t.Errorf("%d peer row(s) still active", active)
	}
}

func TestExpiryJobKeepsAPeerActiveWhenItsNodeCannotBeReached(t *testing.T) {
	r := newJobRig(t)
	remoteID := r.server("RemoteUp", jsrv{control: r.srv.URL, code: "J-REMOTE", status: "online"})
	pub := r.peer(remoteID, true, "10.0.0.41")
	if _, err := r.pool.Exec(context.Background(), `INSERT INTO entitlements (install_id, granted_by, expires_at)
		SELECT install_id,'manual',NOW()-interval '30 minutes' FROM vpn_peers WHERE public_key=$1`, pub); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = r.pool.Exec(context.Background(), `DELETE FROM entitlements WHERE granted_by='manual' AND expires_at < NOW()`)
	})
	r.srv.Close() // the node is down

	_ = NewExpiryJob(r.pool, r.router).expirePeers(context.Background())
	var active bool
	_ = r.pool.QueryRow(context.Background(), `SELECT is_active FROM vpn_peers WHERE public_key=$1`, pub).Scan(&active)
	if !active {
		t.Error("the row was deactivated although the node still holds the peer; the next run must retry")
	}
}

func TestStartupSyncOnlyTouchesTheLocalInterface(t *testing.T) {
	r := newJobRig(t)
	remoteID := r.server("RemoteUp", jsrv{control: r.srv.URL, code: "J-REMOTE", status: "online"})
	localID := r.server("Local", jsrv{status: "online"})
	legacy := r.peer("", true, "10.0.0.51")
	onLocal := r.peer(localID, true, "10.0.0.52")
	onRemote := r.peer(remoteID, true, "10.0.0.53")

	if err := SyncWireGuard(context.Background(), r.pool, r.local, false); err != nil {
		t.Fatal(err)
	}
	if !r.local.has(legacy) || !r.local.has(onLocal) {
		t.Error("legacy and local-server peers must be re-added to the local interface")
	}
	if r.local.has(onRemote) {
		t.Error("a REMOTE server's peer was pushed onto this host's interface at startup")
	}
	// prune must not treat remote peers as strays of the local interface either
	r.local.peers["stray-local-key"] = true
	if err := SyncWireGuard(context.Background(), r.pool, r.local, true); err != nil {
		t.Fatal(err)
	}
	if r.local.has("stray-local-key") || !r.local.has(legacy) {
		t.Error("prune: strays go, wanted peers stay")
	}
}
