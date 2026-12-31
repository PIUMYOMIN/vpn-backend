package handlers

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/piumyomin/vpn-backend/internal/auth"
	"github.com/piumyomin/vpn-backend/internal/nodes"
	"github.com/piumyomin/vpn-backend/internal/services"
)

// ---------------------------------------------------------------------------------------------
// Test rig for the VPN server API. Needs a migrated Postgres (see jobs/wg_sync_integration_test.go):
//
//	TEST_DATABASE_URL=postgres://user:pass@127.0.0.1:5432/vpntest go test ./internal/handlers/
//
// It DELETEs all rows from vpn_peers / anonymous_installs / vpn_servers, never use a real database.
//
// "local" is a recording fake of THIS host's WireGuard. "remote" is a recording fake behind a real
// node agent (nodes.NewAgentHandler) served by httptest, so the remote path is exercised over HTTP.
// ---------------------------------------------------------------------------------------------

const rigToken = "0123456789abcdef0123456789abcdef-rig-token"

var ctxBG = context.Background()

func fmtJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

// recNode records peers; GenerateKeyPair & co. come from the real (no-op) service.
type recNode struct {
	services.NoopWireGuardService
	mu      sync.Mutex
	peers   map[string]bool
	adds    int
	removes int
	failAdd bool
}

func newRecNode() *recNode { return &recNode{peers: map[string]bool{}} }

func (n *recNode) AddPeer(pub, psk, ip string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.failAdd {
		return errors.New("node refuses peers")
	}
	n.peers[pub] = true
	n.adds++
	return nil
}

func (n *recNode) RemovePeer(pub string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.peers, pub)
	n.removes++
	return nil
}

func (n *recNode) ListPeerKeys() ([]string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	keys := make([]string, 0, len(n.peers))
	for k := range n.peers {
		keys = append(keys, k)
	}
	return keys, nil
}

func (n *recNode) count() int { n.mu.Lock(); defer n.mu.Unlock(); return len(n.peers) }

type srvOpt struct {
	status   string
	inactive bool // switched off by an administrator (is_active = false)
	premium  bool
	max      int
	control  string // control_url ("" = local)
}

type nodeRig struct {
	t        *testing.T
	pool     *pgxpool.Pool
	jwt      *auth.JWTService
	vpn      *VPNHandler
	router   *nodes.Router
	local    *recNode
	remote   *recNode
	remSrv   *httptest.Server
	handler  http.Handler
	localKey string
	n        int
}

func newKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func mustNet(cidr string) *net.IPNet {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return n
}

func newNodeRig(t *testing.T) *nodeRig {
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

	r := &nodeRig{t: t, pool: pool, local: newRecNode(), remote: newRecNode(), localKey: newKey()}
	r.jwt = auth.NewJWTService(strings.Repeat("s", 40), time.Minute, time.Hour, pool)

	r.remSrv = httptest.NewServer(nodes.NewAgentHandler(r.remote, nodes.AgentConfig{
		Token: rigToken, Interface: "wg0", AllowedSubnet: mustNet("10.0.0.0/24"),
	}))
	t.Cleanup(r.remSrv.Close)
	t.Setenv(nodes.TokenEnvName("T-REMOTE"), rigToken)

	store := nodes.NewStore(pool)
	r.router = nodes.NewRouter(pool, r.local, true) // insecure: the agent is plain http on loopback
	r.vpn = NewVPNHandler(pool, r.local, VPNConfig{
		ServerPublicKey: r.localKey, Endpoint: "203.0.113.1", Port: 51820, DNS: "1.1.1.1",
	}).WithNodes(store, r.router)
	sh := NewServerHandler(store, r.router, r.vpn)

	mux := http.NewServeMux()
	mux.Handle("GET /api/vpn/config", auth.RequireIdentity(http.HandlerFunc(r.vpn.GetConfig)))
	mux.Handle("GET /api/v1/servers", auth.RequireIdentity(http.HandlerFunc(sh.List)))
	mux.Handle("GET /api/v1/servers/{id}", auth.RequireIdentity(http.HandlerFunc(sh.Get)))
	mux.Handle("GET /api/v1/servers/{id}/health", auth.RequireIdentity(http.HandlerFunc(sh.Health)))
	mux.Handle("POST /api/v1/vpn/connect", auth.RequireIdentity(http.HandlerFunc(sh.Connect)))
	mux.Handle("POST /api/v1/vpn/disconnect", auth.RequireIdentity(http.HandlerFunc(sh.Disconnect)))
	r.handler = auth.IdentityMiddleware(r.jwt, pool)(mux)

	r.clean()
	t.Cleanup(r.clean)
	return r
}

func (r *nodeRig) clean() {
	ctx := context.Background()
	for _, q := range []string{
		`DELETE FROM vpn_peers`,
		`DELETE FROM entitlements WHERE install_id IN (SELECT id FROM anonymous_installs WHERE install_id LIKE 'srvtest%')`,
		`DELETE FROM anonymous_installs WHERE install_id LIKE 'srvtest%'`,
		`DELETE FROM users WHERE email LIKE 'srvtest%'`,
		`DELETE FROM vpn_servers`,
	} {
		_, _ = r.pool.Exec(ctx, q)
	}
}

// server inserts a registry row and returns its id.
func (r *nodeRig) server(name string, o srvOpt) string {
	r.t.Helper()
	r.n++
	code := "T-" + strings.ToUpper(name)
	key := newKey()
	ep := fmt.Sprintf("203.0.113.%d:51820", 10+r.n)
	if o.status == "" {
		o.status = "online"
	}
	if o.max == 0 {
		o.max = 100
	}
	var control any
	if o.control != "" {
		control = o.control
	}
	var id string
	err := r.pool.QueryRow(context.Background(), `
		INSERT INTO vpn_servers (name, server_code, country, country_code, city, hostname, public_ip,
			wg_endpoint, wg_port, wg_public_key, status, is_active, is_premium, max_connections, control_url)
		VALUES ($1,$2,$3,'SG','City',$4,$5::inet,$6,51820,$7,$8,$9,$10,$11,$12) RETURNING id::text`,
		name, code, "Country "+name, strings.ToLower(name)+".example", fmt.Sprintf("203.0.113.%d", 10+r.n), ep,
		key, o.status, !o.inactive, o.premium, o.max, control).Scan(&id)
	if err != nil {
		r.t.Fatal(err)
	}
	return id
}

// localServer is THIS host's row: it carries the backend's own WireGuard public key (that is how
// the backend recognises itself). Only one such row can exist.
func (r *nodeRig) localServer(name string, o srvOpt) string {
	id := r.server(name, o)
	if _, err := r.pool.Exec(context.Background(), `UPDATE vpn_servers SET wg_public_key=$2 WHERE id=$1`, id, r.localKey); err != nil {
		r.t.Fatal(err)
	}
	return id
}

// remoteServer points at the httptest node agent.
func (r *nodeRig) remoteServer(name string, o srvOpt) string {
	o.control = r.remSrv.URL
	id := r.server(name, o)
	if _, err := r.pool.Exec(context.Background(), `UPDATE vpn_servers SET server_code='T-REMOTE' WHERE id=$1`, id); err != nil {
		r.t.Fatal(err)
	}
	return id
}

func (r *nodeRig) install(name string) string {
	id := fmt.Sprintf("srvtest-%s-0000-4000-8000-000000000000", name)
	if _, err := r.pool.Exec(context.Background(), `INSERT INTO anonymous_installs (install_id) VALUES ($1) ON CONFLICT DO NOTHING`, id); err != nil {
		r.t.Fatal(err)
	}
	return id
}

func (r *nodeRig) giveTime(installID string) {
	if _, err := r.pool.Exec(context.Background(), `INSERT INTO entitlements (install_id, granted_by, expires_at)
		SELECT id,'manual',NOW()+interval '2 hours' FROM anonymous_installs WHERE install_id=$1`, installID); err != nil {
		r.t.Fatal(err)
	}
}

// user creates an account with VPN time and returns its bearer token.
func (r *nodeRig) user(name string) string {
	var uid string
	if err := r.pool.QueryRow(context.Background(), `INSERT INTO users (email, password_hash, email_verified) VALUES ($1,'x',TRUE) RETURNING id::text`, "srvtest-"+name+"@example.com").Scan(&uid); err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.pool.Exec(context.Background(), `INSERT INTO entitlements (user_id, granted_by, expires_at) VALUES ($1,'manual',NOW()+interval '2 hours')`, uid); err != nil {
		r.t.Fatal(err)
	}
	tok, _, err := r.jwt.GenerateAccessToken(uid, "user")
	if err != nil {
		r.t.Fatal(err)
	}
	return tok
}

type reply struct {
	status int
	body   map[string]any
}

func (r *nodeRig) do(method, path string, body any, installID, bearer string) reply {
	r.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	req := httptest.NewRequest(method, path, rd)
	if installID != "" {
		req.Header.Set("X-Install-ID", installID)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)
	out := reply{status: rec.Code, body: map[string]any{}}
	_ = json.Unmarshal(rec.Body.Bytes(), &out.body)
	return out
}

func (r *nodeRig) connect(serverID, installID, bearer string) reply {
	return r.do("POST", "/api/v1/vpn/connect", map[string]string{"server_id": serverID}, installID, bearer)
}

func (r *nodeRig) count(q string, args ...any) int {
	r.t.Helper()
	var n int
	if err := r.pool.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

func (r *nodeRig) peersOn(serverID string) int {
	return r.count(`SELECT COUNT(*) FROM vpn_peers WHERE server_id=$1::uuid AND is_active`, serverID)
}

func (r *nodeRig) connections(serverID string) int {
	return r.count(`SELECT current_connections FROM vpn_servers WHERE id=$1::uuid`, serverID)
}
