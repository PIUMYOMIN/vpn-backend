package handlers

import (
	"net/http"
	"strings"
	"testing"
)

func TestServerListShowsOnlyActiveServersAndNoSecrets(t *testing.T) {
	r := newNodeRig(t)
	local := r.localServer("Alpha", srvOpt{})
	r.remoteServer("Bravo", srvOpt{status: "offline", premium: true})
	r.server("Hidden", srvOpt{inactive: true})
	guest := r.install("list")

	res := r.do("GET", "/api/v1/servers", nil, guest, "")
	if res.status != http.StatusOK {
		t.Fatalf("status %d", res.status)
	}
	list, _ := res.body["servers"].([]any)
	if len(list) != 2 {
		t.Fatalf("expected the 2 active servers, got %d: %v", len(list), list)
	}
	first := list[0].(map[string]any)
	for _, k := range []string{"id", "name", "server_code", "country", "country_code", "city", "status", "is_active", "is_premium", "current_connections", "max_connections", "latency_ms"} {
		if _, ok := first[k]; !ok {
			t.Errorf("field %q missing from the list response (the app reads it)", k)
		}
	}
	if first["id"] != local {
		t.Errorf("non-premium servers list first, got %v", first["id"])
	}
	body := fmtJSON(res.body)
	for _, secret := range []string{"wg_public_key", "wg_endpoint", "public_ip", "control_url", "hostname", "203.0.113"} {
		if strings.Contains(body, secret) {
			t.Errorf("the list leaks %q to every user: %s", secret, body)
		}
	}
	if res := r.do("GET", "/api/v1/servers", nil, "", ""); res.status != http.StatusUnauthorized && res.status != http.StatusForbidden {
		t.Errorf("an anonymous caller got %d", res.status)
	}
}

func TestEmptyRegistryListsAsEmptyArray(t *testing.T) {
	r := newNodeRig(t)
	res := r.do("GET", "/api/v1/servers", nil, r.install("empty"), "")
	if res.status != 200 {
		t.Fatalf("status %d", res.status)
	}
	if list, ok := res.body["servers"].([]any); !ok || len(list) != 0 {
		t.Fatalf("want [], got %#v", res.body["servers"])
	}
}

func TestServerDetailAndHealth(t *testing.T) {
	r := newNodeRig(t)
	id := r.localServer("Alpha", srvOpt{max: 5})
	off := r.server("Off", srvOpt{status: "maintenance"})
	hidden := r.server("Hidden", srvOpt{inactive: true})
	guest := r.install("detail")

	if res := r.do("GET", "/api/v1/servers/"+id, nil, guest, ""); res.status != 200 || res.body["server"].(map[string]any)["id"] != id {
		t.Fatalf("detail: %d %v", res.status, res.body)
	}
	h := r.do("GET", "/api/v1/servers/"+id+"/health", nil, guest, "")
	if h.status != 200 || h.body["status"] != "online" || h.body["available"] != true || h.body["max_connections"] != float64(5) {
		t.Fatalf("health: %d %v", h.status, h.body)
	}
	if h := r.do("GET", "/api/v1/servers/"+off+"/health", nil, guest, ""); h.body["available"] != false {
		t.Errorf("a server in maintenance must not be available: %v", h.body)
	}
	for name, path := range map[string]string{
		"unknown id":        "/api/v1/servers/00000000-0000-4000-8000-000000000000",
		"malformed id":      "/api/v1/servers/not-a-uuid",
		"inactive":          "/api/v1/servers/" + hidden,
		"health of unknown": "/api/v1/servers/00000000-0000-4000-8000-000000000000/health",
	} {
		if res := r.do("GET", path, nil, guest, ""); res.status != http.StatusNotFound || res.body["error"] != "server_not_found" {
			t.Errorf("%s: %d %v, want 404 server_not_found", name, res.status, res.body)
		}
	}
}

func TestConnectRefusals(t *testing.T) {
	r := newNodeRig(t)
	ok := r.localServer("Ok", srvOpt{})
	offline := r.server("Offline", srvOpt{status: "offline"})
	maint := r.server("Maint", srvOpt{status: "maintenance"})
	hidden := r.server("Hidden", srvOpt{inactive: true})
	premium := r.server("Premium", srvOpt{premium: true})
	full := r.server("Full", srvOpt{max: 1})
	// the only slot of "Full" is already taken by somebody else
	other := r.install("other")
	r.giveTime(other)
	if _, err := r.pool.Exec(ctxBG, `INSERT INTO vpn_peers (install_id, public_key, preshared_key, allowed_ip, client_private_key, server_id)
		SELECT id, $2, 'psk', '10.0.0.200', 'priv', $3::uuid FROM anonymous_installs WHERE install_id=$1`, other, newKey(), full); err != nil {
		t.Fatal(err)
	}

	guestNoTime := r.install("notime")
	guest := r.install("guest")
	r.giveTime(guest)

	type tc struct {
		name   string
		body   any
		inst   string
		status int
		errMsg string
	}
	cases := []tc{
		{"no VPN time", map[string]string{"server_id": ok}, guestNoTime, 403, "no_entitlement"},
		{"unknown server", map[string]string{"server_id": "00000000-0000-4000-8000-000000000000"}, guest, 404, "server_not_found"},
		{"malformed server id", map[string]string{"server_id": "banana"}, guest, 404, "server_not_found"},
		{"switched-off server", map[string]string{"server_id": hidden}, guest, 404, "server_not_found"},
		{"empty server id", map[string]string{"server_id": ""}, guest, 400, "missing_fields"},
		{"invalid json", "{nope", guest, 400, "invalid_body"},
		{"premium server, guest", map[string]string{"server_id": premium}, guest, 403, "premium_required"},
		{"offline server", map[string]string{"server_id": offline}, guest, 503, "server_unavailable"},
		{"server in maintenance", map[string]string{"server_id": maint}, guest, 503, "server_unavailable"},
		{"server at capacity", map[string]string{"server_id": full}, guest, 503, "server_full"},
	}
	for _, c := range cases {
		res := r.do("POST", "/api/v1/vpn/connect", c.body, c.inst, "")
		if res.status != c.status || res.body["error"] != c.errMsg {
			t.Errorf("%s: %d %v, want %d %s", c.name, res.status, res.body, c.status, c.errMsg)
		}
	}
	if r.local.adds != 0 || r.remote.adds != 0 {
		t.Errorf("a refused connect still touched WireGuard (local=%d remote=%d)", r.local.adds, r.remote.adds)
	}
	if n := r.count(`SELECT COUNT(*) FROM vpn_peers p JOIN anonymous_installs a ON a.id=p.install_id WHERE a.install_id IN ($1,$2)`, guest, guestNoTime); n != 0 {
		t.Errorf("a refused connect created %d peer row(s)", n)
	}
}

func TestPremiumServerIsOpenToAccounts(t *testing.T) {
	r := newNodeRig(t)
	premium := r.localServer("Premium", srvOpt{premium: true})
	tok := r.user("premium")
	res := r.connect(premium, "", tok)
	if res.status != 200 {
		t.Fatalf("an account must be able to use a premium server: %d %v", res.status, res.body)
	}
}

func TestConnectLocalServerCreatesAndReusesThePeer(t *testing.T) {
	r := newNodeRig(t)
	id := r.localServer("Alpha", srvOpt{})
	guest := r.install("local")
	r.giveTime(guest)

	res := r.connect(id, guest, "")
	if res.status != 200 {
		t.Fatalf("connect: %d %v", res.status, res.body)
	}
	cfg, _ := res.body["config"].(string)
	var srvKey, srvEndpoint string
	_ = r.pool.QueryRow(ctxBG, `SELECT wg_public_key, wg_endpoint FROM vpn_servers WHERE id=$1::uuid`, id).Scan(&srvKey, &srvEndpoint)
	for _, want := range []string{"PublicKey = " + srvKey, "Endpoint = " + srvEndpoint, "AllowedIPs = 0.0.0.0/0, ::/0", "DNS = 1.1.1.1"} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config lacks %q:\n%s", want, cfg)
		}
	}
	if res.body["endpoint"] != srvEndpoint || res.body["allowed_ip"] == "" {
		t.Errorf("response fields: %v", res.body)
	}
	if r.local.count() != 1 || r.remote.count() != 0 {
		t.Fatalf("peer must exist on the LOCAL interface only (local=%d remote=%d)", r.local.count(), r.remote.count())
	}
	if r.peersOn(id) != 1 || r.connections(id) != 1 {
		t.Errorf("peers=%d current_connections=%d, want 1/1", r.peersOn(id), r.connections(id))
	}

	again := r.connect(id, guest, "")
	if again.status != 200 || again.body["allowed_ip"] != res.body["allowed_ip"] || r.local.adds != 1 {
		t.Fatalf("a second connect must reuse the peer: %v (adds=%d)", again.body, r.local.adds)
	}
}

func TestConnectRemoteServerUsesTheNodeAgent(t *testing.T) {
	r := newNodeRig(t)
	id := r.remoteServer("Remote", srvOpt{})
	guest := r.install("remote")
	r.giveTime(guest)

	res := r.connect(id, guest, "")
	if res.status != 200 {
		t.Fatalf("connect: %d %v", res.status, res.body)
	}
	if r.remote.count() != 1 || r.local.count() != 0 {
		t.Fatalf("peer must be added on the REMOTE node through its agent (remote=%d local=%d)", r.remote.count(), r.local.count())
	}
	var key string
	_ = r.pool.QueryRow(ctxBG, `SELECT wg_public_key FROM vpn_servers WHERE id=$1::uuid`, id).Scan(&key)
	if cfg, _ := res.body["config"].(string); !strings.Contains(cfg, "PublicKey = "+key) {
		t.Errorf("config must carry the REMOTE server's public key:\n%s", cfg)
	}
}

func TestSwitchingServersKeepsOnePeerPerServer(t *testing.T) {
	r := newNodeRig(t)
	a := r.localServer("Alpha", srvOpt{})
	b := r.remoteServer("Bravo", srvOpt{})
	guest := r.install("switch")
	r.giveTime(guest)

	ra, rb := r.connect(a, guest, ""), r.connect(b, guest, "")
	if ra.status != 200 || rb.status != 200 {
		t.Fatalf("%d / %d", ra.status, rb.status)
	}
	if ra.body["allowed_ip"] == rb.body["allowed_ip"] {
		t.Error("two peers must not share an address")
	}
	if r.peersOn(a) != 1 || r.peersOn(b) != 1 || r.local.count() != 1 || r.remote.count() != 1 {
		t.Errorf("each server holds exactly its own peer: db a=%d b=%d, nodes local=%d remote=%d", r.peersOn(a), r.peersOn(b), r.local.count(), r.remote.count())
	}
	// back to the first server: reused, not recreated
	if again := r.connect(a, guest, ""); again.body["allowed_ip"] != ra.body["allowed_ip"] || r.local.adds != 1 {
		t.Errorf("returning to a server must reuse its peer: %v (local adds=%d)", again.body, r.local.adds)
	}
}

func TestRemoteNodeDownIsUnavailableAndLeavesNothingBehind(t *testing.T) {
	r := newNodeRig(t)
	id := r.remoteServer("Remote", srvOpt{})
	guest := r.install("down")
	r.giveTime(guest)

	r.remote.failAdd = true // the agent answers 502
	res := r.connect(id, guest, "")
	if res.status != http.StatusServiceUnavailable || res.body["error"] != "server_unavailable" {
		t.Fatalf("%d %v, want 503 server_unavailable", res.status, res.body)
	}
	if r.peersOn(id) != 0 {
		t.Error("a database row survived although the node never accepted the peer")
	}

	r.remote.failAdd = false
	r.remSrv.Close() // now the whole node is unreachable
	res = r.connect(id, guest, "")
	if res.status != http.StatusServiceUnavailable || res.body["error"] != "server_unavailable" {
		t.Fatalf("unreachable node: %d %v", res.status, res.body)
	}
	if r.peersOn(id) != 0 {
		t.Error("a database row survived an unreachable node")
	}
}

func TestRemoteServerWithoutConfiguredTokenIsUnavailable(t *testing.T) {
	r := newNodeRig(t)
	id := r.remoteServer("Remote", srvOpt{})
	t.Setenv("NODE_TOKEN_T_REMOTE", "") // the secret is missing on this backend
	guest := r.install("notoken")
	r.giveTime(guest)

	res := r.connect(id, guest, "")
	if res.status != http.StatusServiceUnavailable || res.body["error"] != "server_unavailable" {
		t.Fatalf("%d %v", res.status, res.body)
	}
	if strings.Contains(fmtJSON(res.body), "NODE_TOKEN") {
		t.Error("the response reveals how secrets are configured")
	}
}

func TestLegacyPeerIsAdoptedByTheLocalRegistryServer(t *testing.T) {
	r := newNodeRig(t)
	id := r.localServer("Alpha", srvOpt{})
	guest := r.install("legacy")
	r.giveTime(guest)

	// the original endpoint creates a peer; with the registry listing this host it belongs to it
	old := r.do("GET", "/api/vpn/config", nil, guest, "")
	if old.status != 200 {
		t.Fatalf("legacy config: %d %v", old.status, old.body)
	}
	if r.peersOn(id) != 1 {
		t.Fatalf("the legacy peer should be assigned to the local registry server (peers=%d)", r.peersOn(id))
	}
	res := r.connect(id, guest, "")
	if res.status != 200 || res.body["allowed_ip"] != old.body["allowed_ip"] || r.local.adds != 1 {
		t.Fatalf("both endpoints must share one peer: v1=%v legacy=%v adds=%d", res.body["allowed_ip"], old.body["allowed_ip"], r.local.adds)
	}

	// and a peer created BEFORE the registry knew this host (server_id NULL) is adopted on first use
	r.clean()
	id = r.localServer("Alpha", srvOpt{})
	guest = r.install("legacy2")
	r.giveTime(guest)
	if _, err := r.pool.Exec(ctxBG, `INSERT INTO vpn_peers (install_id, public_key, preshared_key, allowed_ip, client_private_key)
		SELECT id, $2, 'psk', '10.0.0.77', 'priv' FROM anonymous_installs WHERE install_id=$1`, guest, newKey()); err != nil {
		t.Fatal(err)
	}
	before := r.local.adds
	res = r.connect(id, guest, "")
	if res.status != 200 || res.body["allowed_ip"] != "10.0.0.77" || r.local.adds != before {
		t.Fatalf("the NULL-server peer must be reused: %v (adds %d -> %d)", res.body, before, r.local.adds)
	}
	if r.peersOn(id) != 1 {
		t.Error("the adopted peer must now carry the server id")
	}
}

func TestDisconnect(t *testing.T) {
	r := newNodeRig(t)
	a := r.localServer("Alpha", srvOpt{})
	b := r.remoteServer("Bravo", srvOpt{})
	me, you := r.install("me"), r.install("you")
	r.giveTime(me)
	r.giveTime(you)
	for _, id := range []string{a, b} {
		if r.connect(id, me, "").status != 200 || r.connect(id, you, "").status != 200 {
			t.Fatal("setup connect failed")
		}
	}
	if r.local.count() != 2 || r.remote.count() != 2 {
		t.Fatalf("setup: local=%d remote=%d", r.local.count(), r.remote.count())
	}

	// one server only
	res := r.do("POST", "/api/v1/vpn/disconnect", map[string]string{"server_id": b}, me, "")
	if res.status != 200 || res.body["revoked"] != float64(1) || res.body["failed"] != float64(0) {
		t.Fatalf("disconnect from one server: %d %v", res.status, res.body)
	}
	if r.remote.count() != 1 || r.local.count() != 2 {
		t.Errorf("only MY peer on the remote node may go (remote=%d local=%d)", r.remote.count(), r.local.count())
	}
	if r.connections(b) != 1 {
		t.Errorf("current_connections after disconnect = %d, want 1", r.connections(b))
	}

	// everything of mine; the other user is untouched
	res = r.do("POST", "/api/v1/vpn/disconnect", nil, me, "")
	if res.status != 200 || res.body["revoked"] != float64(1) {
		t.Fatalf("disconnect all: %d %v", res.status, res.body)
	}
	if r.local.count() != 1 || r.remote.count() != 1 {
		t.Errorf("the other user's peers must remain (local=%d remote=%d)", r.local.count(), r.remote.count())
	}
	if n := r.count(`SELECT COUNT(*) FROM vpn_peers p JOIN anonymous_installs a ON a.id=p.install_id WHERE a.install_id=$1 AND p.is_active`, you); n != 2 {
		t.Errorf("the other user has %d active peers, want 2", n)
	}

	// nothing to disconnect is fine; an invalid server id is a 404
	if res := r.do("POST", "/api/v1/vpn/disconnect", nil, me, ""); res.status != 200 || res.body["revoked"] != float64(0) {
		t.Errorf("idempotent disconnect: %d %v", res.status, res.body)
	}
	if res := r.do("POST", "/api/v1/vpn/disconnect", map[string]string{"server_id": "banana"}, me, ""); res.status != 404 {
		t.Errorf("invalid server id: %d", res.status)
	}
}

func TestDisconnectKeepsThePeerWhenTheNodeIsUnreachable(t *testing.T) {
	r := newNodeRig(t)
	b := r.remoteServer("Bravo", srvOpt{})
	me := r.install("me2")
	r.giveTime(me)
	if r.connect(b, me, "").status != 200 {
		t.Fatal("setup")
	}
	r.remSrv.Close()

	res := r.do("POST", "/api/v1/vpn/disconnect", nil, me, "")
	if res.status != 200 || res.body["revoked"] != float64(0) || res.body["failed"] != float64(1) {
		t.Fatalf("%d %v", res.status, res.body)
	}
	if r.peersOn(b) != 1 {
		t.Error("the row must stay active so the expiry job can retry; it was marked inactive although the node still has the peer")
	}
}

func TestRouterRemovesAPeerOnItsOwnNode(t *testing.T) {
	r := newNodeRig(t)
	a := r.localServer("Alpha", srvOpt{})
	b := r.remoteServer("Bravo", srvOpt{})
	guest := r.install("router")
	r.giveTime(guest)
	r.connect(a, guest, "")
	r.connect(b, guest, "")

	var pubA, pubB string
	_ = r.pool.QueryRow(ctxBG, `SELECT public_key FROM vpn_peers WHERE server_id=$1::uuid`, a).Scan(&pubA)
	_ = r.pool.QueryRow(ctxBG, `SELECT public_key FROM vpn_peers WHERE server_id=$1::uuid`, b).Scan(&pubB)

	if err := r.router.RemovePeer(pubB); err != nil {
		t.Fatal(err)
	}
	if r.remote.count() != 0 || r.local.count() != 1 {
		t.Fatalf("removing a remote peer must go to the remote node (remote=%d local=%d)", r.remote.count(), r.local.count())
	}
	if err := r.router.RemovePeer(pubA); err != nil {
		t.Fatal(err)
	}
	if r.local.count() != 0 {
		t.Fatal("removing a local peer must go to the local interface")
	}
}

func TestOwnerDeviceLimitRemovesFromTheRightNode(t *testing.T) {
	r := newNodeRig(t)
	a := r.localServer("Alpha", srvOpt{})
	b := r.remoteServer("Bravo", srvOpt{})
	c := r.server("Charlie", srvOpt{}) // another server on this host (its own key)
	guest := r.install("limit")
	r.giveTime(guest)

	r.connect(b, guest, "") // oldest: on the REMOTE node
	r.connect(a, guest, "")
	// the limit is 2 peers per owner: a third connect evicts the oldest, which lives on the remote node
	if res := r.connect(c, guest, ""); res.status != 200 {
		t.Fatalf("%d %v", res.status, res.body)
	}
	if r.remote.count() != 0 {
		t.Errorf("the evicted peer must be removed from the remote node (remote peers=%d)", r.remote.count())
	}
	if r.peersOn(b) != 0 {
		t.Error("the evicted peer's row must be gone")
	}
}
