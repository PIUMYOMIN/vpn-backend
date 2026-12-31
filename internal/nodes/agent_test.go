package nodes

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testToken = "0123456789abcdef0123456789abcdef-test-token"

func newAgentServer(t *testing.T, wg PeerController) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(NewAgentHandler(wg, AgentConfig{
		Token: testToken, Interface: "wg0", AllowedSubnet: mustCIDR(t, "10.0.0.0/24"),
	}))
	t.Cleanup(srv.Close)
	return srv
}

func call(t *testing.T, method, url, token string, body any) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, url, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestAgentRejectsMissingOrWrongToken(t *testing.T) {
	wg := newFakeWG()
	srv := newAgentServer(t, wg)
	for name, token := range map[string]string{
		"no token":         "",
		"wrong token":      "not-the-token",
		"prefix of token":  testToken[:20],
		"token plus extra": testToken + "x",
	} {
		for _, ep := range []struct{ method, path string }{
			{"GET", AgentPathHealth}, {"GET", AgentPathPeers}, {"PUT", AgentPathPeers}, {"POST", AgentPathRemove},
		} {
			code, _ := call(t, ep.method, srv.URL+ep.path, token, AddPeerRequest{PublicKey: key(t), AllowedIP: "10.0.0.2"})
			if code != http.StatusUnauthorized {
				t.Errorf("%s %s %s: status %d, want 401", name, ep.method, ep.path, code)
			}
		}
	}
	if len(wg.peers) != 0 {
		t.Fatalf("an unauthenticated call changed WireGuard: %v", wg.peers)
	}
}

func TestAgentAddListRemoveHealth(t *testing.T) {
	wg := newFakeWG()
	srv := newAgentServer(t, wg)
	pub, psk := key(t), key(t)

	if code, _ := call(t, "PUT", srv.URL+AgentPathPeers, testToken, AddPeerRequest{PublicKey: pub, PresharedKey: psk, AllowedIP: "10.0.0.7"}); code != http.StatusNoContent {
		t.Fatalf("add: %d", code)
	}
	if got := wg.peers[pub]; got != [2]string{psk, "10.0.0.7"} {
		t.Fatalf("peer stored as %v", got)
	}
	code, body := call(t, "GET", srv.URL+AgentPathPeers, testToken, nil)
	var list PeersResponse
	_ = json.Unmarshal([]byte(body), &list)
	if code != 200 || len(list.PublicKeys) != 1 || list.PublicKeys[0] != pub {
		t.Fatalf("list: %d %s", code, body)
	}
	code, body = call(t, "GET", srv.URL+AgentPathHealth, testToken, nil)
	var h HealthResponse
	_ = json.Unmarshal([]byte(body), &h)
	if code != 200 || h.Status != "ok" || h.Peers != 1 || h.Interface != "wg0" {
		t.Fatalf("health: %d %s", code, body)
	}
	if code, _ := call(t, "POST", srv.URL+AgentPathRemove, testToken, RemovePeerRequest{PublicKey: pub}); code != http.StatusNoContent || wg.has(pub) {
		t.Fatalf("remove: %d, still present=%v", code, wg.has(pub))
	}
	// an empty interface lists as [] not null
	code, body = call(t, "GET", srv.URL+AgentPathPeers, testToken, nil)
	if code != 200 || !strings.Contains(body, `"public_keys":[]`) {
		t.Fatalf("empty list: %d %s", code, body)
	}
}

func TestAgentValidatesPeers(t *testing.T) {
	wg := newFakeWG()
	srv := newAgentServer(t, wg)
	good := key(t)
	cases := map[string]AddPeerRequest{
		"empty public key":          {PublicKey: "", AllowedIP: "10.0.0.5"},
		"not base64":                {PublicKey: "%%%not-base64%%%", AllowedIP: "10.0.0.5"},
		"key too short":             {PublicKey: "AAAA", AllowedIP: "10.0.0.5"},
		"bad preshared key":         {PublicKey: good, PresharedKey: "AAAA", AllowedIP: "10.0.0.5"},
		"ip outside the subnet":     {PublicKey: good, AllowedIP: "192.168.1.5"},
		"a whole network":           {PublicKey: good, AllowedIP: "10.0.0.0/8"},
		"network address":           {PublicKey: good, AllowedIP: "10.0.0.0"},
		"the server's own address":  {PublicKey: good, AllowedIP: "10.0.0.1"},
		"broadcast address":         {PublicKey: good, AllowedIP: "10.0.0.255"},
		"ipv6":                      {PublicKey: good, AllowedIP: "::1"},
		"empty ip":                  {PublicKey: good, AllowedIP: ""},
		"another subnet, same host": {PublicKey: good, AllowedIP: "10.0.1.5"},
	}
	for name, req := range cases {
		if code, _ := call(t, "PUT", srv.URL+AgentPathPeers, testToken, req); code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, code)
		}
	}
	if len(wg.peers) != 0 {
		t.Fatalf("invalid requests reached WireGuard: %v", wg.peers)
	}
	for _, ip := range []string{"10.0.0.2", "10.0.0.100", "10.0.0.254"} {
		if code, _ := call(t, "PUT", srv.URL+AgentPathPeers, testToken, AddPeerRequest{PublicKey: key(t), PresharedKey: key(t), AllowedIP: ip}); code != http.StatusNoContent {
			t.Errorf("valid ip %s rejected: %d", ip, code)
		}
	}
	// a preshared key is optional
	if code, _ := call(t, "PUT", srv.URL+AgentPathPeers, testToken, AddPeerRequest{PublicKey: key(t), AllowedIP: "10.0.0.50"}); code != http.StatusNoContent {
		t.Errorf("optional preshared key refused: %d", code)
	}
	if code, _ := call(t, "POST", srv.URL+AgentPathRemove, testToken, RemovePeerRequest{PublicKey: "nope"}); code != http.StatusBadRequest {
		t.Errorf("remove with an invalid key: %d", code)
	}
}

func TestAgentBadBodiesAndWireGuardErrors(t *testing.T) {
	wg := newFakeWG()
	srv := newAgentServer(t, wg)

	if code, _ := call(t, "PUT", srv.URL+AgentPathPeers, testToken, "not an object"); code != http.StatusBadRequest {
		t.Errorf("garbage body: %d", code)
	}
	big := strings.Repeat("A", 10<<10)
	if code, _ := call(t, "PUT", srv.URL+AgentPathPeers, testToken, AddPeerRequest{PublicKey: big, AllowedIP: "10.0.0.5"}); code != http.StatusBadRequest {
		t.Errorf("oversized body: %d", code)
	}

	wg.failAdd, wg.failRem, wg.failLst = true, true, true
	for name, c := range map[string]struct {
		method, path string
		body         any
		want         int
	}{
		"add fails":    {"PUT", AgentPathPeers, AddPeerRequest{PublicKey: key(t), AllowedIP: "10.0.0.5"}, http.StatusBadGateway},
		"remove fails": {"POST", AgentPathRemove, RemovePeerRequest{PublicKey: key(t)}, http.StatusBadGateway},
		"list fails":   {"GET", AgentPathPeers, nil, http.StatusBadGateway},
		"health fails": {"GET", AgentPathHealth, nil, http.StatusServiceUnavailable},
	} {
		code, body := call(t, c.method, srv.URL+c.path, testToken, c.body)
		if code != c.want {
			t.Errorf("%s: %d, want %d", name, code, c.want)
		}
		if strings.Contains(body, "wg add failed") || strings.Contains(body, "wg remove failed") || strings.Contains(body, "wg list failed") {
			t.Errorf("%s: internal error text leaked to the caller: %s", name, body)
		}
	}
	// wrong method
	if code, _ := call(t, "DELETE", srv.URL+AgentPathPeers, testToken, nil); code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE /peers: %d", code)
	}
}
