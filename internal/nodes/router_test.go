package nodes

import (
	"strings"
	"testing"
)

func TestTokenEnvName(t *testing.T) {
	for in, want := range map[string]string{
		"US-01":     "NODE_TOKEN_US_01",
		"sg_main":   "NODE_TOKEN_SG_MAIN",
		"  jp 02 ":  "NODE_TOKEN_JP_02",
		"EU--West!": "NODE_TOKEN_EU_WEST",
	} {
		if got := TokenEnvName(in); got != want {
			t.Errorf("TokenEnvName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRouterPicksTheController(t *testing.T) {
	local := newFakeWG()
	r := NewRouter(nil, local, false)
	secrets := map[string]string{"RMT-1": testToken}
	r.tokenFor = func(code string) string { return secrets[code] }

	// control_url empty: this host
	ctl, err := r.ForServer(Server{Code: "LOC-1"})
	if err != nil || ctl != PeerController(local) {
		t.Fatalf("local server: %v, %v", ctl, err)
	}

	remote := Server{Code: "RMT-1", ControlURL: "https://node.example:8443"}
	c1, err := r.ForServer(remote)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c1.(*RemoteClient); !ok {
		t.Fatalf("remote server got %T", c1)
	}
	if c2, _ := r.ForServer(remote); c2 != c1 {
		t.Error("the client for a server must be cached")
	}

	// no secret configured: an error that names the variable but never a value
	_, err = r.ForServer(Server{Code: "NO-TOKEN", ControlURL: "https://x.example"})
	if err == nil || !strings.Contains(err.Error(), "NODE_TOKEN_NO_TOKEN") {
		t.Fatalf("missing token error = %v", err)
	}

	// http:// control_url is refused in normal mode
	secrets["HTTP-1"] = testToken
	if _, err := r.ForServer(Server{Code: "HTTP-1", ControlURL: "http://x.example"}); err == nil {
		t.Error("http:// control_url must be refused")
	}
	r.allowInsecure = true
	if _, err := r.ForServer(Server{Code: "HTTP-1", ControlURL: "http://x.example"}); err != nil {
		t.Errorf("http:// with insecure mode: %v", err)
	}

	// a rotated secret gets a fresh client
	secrets["RMT-1"] = testToken + "-rotated"
	if c3, _ := r.ForServer(remote); c3 == c1 {
		t.Error("a new token must not reuse the old client")
	}
}
