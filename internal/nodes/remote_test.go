package nodes

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRemoteClientTalksToTheAgent(t *testing.T) {
	wg := newFakeWG()
	srv := newAgentServer(t, wg)
	c, err := NewRemoteClient(srv.URL, testToken, true)
	if err != nil {
		t.Fatal(err)
	}
	pub := key(t)
	if err := c.AddPeer(pub, key(t), "10.0.0.9"); err != nil {
		t.Fatal(err)
	}
	if !wg.has(pub) {
		t.Fatal("peer was not added on the node")
	}
	keys, err := c.ListPeerKeys()
	if err != nil || len(keys) != 1 || keys[0] != pub {
		t.Fatalf("ListPeerKeys = %v, %v", keys, err)
	}
	if err := c.RemovePeer(pub); err != nil || wg.has(pub) {
		t.Fatalf("RemovePeer: %v (still present=%v)", err, wg.has(pub))
	}
}

func TestRemoteClientErrors(t *testing.T) {
	wg := newFakeWG()
	srv := newAgentServer(t, wg)

	// wrong token: an error, and the error must not contain the secret
	wrong := "wrong-token-value-that-must-never-be-echoed"
	c, _ := NewRemoteClient(srv.URL, wrong, true)
	err := c.AddPeer(key(t), key(t), "10.0.0.9")
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected a 401 error, got %v", err)
	}
	if strings.Contains(err.Error(), wrong) {
		t.Fatalf("error leaks the token: %v", err)
	}

	// the node says no
	wg.failAdd = true
	good, _ := NewRemoteClient(srv.URL, testToken, true)
	if err := good.AddPeer(key(t), key(t), "10.0.0.9"); err == nil {
		t.Fatal("a failing node must produce an error")
	}

	// unreachable node
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	c2, _ := NewRemoteClient(url, testToken, true)
	if _, err := c2.ListPeerKeys(); err == nil {
		t.Fatal("an unreachable node must produce an error")
	}
}

func TestRemoteClientValidation(t *testing.T) {
	if _, err := NewRemoteClient("http://node.example", testToken, false); err == nil {
		t.Error("http:// must be refused unless insecure mode is on (the token would travel in clear)")
	}
	if _, err := NewRemoteClient("http://node.example", testToken, true); err != nil {
		t.Errorf("http:// with insecure mode: %v", err)
	}
	if _, err := NewRemoteClient("https://node.example/", testToken, false); err != nil {
		t.Errorf("https:// refused: %v", err)
	}
	if _, err := NewRemoteClient("https://node.example", "", false); err == nil {
		t.Error("an empty token must be refused")
	}
	for _, bad := range []string{"", "not a url", "ftp://node.example", "https://"} {
		if _, err := NewRemoteClient(bad, testToken, true); err == nil {
			t.Errorf("control_url %q accepted", bad)
		}
	}
}

// A redirect could carry the bearer token to another host.
func TestRemoteClientNeverFollowsRedirects(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	c, _ := NewRemoteClient(redirector.URL, testToken, true)
	if _, err := c.ListPeerKeys(); err == nil {
		t.Fatal("a redirect must be treated as an error")
	}
	if leaked.Load() {
		t.Fatal("the bearer token was sent to the redirect target")
	}
}
