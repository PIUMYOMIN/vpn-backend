package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/piumyomin/vpn-backend/internal/auth"
)

// Deleting an account cascade-deletes its peer rows, so by the time the peers are removed from
// WireGuard the database can no longer say which server they were on. DeleteAccount therefore
// collects (public key, server) first and asks the router to remove each one on ITS node.
func TestDeleteAccountRemovesPeersFromRemoteNodesToo(t *testing.T) {
	r := newNodeRig(t)
	localID := r.localServer("Alpha", srvOpt{})
	remoteID := r.remoteServer("Bravo", srvOpt{})

	const password = "Passw0rdOK"
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	var uid string
	if err := r.pool.QueryRow(context.Background(), `INSERT INTO users (email, password_hash, email_verified) VALUES ('srvtest-del@example.com',$1,TRUE) RETURNING id::text`, hash).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	tok, _, _ := r.jwt.GenerateAccessToken(uid, "user")
	if _, err := r.pool.Exec(context.Background(), `INSERT INTO entitlements (user_id, granted_by, expires_at) VALUES ($1,'manual',NOW()+interval '1 hour')`, uid); err != nil {
		t.Fatal(err)
	}

	// one peer on each node, created through the real connect path
	if res := r.connect(localID, "", tok); res.status != 200 {
		t.Fatalf("setup local: %d %v", res.status, res.body)
	}
	if res := r.connect(remoteID, "", tok); res.status != 200 {
		t.Fatalf("setup remote: %d %v", res.status, res.body)
	}
	if r.local.count() != 1 || r.remote.count() != 1 {
		t.Fatalf("setup: local=%d remote=%d", r.local.count(), r.remote.count())
	}

	h := NewAuthHandler(r.pool, r.jwt, nil, r.router)
	chain := auth.IdentityMiddleware(r.jwt, r.pool)(auth.RequireUser(http.HandlerFunc(h.DeleteAccount)))
	req := httptest.NewRequest(http.MethodDelete, "/auth/account", strings.NewReader(`{"password":"`+password+`"}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	chain.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}

	if r.local.count() != 0 {
		t.Errorf("the local peer survived the account (%d)", r.local.count())
	}
	if r.remote.count() != 0 {
		t.Errorf("the REMOTE peer survived the account deletion: a deleted user would keep a working tunnel (%d)", r.remote.count())
	}
}
