package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/piumyomin/vpn-backend/internal/auth"
)

type recordingWG struct{ removed []string }

func (r *recordingWG) RemovePeer(pub string) error { r.removed = append(r.removed, pub); return nil }

// Integration test (needs a migrated Postgres, see jobs/wg_sync_integration_test.go).
// Deleting an account must also remove the user's peers from the LIVE
// WireGuard interface, not just cascade-delete the DB rows.
func TestDeleteAccountRemovesPeersFromWireGuard(t *testing.T) {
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

	const email = "delete-test@example.com"
	const password = "Passw0rdOK"
	_, _ = pool.Exec(ctx, `DELETE FROM users WHERE email = $1`, email)

	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	var userID string
	if err := pool.QueryRow(ctx,
		`INSERT INTO users (email, password_hash, email_verified) VALUES ($1,$2,TRUE) RETURNING id`,
		email, hash).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	for i, pub := range []string{"delPubA", "delPubB"} {
		if _, err := pool.Exec(ctx, `
			INSERT INTO vpn_peers (user_id, public_key, preshared_key, allowed_ip, client_private_key)
			VALUES ($1,$2,'psk',$3,'priv')`, userID, pub, "10.9.9."+string(rune('1'+i))); err != nil {
			t.Fatal(err)
		}
	}

	jwtSvc := auth.NewJWTService(strings.Repeat("s", 40), time.Minute, time.Hour, pool)
	token, _, err := jwtSvc.GenerateAccessToken(userID, "user")
	if err != nil {
		t.Fatal(err)
	}

	wg := &recordingWG{}
	h := NewAuthHandler(pool, jwtSvc, nil, wg)
	srv := auth.IdentityMiddleware(jwtSvc, pool)(
		auth.RequireUser(http.HandlerFunc(h.DeleteAccount)))

	do := func(pw string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodDelete, "/auth/account",
			strings.NewReader(`{"password":"`+pw+`"}`))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// wrong password: nothing happens
	if rec := do("WrongPass1"); rec.Code != http.StatusForbidden {
		t.Fatalf("wrong password: status %d", rec.Code)
	}
	if len(wg.removed) != 0 {
		t.Fatalf("peers removed on failed delete: %v", wg.removed)
	}

	// correct password: user gone and both peers removed from wg
	if rec := do(password); rec.Code != http.StatusOK {
		t.Fatalf("delete: status %d body %s", rec.Code, rec.Body.String())
	}
	if len(wg.removed) != 2 {
		t.Fatalf("RemovePeer calls = %v, want delPubA + delPubB", wg.removed)
	}
	var n int
	_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE id = $1`, userID).Scan(&n)
	if n != 0 {
		t.Fatal("user row still exists")
	}
}
