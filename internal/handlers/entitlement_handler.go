package handlers

import (
	"context"
	"crypto/rand"
	"errors"
	"math"
	"math/big"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/piumyomin/vpn-backend/internal/auth"
)

// FallbackSettings controls the free "guest session" that TryFallback hands out when the
// client could not get an ad.
type FallbackSettings struct {
	Cooldown time.Duration // minimum time between two attempts of the same install/account
	Percent  int           // 0-100: chance an attempt is granted (100 = always)
	Duration time.Duration // length of the granted session
}

type EntitlementHandler struct {
	db       *pgxpool.Pool
	fallback FallbackSettings
}

func NewEntitlementHandler(db *pgxpool.Pool, fallback FallbackSettings) *EntitlementHandler {
	return &EntitlementHandler{db: db, fallback: fallback}
}

type entitlementResponse struct {
	Active           bool       `json:"active"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	RemainingSeconds int        `json:"remaining_seconds"`
	GrantedBy        string     `json:"granted_by,omitempty"`
}

// GET /api/entitlement
// Guest (X-Install-ID) သို့မဟုတ် User (JWT) နှစ်မျိုးလုံး ရ
func (h *EntitlementHandler) Get(w http.ResponseWriter, r *http.Request) {
	ident := auth.GetIdentity(r)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	var (
		expiresAt time.Time
		grantedBy string
		err       error
	)

	if ident.IsUser() {
		err = h.db.QueryRow(ctx, `
      SELECT expires_at, granted_by
      FROM entitlements
      WHERE user_id = $1 AND expires_at > NOW()
      ORDER BY expires_at DESC LIMIT 1
    `, ident.UserID).Scan(&expiresAt, &grantedBy)
	} else {
		err = h.db.QueryRow(ctx, `
      SELECT e.expires_at, e.granted_by
      FROM entitlements e
      JOIN anonymous_installs a ON a.id = e.install_id
      WHERE a.install_id = $1 AND e.expires_at > NOW()
      ORDER BY e.expires_at DESC LIMIT 1
    `, ident.InstallID).Scan(&expiresAt, &grantedBy)
	}

	if errors.Is(err, pgx.ErrNoRows) {
		respondJSON(w, http.StatusOK, entitlementResponse{
			Active:           false,
			RemainingSeconds: 0,
		})
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "db_error")
		return
	}

	respondJSON(w, http.StatusOK, entitlementResponse{
		Active:           true,
		ExpiresAt:        &expiresAt,
		RemainingSeconds: int(time.Until(expiresAt).Seconds()),
		GrantedBy:        grantedBy,
	})
}

// TryFallback grants a short free "guest session" after a client reports that no AdMob ad is
// available. The client only asks; the server enforces owner identity, cooldown, probability and
// duration, so a modified app cannot choose any of them.
//
//   - Owner already has active time: nothing is granted and no attempt is consumed.
//   - Attempt too soon after the previous one: 429 with retry_after_seconds (+ Retry-After).
//   - Otherwise a session of FallbackSettings.Duration is granted with FallbackSettings.Percent
//     probability, and the attempt is recorded (starting the cooldown).
func (h *EntitlementHandler) TryFallback(w http.ResponseWriter, r *http.Request) {
	ident := auth.GetIdentity(r)
	if !ident.HasIdentity() {
		respondError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	fallbackPercent := int64(h.fallback.Percent)
	// duration_hours is informational (expires_at is what counts), so round a partial hour up.
	fallbackHours := int(math.Ceil(h.fallback.Duration.Hours()))
	if fallbackHours < 1 {
		fallbackHours = 1
	}

	tx, err := h.db.Begin(ctx)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "db_error")
		return
	}
	defer tx.Rollback(ctx)

	var lockKey string
	if ident.IsUser() {
		lockKey = "user:" + ident.UserID
	} else {
		lockKey = "install:" + ident.InstallID
	}

	// Serialize fallback attempts for the same install/account.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, lockKey); err != nil {
		respondError(w, http.StatusInternalServerError, "db_error")
		return
	}

	// Someone who already has active time must not burn (or farm) a guest session.
	if activeUntil, err := h.activeUntil(ctx, tx, ident); err != nil {
		respondError(w, http.StatusInternalServerError, "db_error")
		return
	} else if activeUntil != nil {
		respondJSON(w, http.StatusOK, entitlementResponse{
			Active:           true,
			ExpiresAt:        activeUntil,
			RemainingSeconds: int(time.Until(*activeUntil).Seconds()),
		})
		return
	}

	var attemptedAt time.Time
	var lastAttemptErr error
	if ident.IsUser() {
		lastAttemptErr = tx.QueryRow(ctx, `
          SELECT attempted_at FROM fallback_attempts
          WHERE user_id = $1
          ORDER BY attempted_at DESC LIMIT 1
        `, ident.UserID).Scan(&attemptedAt)
	} else {
		lastAttemptErr = tx.QueryRow(ctx, `
          SELECT f.attempted_at FROM fallback_attempts f
          JOIN anonymous_installs a ON a.id = f.install_id
          WHERE a.install_id = $1
          ORDER BY f.attempted_at DESC LIMIT 1
        `, ident.InstallID).Scan(&attemptedAt)
	}

	if lastAttemptErr == nil && attemptedAt.Add(h.fallback.Cooldown).After(time.Now()) {
		retryAfter := int(math.Ceil(time.Until(attemptedAt.Add(h.fallback.Cooldown)).Seconds()))
		if retryAfter < 1 {
			retryAfter = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		respondJSON(w, http.StatusTooManyRequests, map[string]interface{}{
			"active":              false,
			"error":               "fallback_cooldown",
			"retry_after_seconds": retryAfter,
		})
		return
	}
	if lastAttemptErr != nil && !errors.Is(lastAttemptErr, pgx.ErrNoRows) {
		respondError(w, http.StatusInternalServerError, "db_error")
		return
	}

	// Pick server-side random chance in [0, 100); do not trust Android for this decision.
	n, err := rand.Int(rand.Reader, big.NewInt(100))
	if err != nil {
		respondError(w, http.StatusInternalServerError, "random_error")
		return
	}
	granted := n.Int64() < fallbackPercent

	var expiresAt *time.Time
	if granted {
		expires := time.Now().Add(h.fallback.Duration)
		expiresAt = &expires

		if ident.IsUser() {
			_, err = tx.Exec(ctx, `
              INSERT INTO entitlements
                (user_id, granted_by, duration_hours, expires_at)
              VALUES ($1, 'fallback_free', $2, $3)
            `, ident.UserID, fallbackHours, expires)
		} else {
			_, err = tx.Exec(ctx, `
              INSERT INTO entitlements
                (install_id, granted_by, duration_hours, expires_at)
              SELECT a.id, 'fallback_free', $2, $3
              FROM anonymous_installs a WHERE a.install_id = $1
            `, ident.InstallID, fallbackHours, expires)
		}
		if err != nil {
			respondError(w, http.StatusInternalServerError, "db_error")
			return
		}
	}

	if ident.IsUser() {
		_, err = tx.Exec(ctx, `
          INSERT INTO fallback_attempts (user_id, granted)
          VALUES ($1, $2)
        `, ident.UserID, granted)
	} else {
		_, err = tx.Exec(ctx, `
          INSERT INTO fallback_attempts (install_id, granted)
          SELECT a.id, $2 FROM anonymous_installs a WHERE a.install_id = $1
        `, ident.InstallID, granted)
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "db_error")
		return
	}

	if err := tx.Commit(ctx); err != nil {
		respondError(w, http.StatusInternalServerError, "db_error")
		return
	}

	if !granted {
		respondJSON(w, http.StatusOK, map[string]interface{}{
			"active": false,
			"error":  "fallback_not_selected",
		})
		return
	}

	respondJSON(w, http.StatusOK, entitlementResponse{
		Active:           true,
		ExpiresAt:        expiresAt,
		RemainingSeconds: int(time.Until(*expiresAt).Seconds()),
		GrantedBy:        "fallback_free",
	})
}

// activeUntil returns the latest expiry among the owner's still-valid entitlements, or nil.
func (h *EntitlementHandler) activeUntil(ctx context.Context, tx pgx.Tx, ident auth.Identity) (*time.Time, error) {
	var until *time.Time
	var err error
	if ident.IsUser() {
		err = tx.QueryRow(ctx, `
          SELECT MAX(expires_at) FROM entitlements
          WHERE user_id = $1 AND expires_at > NOW()
        `, ident.UserID).Scan(&until)
	} else {
		err = tx.QueryRow(ctx, `
          SELECT MAX(e.expires_at) FROM entitlements e
          JOIN anonymous_installs a ON a.id = e.install_id
          WHERE a.install_id = $1 AND e.expires_at > NOW()
        `, ident.InstallID).Scan(&until)
	}
	if err != nil {
		return nil, err
	}
	return until, nil
}
