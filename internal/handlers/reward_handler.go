package handlers

import (
	"context"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/piumyomin/vpn-backend/internal/services"
)

// SSVVerifier validates AdMob Server-Side Verification signatures.
type SSVVerifier interface {
	Verify(rawQuery string, query url.Values) error
}

const (
	// A signed callback is replayable until its transaction_id row is cleaned up
	// (entitlements cascade-delete with stale installs / deleted users), so old
	// callbacks are refused. Generous: Google may deliver late or retry.
	ssvMaxAge = 48 * time.Hour
	// Tolerated clock skew for callbacks that appear to be from the future.
	ssvMaxFuture = 10 * time.Minute
)

type RewardHandler struct {
	db  *pgxpool.Pool
	ssv SSVVerifier
	// allowedAdUnits holds normalised (numeric) AdMob ad unit IDs.
	allowedAdUnits map[string]struct{}
}

// NewRewardHandler: adUnits are the rewarded ad unit IDs of THIS app
// (ADMOB_REWARDED_AD_UNIT_ID). A valid Google signature proves the callback came
// from Google, not that it belongs to your ad unit; without this allow-list any
// AdMob publisher could point their own unit's SSV URL at this server.
func NewRewardHandler(db *pgxpool.Pool, ssv SSVVerifier, adUnits []string) *RewardHandler {
	allowed := make(map[string]struct{}, len(adUnits))
	for _, u := range adUnits {
		if id := normalizeAdUnit(u); id != "" {
			allowed[id] = struct{}{}
		}
	}
	if len(allowed) == 0 && !services.SSVDevSkipEnabled() {
		log.Printf("WARNING: ADMOB_REWARDED_AD_UNIT_ID is not set - every rewarded-ad callback will be REJECTED")
	}
	return &RewardHandler{db: db, ssv: ssv, allowedAdUnits: allowed}
}

// normalizeAdUnit reduces "ca-app-pub-123/456" and "456" to "456" (what AdMob sends as ad_unit).
func normalizeAdUnit(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	return s
}

// parseSSVTimestamp accepts seconds, milliseconds or microseconds since the epoch
// (Google's docs describe milliseconds but their sample value has microsecond
// magnitude, so be tolerant rather than reject real callbacks).
func parseSSVTimestamp(raw string) (time.Time, bool) {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v <= 0 {
		return time.Time{}, false
	}
	switch {
	case v >= 1e14: // microseconds
		return time.UnixMicro(v), true
	case v >= 1e11: // milliseconds
		return time.UnixMilli(v), true
	default: // seconds
		return time.Unix(v, 0), true
	}
}

// callbackRejection returns "" when the (already signature-verified) callback is
// for one of our ad units and fresh, otherwise a short reason for the log.
func (h *RewardHandler) callbackRejection(query url.Values, now time.Time) string {
	if services.SSVDevSkipEnabled() {
		return "" // local development: no real signed callbacks
	}
	if _, ok := h.allowedAdUnits[normalizeAdUnit(query.Get("ad_unit"))]; !ok {
		return "ad_unit_not_allowed"
	}
	ts, ok := parseSSVTimestamp(query.Get("timestamp"))
	if !ok {
		return "missing_or_invalid_timestamp"
	}
	if age := now.Sub(ts); age > ssvMaxAge || age < -ssvMaxFuture {
		return "stale_or_future_timestamp"
	}
	return ""
}

// ownerKind is the safe-to-log part of custom_data ("user" / "install" / "none").
func ownerKind(customData string) string {
	if i := strings.Index(customData, ":"); i > 0 {
		return customData[:i]
	}
	return "none"
}

// SSVCallback is AdMob → backend (GET or POST with query params).
// Owner is in custom_data: "user:<uuid>" or "install:<uuid>".
// Remaining time stacks: active grant + reward hours (e.g. 12h24m + 24h → 36h24m).
func ssvOK(w http.ResponseWriter) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("OK"))
}

func (h *RewardHandler) SSVCallback(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()

	transactionID := strings.TrimSpace(query.Get("transaction_id"))
	customData, _ := url.QueryUnescape(strings.TrimSpace(query.Get("custom_data")))

	// Never log the raw query: it contains the signature (replayable) and the owner's UUID.
	log.Printf("SSV callback tx=%s ad_unit=%s owner=%s", transactionID, query.Get("ad_unit"), ownerKind(customData))

	// AdMob console "Verify URL" often sends signature/transaction_id
	// without custom_data. Always 200 so Google marks the URL as valid.
	// A real rewarded-ad callback includes custom_data (install:… or user:…).
	if transactionID == "" || query.Get("signature") == "" || customData == "" {
		log.Printf("SSV ping (no grant) — missing transaction, signature, or custom_data")
		ssvOK(w)
		return
	}

	if err := h.ssv.Verify(r.URL.RawQuery, query); err != nil {
		log.Printf("SSV verification failed (no grant): %v", err)
		ssvOK(w)
		return
	}

	if services.SSVDevSkipEnabled() {
		log.Printf("WARNING: SSV_DEV_SKIP active - accepting UNVERIFIED callback tx=%s", transactionID)
	}

	// Signature is valid => it came from Google. Now make sure it is OUR ad unit
	// and not a stale/replayed callback. 200 so Google does not keep retrying.
	if reason := h.callbackRejection(query, time.Now()); reason != "" {
		log.Printf("SSV rejected (no grant): %s tx=%s ad_unit=%s", reason, transactionID, query.Get("ad_unit"))
		ssvOK(w)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	expiresAt, err := h.grantStacked(ctx, transactionID, customData)
	if err != nil {
		if err == errAlreadyProcessed {
			respondJSON(w, http.StatusOK, map[string]string{"status": "already_processed"})
			return
		}
		if err == errInvalidCustomData {
			log.Printf("SSV invalid custom_data (owner=%s) tx=%s", ownerKind(customData), transactionID)
			ssvOK(w)
			return
		}
		log.Printf("SSV grant error: %v", err)
		respondError(w, http.StatusInternalServerError, "grant_error")
		return
	}

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"status":            "granted",
		"expires_at":        expiresAt,
		"remaining_seconds": int(time.Until(expiresAt).Seconds()),
	})
}

var (
	errAlreadyProcessed  = errSentinel("already_processed")
	errInvalidCustomData = errSentinel("invalid_custom_data")
)

type errSentinel string

func (e errSentinel) Error() string { return string(e) }

func (h *RewardHandler) grantStacked(ctx context.Context, transactionID, customData string) (time.Time, error) {
	tx, err := h.db.Begin(ctx)
	if err != nil {
		return time.Time{}, err
	}
	defer tx.Rollback(ctx)

	var exists bool
	if err := tx.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM entitlements WHERE ad_transaction_id = $1)`,
		transactionID,
	).Scan(&exists); err != nil {
		return time.Time{}, err
	}
	if exists {
		return time.Time{}, errAlreadyProcessed
	}

	var rewardHours int
	if err := tx.QueryRow(ctx,
		`SELECT reward_hours FROM ad_config WHERE id = 1`,
	).Scan(&rewardHours); err != nil {
		rewardHours = 24
	}
	if rewardHours <= 0 {
		rewardHours = 24
	}
	addDuration := time.Duration(rewardHours) * time.Hour
	now := time.Now()

	var expiresAt time.Time
	switch {
	case strings.HasPrefix(customData, "user:"):
		userID := strings.TrimSpace(strings.TrimPrefix(customData, "user:"))
		if userID == "" {
			return time.Time{}, errInvalidCustomData
		}
		_, _ = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "user:"+userID)

		var current *time.Time
		_ = tx.QueryRow(ctx,
			`SELECT MAX(expires_at) FROM entitlements WHERE user_id = $1::uuid`,
			userID,
		).Scan(&current)
		expiresAt = stackedExpiry(now, current, addDuration)

		_, err = tx.Exec(ctx, `
			INSERT INTO entitlements
				(user_id, granted_by, ad_transaction_id, expires_at, duration_hours)
			VALUES ($1::uuid, 'rewarded_ad', $2, $3, $4)
		`, userID, transactionID, expiresAt, rewardHours)

	case strings.HasPrefix(customData, "install:"):
		installID := strings.TrimSpace(strings.TrimPrefix(customData, "install:"))
		if installID == "" {
			return time.Time{}, errInvalidCustomData
		}
		_, _ = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "install:"+installID)

		var installUUID string
		if err := tx.QueryRow(ctx, `
			INSERT INTO anonymous_installs (install_id, last_seen_at)
			VALUES ($1, NOW())
			ON CONFLICT (install_id) DO UPDATE SET last_seen_at = NOW()
			RETURNING id
		`, installID).Scan(&installUUID); err != nil {
			return time.Time{}, err
		}

		var current *time.Time
		_ = tx.QueryRow(ctx,
			`SELECT MAX(expires_at) FROM entitlements WHERE install_id = $1`,
			installUUID,
		).Scan(&current)
		expiresAt = stackedExpiry(now, current, addDuration)

		_, err = tx.Exec(ctx, `
			INSERT INTO entitlements
				(install_id, granted_by, ad_transaction_id, expires_at, duration_hours)
			VALUES ($1, 'rewarded_ad', $2, $3, $4)
		`, installUUID, transactionID, expiresAt, rewardHours)

	default:
		return time.Time{}, errInvalidCustomData
	}

	if err != nil {
		if isUniqueViolation(err) {
			return time.Time{}, errAlreadyProcessed
		}
		return time.Time{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return time.Time{}, err
	}
	return expiresAt, nil
}

func stackedExpiry(now time.Time, current *time.Time, add time.Duration) time.Time {
	if current != nil && current.After(now) {
		return current.Add(add)
	}
	return now.Add(add)
}
