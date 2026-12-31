package handlers

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/piumyomin/vpn-backend/internal/auth"
	"github.com/piumyomin/vpn-backend/internal/nodes"
)

// WireGuardService wraps wg operations.
// Implementation: internal/services/wireguard_service.go
type WireGuardService interface {
	GenerateKeyPair() (privateKey, publicKey string, err error)
	GeneratePresharedKey() (string, error)
	AddPeer(publicKey, presharedKey, allowedIP string) error
	RemovePeer(publicKey string) error
	ListPeerKeys() ([]string, error)
}

// VPNConfig holds server-side WireGuard parameters.
type VPNConfig struct {
	ServerPublicKey string
	Endpoint        string
	Port            int
	DNS             string
	Subnet          string // e.g. "10.0.0"
}

type VPNHandler struct {
	db     *pgxpool.Pool
	wgSvc  WireGuardService
	cfg    VPNConfig
	maxPer int // max peers per owner (device limit)

	// Server registry (optional: nil = the original single-server behaviour).
	store  *nodes.Store
	router *nodes.Router
}

// WithNodes enables the multi-server registry: peers are created on, and removed from, the
// server they belong to (local wgctrl or a remote node agent).
func (h *VPNHandler) WithNodes(store *nodes.Store, router *nodes.Router) *VPNHandler {
	h.store, h.router = store, router
	return h
}

var (
	errServerFull      = errors.New("server is full")
	errNodeUnavailable = errors.New("vpn node unavailable")
)

// peerTarget says which server a peer belongs to and how to reach its WireGuard interface.
type peerTarget struct {
	ServerID    *string              // nil = legacy peer (server_id IS NULL)
	AdoptLegacy bool                 // the local server also owns legacy peers (server_id IS NULL)
	Ctl         nodes.PeerController // where AddPeer/RemovePeer must be sent
	MaxPeers    int                  // 0 = unlimited
}

func NewVPNHandler(db *pgxpool.Pool, wgSvc WireGuardService, cfg VPNConfig) *VPNHandler {
	if cfg.Subnet == "" {
		cfg.Subnet = "10.0.0"
	}
	return &VPNHandler{db: db, wgSvc: wgSvc, cfg: cfg, maxPer: 2}
}

type peerRow struct {
	ID               string
	PublicKey        string
	PresharedKey     string
	AllowedIP        string
	ClientPrivateKey string
	ServerID         *string
}

// GET /api/vpn/config
// Entitlement ရှိမှ WireGuard client config ပေး
func (h *VPNHandler) GetConfig(w http.ResponseWriter, r *http.Request) {
	ident := auth.GetIdentity(r)
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	// 1. Entitlement check
	hasEnt, err := h.hasEntitlement(ctx, ident)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "db_error")
		return
	}
	if !hasEnt {
		respondError(w, http.StatusForbidden, "no_entitlement")
		return
	}

	// 2. Get or create peer
	peer, err := h.getOrCreatePeer(ctx, ident)
	if err != nil {
		log.Printf("vpn: getOrCreatePeer failed: %v", err)
		respondError(w, http.StatusInternalServerError, "peer_error")
		return
	}

	// 3. Build client config
	clientCfg := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/32
DNS = %s

[Peer]
PublicKey = %s
PresharedKey = %s
Endpoint = %s:%d
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`,
		peer.ClientPrivateKey,
		peer.AllowedIP,
		h.cfg.DNS,
		h.cfg.ServerPublicKey,
		peer.PresharedKey,
		h.cfg.Endpoint,
		h.cfg.Port,
	)

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"config":     clientCfg,
		"allowed_ip": peer.AllowedIP,
		"endpoint":   fmt.Sprintf("%s:%d", h.cfg.Endpoint, h.cfg.Port),
	})
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// hasEntitlement: does the owner have VPN time left?
func (h *VPNHandler) hasEntitlement(ctx context.Context, ident auth.Identity) (bool, error) {
	var has bool
	var err error
	if ident.IsUser() {
		err = h.db.QueryRow(ctx, `
      SELECT EXISTS(
        SELECT 1 FROM entitlements
        WHERE user_id = $1 AND expires_at > NOW()
      )
    `, ident.UserID).Scan(&has)
	} else {
		err = h.db.QueryRow(ctx, `
      SELECT EXISTS(
        SELECT 1 FROM entitlements e
        JOIN anonymous_installs a ON a.id = e.install_id
        WHERE a.install_id = $1 AND e.expires_at > NOW()
      )
    `, ident.InstallID).Scan(&has)
	}
	return has, err
}

// legacyTarget is the server used by the original /api/vpn/config endpoint: this host's
// WireGuard. When the registry lists this host, legacy and v1 connections share one peer.
func (h *VPNHandler) legacyTarget(ctx context.Context) peerTarget {
	t := peerTarget{Ctl: h.wgSvc}
	if h.store != nil {
		if id := h.store.LocalServerID(ctx, h.cfg.ServerPublicKey); id != nil {
			t.ServerID, t.AdoptLegacy = id, true
		}
	}
	return t
}

// removePeer revokes a peer on the node that holds it.
func (h *VPNHandler) removePeer(serverID *string, publicKey string) error {
	if h.router != nil {
		return h.router.RemovePeerOn(serverID, publicKey)
	}
	return h.wgSvc.RemovePeer(publicKey)
}

func (h *VPNHandler) findActivePeer(ctx context.Context, q rowQuerier, ident auth.Identity) (*peerRow, error) {
	return h.findActivePeerOn(ctx, q, ident, peerTarget{})
}

// findActivePeerOn returns the owner's active peer on the target server (or nil).
func (h *VPNHandler) findActivePeerOn(ctx context.Context, q rowQuerier, ident auth.Identity, t peerTarget) (*peerRow, error) {
	var (
		peer peerRow
		err  error
	)
	// $2 = server (NULL = legacy peers); $3 = a local server also owns legacy peers
	if ident.IsUser() {
		err = q.QueryRow(ctx, `
      SELECT id, public_key, COALESCE(preshared_key, ''), allowed_ip,
             COALESCE(client_private_key, ''), server_id::text
      FROM vpn_peers
      WHERE user_id = $1 AND is_active = TRUE
        AND (server_id IS NOT DISTINCT FROM $2::uuid OR ($3 AND server_id IS NULL))
      ORDER BY created_at ASC LIMIT 1
    `, ident.UserID, t.ServerID, t.AdoptLegacy).Scan(&peer.ID, &peer.PublicKey, &peer.PresharedKey, &peer.AllowedIP, &peer.ClientPrivateKey, &peer.ServerID)
	} else {
		err = q.QueryRow(ctx, `
      SELECT p.id, p.public_key, COALESCE(p.preshared_key, ''), p.allowed_ip,
             COALESCE(p.client_private_key, ''), p.server_id::text
      FROM vpn_peers p
      JOIN anonymous_installs a ON a.id = p.install_id
      WHERE a.install_id = $1 AND p.is_active = TRUE
        AND (p.server_id IS NOT DISTINCT FROM $2::uuid OR ($3 AND p.server_id IS NULL))
      ORDER BY p.created_at ASC LIMIT 1
    `, ident.InstallID, t.ServerID, t.AdoptLegacy).Scan(&peer.ID, &peer.PublicKey, &peer.PresharedKey, &peer.AllowedIP, &peer.ClientPrivateKey, &peer.ServerID)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if peer.ClientPrivateKey == "" {
		return nil, nil
	}
	// Lazy backfill: a legacy peer adopted by a registry server gets its server_id.
	if peer.ServerID == nil && t.ServerID != nil {
		if _, err := h.db.Exec(ctx, `UPDATE vpn_peers SET server_id = $1 WHERE id = $2 AND server_id IS NULL`, *t.ServerID, peer.ID); err == nil {
			peer.ServerID = t.ServerID
		}
	}
	return &peer, nil
}

// getOrCreatePeer returns an active peer on this host's WireGuard, creating one if needed
// (the original single-server behaviour behind /api/vpn/config).
func (h *VPNHandler) getOrCreatePeer(ctx context.Context, ident auth.Identity) (*peerRow, error) {
	return h.getOrCreatePeerOn(ctx, ident, h.legacyTarget(ctx))
}

// getOrCreatePeerOn returns the owner's active peer on the target server, creating one if needed.
// Creation is serialised by an advisory lock, so IP allocation and the capacity check are exact.
func (h *VPNHandler) getOrCreatePeerOn(ctx context.Context, ident auth.Identity, t peerTarget) (*peerRow, error) {
	if p, err := h.findActivePeerOn(ctx, h.db, ident, t); err != nil {
		return nil, err
	} else if p != nil {
		return p, nil
	}

	// Enforce device/peer limit (oldest get removed)
	if err := h.enforcePeerLimit(ctx, ident); err != nil {
		return nil, err
	}

	// Generate keys (pure crypto: the same for a local or a remote node)
	priv, pub, err := h.wgSvc.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	psk, err := h.wgSvc.GeneratePresharedKey()
	if err != nil {
		return nil, err
	}

	tx, err := h.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('vpn_peers:ip_alloc'))`); err != nil {
		return nil, err
	}
	if p, err := h.findActivePeerOn(ctx, tx, ident, t); err != nil {
		return nil, err
	} else if p != nil {
		return p, nil
	}

	// Capacity of the chosen server, counted under the lock.
	if t.ServerID != nil && t.MaxPeers > 0 {
		var n int
		if err := tx.QueryRow(ctx, `
      SELECT COUNT(*) FROM vpn_peers
      WHERE is_active = TRUE AND (server_id = $1 OR ($2 AND server_id IS NULL))
    `, *t.ServerID, t.AdoptLegacy).Scan(&n); err != nil {
			return nil, err
		}
		if n >= t.MaxPeers {
			return nil, errServerFull
		}
	}

	nextIP, err := h.nextAvailableIP(ctx, tx)
	if err != nil {
		return nil, err
	}

	// Add on the WireGuard server (local interface or remote node agent)
	if err := t.Ctl.AddPeer(pub, psk, nextIP); err != nil {
		return nil, fmt.Errorf("%w: %v", errNodeUnavailable, err)
	}

	// Persist
	peer := peerRow{
		PublicKey:        pub,
		PresharedKey:     psk,
		AllowedIP:        nextIP,
		ClientPrivateKey: priv,
		ServerID:         t.ServerID,
	}

	if ident.IsUser() {
		err = tx.QueryRow(ctx, `
      INSERT INTO vpn_peers
        (user_id, public_key, preshared_key, allowed_ip, client_private_key, server_id)
      VALUES ($1, $2, $3, $4, $5, $6::uuid) RETURNING id
    `, ident.UserID, pub, psk, nextIP, priv, t.ServerID).Scan(&peer.ID)
	} else {
		err = tx.QueryRow(ctx, `
      INSERT INTO vpn_peers
        (install_id, public_key, preshared_key, allowed_ip, client_private_key, server_id)
      SELECT a.id, $2, $3, $4, $5, $6::uuid
      FROM anonymous_installs a WHERE a.install_id = $1
      RETURNING id
    `, ident.InstallID, pub, psk, nextIP, priv, t.ServerID).Scan(&peer.ID)
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		// rollback the change on the node
		_ = t.Ctl.RemovePeer(pub)
		return nil, err
	}
	return &peer, nil
}

// enforcePeerLimit removes oldest peers if limit exceeded.
func (h *VPNHandler) enforcePeerLimit(ctx context.Context, ident auth.Identity) error {
	var rows pgx.Rows
	var err error

	if ident.IsUser() {
		rows, err = h.db.Query(ctx, `
      SELECT id, public_key, server_id::text FROM vpn_peers
      WHERE user_id = $1 AND is_active = TRUE
      ORDER BY created_at ASC
    `, ident.UserID)
	} else {
		rows, err = h.db.Query(ctx, `
      SELECT p.id, p.public_key, p.server_id::text FROM vpn_peers p
      JOIN anonymous_installs a ON a.id = p.install_id
      WHERE a.install_id = $1 AND p.is_active = TRUE
      ORDER BY p.created_at ASC
    `, ident.InstallID)
	}
	if err != nil {
		return err
	}
	defer rows.Close()

	type p struct {
		id, pub  string
		serverID *string
	}
	var peers []p
	for rows.Next() {
		var it p
		if err := rows.Scan(&it.id, &it.pub, &it.serverID); err != nil {
			return err
		}
		peers = append(peers, it)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	// remove oldest until count < maxPer
	for len(peers) >= h.maxPer {
		oldest := peers[0]
		peers = peers[1:]
		_ = h.removePeer(oldest.serverID, oldest.pub)
		_, _ = h.db.Exec(ctx, `DELETE FROM vpn_peers WHERE id = $1`, oldest.id)
	}
	return nil
}

// nextAvailableIP scans existing allowed_ip and returns next free 10.0.0.X.
func (h *VPNHandler) nextAvailableIP(ctx context.Context, tx pgx.Tx) (string, error) {
	rows, err := tx.Query(ctx, `SELECT allowed_ip FROM vpn_peers`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	used := map[int]bool{}
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			continue
		}
		var a, b, c, d int
		if _, err := fmt.Sscanf(ip, "%d.%d.%d.%d", &a, &b, &c, &d); err == nil {
			used[d] = true
		}
	}
	for i := 2; i <= 254; i++ { // 10.0.0.1 = server, skip
		if !used[i] {
			return fmt.Sprintf("%s.%d", h.cfg.Subnet, i), nil
		}
	}
	return "", errors.New("no available IP")
}
