package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/piumyomin/vpn-backend/internal/auth"
	"github.com/piumyomin/vpn-backend/internal/nodes"
)

// ServerHandler implements the VPN server API (/api/v1/servers, /api/v1/vpn/connect, ...).
// The registry (vpn_servers) says which servers exist; connecting creates a WireGuard peer on
// the chosen server and returns that server's own public key and endpoint.
type ServerHandler struct {
	store  *nodes.Store
	router *nodes.Router
	vpn    *VPNHandler
}

func NewServerHandler(store *nodes.Store, router *nodes.Router, vpn *VPNHandler) *ServerHandler {
	return &ServerHandler{store: store, router: router, vpn: vpn}
}

// serverResponse is what clients see. The WireGuard endpoint and key are only handed out by
// connect, after entitlement and capacity checks.
type serverResponse struct {
	ID                 string  `json:"id"`
	Name               string  `json:"name"`
	ServerCode         string  `json:"server_code"`
	Country            string  `json:"country"`
	CountryCode        string  `json:"country_code"`
	City               *string `json:"city"`
	Status             string  `json:"status"`
	IsActive           bool    `json:"is_active"`
	IsPremium          bool    `json:"is_premium"`
	CurrentConnections int     `json:"current_connections"`
	MaxConnections     int     `json:"max_connections"`
	LatencyMS          *int    `json:"latency_ms"`
}

func toResponse(s nodes.Server) serverResponse {
	return serverResponse{
		ID: s.ID, Name: s.Name, ServerCode: s.Code, Country: s.Country, CountryCode: s.CountryCode,
		City: s.City, Status: s.Status, IsActive: s.IsActive, IsPremium: s.IsPremium,
		CurrentConnections: s.CurrentConnections, MaxConnections: s.MaxConnections, LatencyMS: s.LatencyMS,
	}
}

// GET /api/v1/servers
func (h *ServerHandler) List(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	servers, err := h.store.List(ctx, true)
	if err != nil {
		log.Printf("servers: list: %v", err)
		respondError(w, http.StatusInternalServerError, "db_error")
		return
	}
	out := make([]serverResponse, 0, len(servers))
	for _, s := range servers {
		out = append(out, toResponse(s))
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{"servers": out})
}

// lookup returns a listed server or writes 404.
func (h *ServerHandler) lookup(ctx context.Context, w http.ResponseWriter, id string) *nodes.Server {
	srv, err := h.store.Get(ctx, id)
	if err != nil {
		log.Printf("servers: get: %v", err)
		respondError(w, http.StatusInternalServerError, "db_error")
		return nil
	}
	if srv == nil || !srv.IsActive {
		respondError(w, http.StatusNotFound, "server_not_found")
		return nil
	}
	return srv
}

// GET /api/v1/servers/{id}
func (h *ServerHandler) Get(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	srv := h.lookup(ctx, w, r.PathValue("id"))
	if srv == nil {
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{"server": toResponse(*srv)})
}

// GET /api/v1/servers/{id}/health: the last recorded health check (the monitoring job writes it).
func (h *ServerHandler) Health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	srv := h.lookup(ctx, w, r.PathValue("id"))
	if srv == nil {
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"id":                  srv.ID,
		"status":              srv.Status,
		"available":           srv.Connectable() && srv.CurrentConnections < srv.MaxConnections,
		"current_connections": srv.CurrentConnections,
		"max_connections":     srv.MaxConnections,
		"last_health_check":   srv.LastHealthCheck,
	})
}

type connectRequest struct {
	ServerID string `json:"server_id"`
}

// POST /api/v1/vpn/connect {"server_id": "..."}
//
//	404 server_not_found   unknown, malformed or switched-off server
//	403 no_entitlement     the owner has no VPN time (same rule as /api/vpn/config)
//	403 premium_required   premium server, guest owner
//	503 server_unavailable offline / maintenance / node unreachable
//	503 server_full        max_connections reached
func (h *ServerHandler) Connect(w http.ResponseWriter, r *http.Request) {
	ident := auth.GetIdentity(r)
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var req connectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid_body")
		return
	}
	if req.ServerID == "" {
		respondError(w, http.StatusBadRequest, "missing_fields")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	srv := h.lookup(ctx, w, req.ServerID)
	if srv == nil {
		return
	}

	hasEnt, err := h.vpn.hasEntitlement(ctx, ident)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "db_error")
		return
	}
	if !hasEnt {
		respondError(w, http.StatusForbidden, "no_entitlement")
		return
	}
	if srv.IsPremium && !ident.IsUser() {
		respondError(w, http.StatusForbidden, "premium_required")
		return
	}
	if !srv.Connectable() {
		respondError(w, http.StatusServiceUnavailable, "server_unavailable")
		return
	}

	ctl, err := h.router.ForServer(*srv)
	if err != nil {
		log.Printf("servers: no controller for %s: %v", srv.Code, err)
		respondError(w, http.StatusServiceUnavailable, "server_unavailable")
		return
	}

	target := peerTarget{
		ServerID:    &srv.ID,
		AdoptLegacy: srv.IsLocal() && srv.WGPublicKey == h.vpn.cfg.ServerPublicKey,
		Ctl:         ctl,
		MaxPeers:    srv.MaxConnections,
	}
	peer, err := h.vpn.getOrCreatePeerOn(ctx, ident, target)
	switch {
	case errors.Is(err, errServerFull):
		respondError(w, http.StatusServiceUnavailable, "server_full")
		return
	case errors.Is(err, errNodeUnavailable):
		log.Printf("servers: %s unreachable: %v", srv.Code, err)
		respondError(w, http.StatusServiceUnavailable, "server_unavailable")
		return
	case err != nil:
		log.Printf("servers: connect %s failed: %v", srv.Code, err)
		respondError(w, http.StatusInternalServerError, "peer_error")
		return
	}
	h.store.SetConnections(ctx, *srv)

	cfg := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/32
DNS = %s

[Peer]
PublicKey = %s
PresharedKey = %s
Endpoint = %s
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`, peer.ClientPrivateKey, peer.AllowedIP, h.vpn.cfg.DNS, srv.WGPublicKey, peer.PresharedKey, srv.WGEndpoint)

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"config":     cfg,
		"allowed_ip": peer.AllowedIP,
		"endpoint":   srv.WGEndpoint,
	})
}

// POST /api/v1/vpn/disconnect {"server_id": "..."} (body optional: without it every peer of
// the caller is revoked). Only the caller's own peers are ever touched.
func (h *ServerHandler) Disconnect(w http.ResponseWriter, r *http.Request) {
	ident := auth.GetIdentity(r)
	var req connectRequest
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	_ = json.NewDecoder(r.Body).Decode(&req) // empty body is fine

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	var serverFilter *string
	if req.ServerID != "" {
		if !nodes.IsUUID(req.ServerID) {
			respondError(w, http.StatusNotFound, "server_not_found")
			return
		}
		serverFilter = &req.ServerID
	}

	type peer struct {
		id, pub  string
		serverID *string
	}
	var peers []peer
	var q string
	var arg any
	if ident.IsUser() {
		q, arg = `SELECT id, public_key, server_id::text FROM vpn_peers
                  WHERE user_id = $1 AND is_active = TRUE AND ($2::uuid IS NULL OR server_id = $2::uuid)`, ident.UserID
	} else {
		q, arg = `SELECT p.id, p.public_key, p.server_id::text FROM vpn_peers p
                  JOIN anonymous_installs a ON a.id = p.install_id
                  WHERE a.install_id = $1 AND p.is_active = TRUE AND ($2::uuid IS NULL OR p.server_id = $2::uuid)`, ident.InstallID
	}
	rows, err := h.vpn.db.Query(ctx, q, arg, serverFilter)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "db_error")
		return
	}
	for rows.Next() {
		var p peer
		if err := rows.Scan(&p.id, &p.pub, &p.serverID); err != nil {
			rows.Close()
			respondError(w, http.StatusInternalServerError, "db_error")
			return
		}
		peers = append(peers, p)
	}
	rows.Close()

	revoked, failed := 0, 0
	touched := map[string]bool{}
	for _, p := range peers {
		// Only mark the peer inactive once the node confirmed: if it is unreachable the expiry
		// job keeps retrying and the row still shows the truth.
		if err := h.vpn.removePeer(p.serverID, p.pub); err != nil {
			log.Printf("servers: disconnect: remove peer: %v", err)
			failed++
			continue
		}
		if _, err := h.vpn.db.Exec(ctx, `UPDATE vpn_peers SET is_active = FALSE WHERE id = $1`, p.id); err != nil {
			failed++
			continue
		}
		revoked++
		if p.serverID != nil {
			touched[*p.serverID] = true
		}
	}
	for id := range touched {
		if srv, err := h.store.Get(ctx, id); err == nil && srv != nil {
			h.store.SetConnections(ctx, *srv)
		}
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{"status": "disconnected", "revoked": revoked, "failed": failed})
}
