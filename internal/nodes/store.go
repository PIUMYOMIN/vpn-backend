package nodes

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Server is one row of vpn_servers.
type Server struct {
	ID                 string
	Name               string
	Code               string
	Country            string
	CountryCode        string
	City               *string
	PublicIP           string
	WGEndpoint         string // client-facing host:port
	WGPort             int
	WGPublicKey        string
	WGInterface        string
	MaxConnections     int
	CurrentConnections int
	Status             string // online | offline | maintenance
	IsActive           bool
	IsPremium          bool
	LatencyMS          *int
	LastHealthCheck    *time.Time
	ControlURL         string // "" = WireGuard runs on this host
}

func (s Server) IsLocal() bool { return s.ControlURL == "" }

// Connectable: listed, healthy and not in maintenance. Capacity is checked separately, per connect.
func (s Server) Connectable() bool { return s.IsActive && s.Status == "online" }

const serverColumns = `id::text, name, server_code, country, country_code, city, host(public_ip),
	wg_endpoint, wg_port, wg_public_key, wg_interface, max_connections, current_connections,
	status, is_active, is_premium, latency_ms, last_health_check, COALESCE(control_url, '')`

func scanServer(row pgx.Row) (*Server, error) {
	var s Server
	err := row.Scan(&s.ID, &s.Name, &s.Code, &s.Country, &s.CountryCode, &s.City, &s.PublicIP,
		&s.WGEndpoint, &s.WGPort, &s.WGPublicKey, &s.WGInterface, &s.MaxConnections, &s.CurrentConnections,
		&s.Status, &s.IsActive, &s.IsPremium, &s.LatencyMS, &s.LastHealthCheck, &s.ControlURL)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// Store reads and updates the server registry.
type Store struct{ db *pgxpool.Pool }

func NewStore(db *pgxpool.Pool) *Store { return &Store{db: db} }

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// IsUUID reports whether s can be used as a vpn_servers.id (anything else is simply "not found").
func IsUUID(s string) bool { return uuidRE.MatchString(s) }

// List returns servers; onlyActive hides rows an administrator switched off (is_active = false).
func (s *Store) List(ctx context.Context, onlyActive bool) ([]Server, error) {
	q := `SELECT ` + serverColumns + ` FROM vpn_servers`
	if onlyActive {
		q += ` WHERE is_active = TRUE`
	}
	q += ` ORDER BY is_premium, country, name`
	rows, err := s.db.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Server
	for rows.Next() {
		srv, err := scanServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *srv)
	}
	return out, rows.Err()
}

// Get returns (nil, nil) when the id is malformed or unknown.
func (s *Store) Get(ctx context.Context, id string) (*Server, error) {
	if !IsUUID(id) {
		return nil, nil
	}
	srv, err := scanServer(s.db.QueryRow(ctx, `SELECT `+serverColumns+` FROM vpn_servers WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return srv, err
}

// LocalServerID is the registry row describing THIS host's WireGuard (matched by public key),
// or nil when the registry does not list it. The original /api/vpn/config endpoint uses it so
// both endpoints share one peer.
func (s *Store) LocalServerID(ctx context.Context, wgPublicKey string) *string {
	if wgPublicKey == "" {
		return nil
	}
	var id string
	err := s.db.QueryRow(ctx, `
		SELECT id::text FROM vpn_servers
		WHERE (control_url IS NULL OR control_url = '') AND wg_public_key = $1 AND is_active = TRUE
		ORDER BY created_at LIMIT 1`, wgPublicKey).Scan(&id)
	if err != nil {
		return nil
	}
	return &id
}

// ActivePeerCount counts the active peers living on a server (a local server also owns the
// legacy peers created before servers existed, i.e. server_id IS NULL).
func (s *Store) ActivePeerCount(ctx context.Context, srv Server) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `
		SELECT COUNT(*) FROM vpn_peers
		WHERE is_active = TRUE AND (server_id = $1 OR ($2 AND server_id IS NULL))`,
		srv.ID, srv.IsLocal()).Scan(&n)
	return n, err
}

// PeerSpec is what a node needs to accept a peer.
type PeerSpec struct{ PublicKey, PresharedKey, AllowedIP string }

// ActivePeers lists the peers that should exist on the server's WireGuard interface.
func (s *Store) ActivePeers(ctx context.Context, srv Server) ([]PeerSpec, error) {
	rows, err := s.db.Query(ctx, `
		SELECT public_key, COALESCE(preshared_key, ''), allowed_ip FROM vpn_peers
		WHERE is_active = TRUE AND (server_id = $1 OR ($2 AND server_id IS NULL))`,
		srv.ID, srv.IsLocal())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PeerSpec
	for rows.Next() {
		var p PeerSpec
		if err := rows.Scan(&p.PublicKey, &p.PresharedKey, &p.AllowedIP); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetHealth records a health check. An administrator's "maintenance" is never overwritten, and
// current_connections is clamped to max_connections (the table has a CHECK for that).
func (s *Store) SetHealth(ctx context.Context, id, status string, peers int) error {
	if status != "online" && status != "offline" {
		return fmt.Errorf("invalid health status %q", status)
	}
	_, err := s.db.Exec(ctx, `
		UPDATE vpn_servers
		SET status = CASE WHEN status = 'maintenance' THEN status ELSE $2 END,
		    current_connections = LEAST($3, max_connections),
		    last_health_check = NOW()
		WHERE id = $1`, id, status, peers)
	return err
}

// SetConnections refreshes current_connections after a connect/disconnect.
func (s *Store) SetConnections(ctx context.Context, srv Server) {
	n, err := s.ActivePeerCount(ctx, srv)
	if err != nil {
		return
	}
	_, _ = s.db.Exec(ctx, `UPDATE vpn_servers SET current_connections = LEAST($2, max_connections) WHERE id = $1`, srv.ID, n)
}
