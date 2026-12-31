package nodes

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Router picks the controller (local wgctrl or a remote node agent) for a server and, because it
// implements RemovePeer(publicKey), can be handed to every component that revokes peers
// (expiry job, admin, account deletion, per-owner device limit).
type Router struct {
	db            *pgxpool.Pool
	local         PeerController
	allowInsecure bool
	// LocalIsNoop is true when the local WireGuard is the development no-op (no real interface).
	LocalIsNoop bool

	tokenFor func(serverCode string) string

	mu      sync.Mutex
	remotes map[string]*RemoteClient // keyed by "<url>|<token>"
}

func NewRouter(db *pgxpool.Pool, local PeerController, allowInsecure bool) *Router {
	return &Router{
		db:            db,
		local:         local,
		allowInsecure: allowInsecure,
		tokenFor:      func(code string) string { return os.Getenv(TokenEnvName(code)) },
		remotes:       map[string]*RemoteClient{},
	}
}

var nonAlnum = regexp.MustCompile(`[^A-Z0-9]+`)

// TokenEnvName: server_code "US-01" -> NODE_TOKEN_US_01.
func TokenEnvName(serverCode string) string {
	return "NODE_TOKEN_" + strings.Trim(nonAlnum.ReplaceAllString(strings.ToUpper(serverCode), "_"), "_")
}

// ForServer returns the controller for srv: the local interface when control_url is empty,
// otherwise a (cached) client for the node agent.
func (r *Router) ForServer(srv Server) (PeerController, error) {
	if srv.IsLocal() {
		return r.local, nil
	}
	token := r.tokenFor(srv.Code)
	if token == "" {
		return nil, fmt.Errorf("server %s: environment variable %s is not set", srv.Code, TokenEnvName(srv.Code))
	}
	key := srv.ControlURL + "|" + token
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.remotes[key]; ok {
		return c, nil
	}
	c, err := NewRemoteClient(srv.ControlURL, token, r.allowInsecure)
	if err != nil {
		return nil, fmt.Errorf("server %s: %w", srv.Code, err)
	}
	r.remotes[key] = c
	return c, nil
}

// ForServerID resolves a peer's server. nil means a legacy peer (created before the registry):
// those live on the local interface.
func (r *Router) ForServerID(ctx context.Context, serverID *string) (PeerController, error) {
	if serverID == nil {
		return r.local, nil
	}
	srv, err := NewStore(r.db).Get(ctx, *serverID)
	if err != nil {
		return nil, err
	}
	if srv == nil {
		return nil, fmt.Errorf("server %s is no longer in the registry", *serverID)
	}
	return r.ForServer(*srv)
}

// RemovePeerOn removes a peer from the interface of the given server (nil = legacy/local).
func (r *Router) RemovePeerOn(serverID *string, publicKey string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ctl, err := r.ForServerID(ctx, serverID)
	if err != nil {
		return err
	}
	return ctl.RemovePeer(publicKey)
}

// RemovePeer finds the peer's server from its database row. Callers must invoke it BEFORE the
// row is deleted (all current ones do). An unknown key falls back to the local interface.
func (r *Router) RemovePeer(publicKey string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var sid *string
	err := r.db.QueryRow(ctx, `SELECT server_id::text FROM vpn_peers WHERE public_key = $1 LIMIT 1`, publicKey).Scan(&sid)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	return r.RemovePeerOn(sid, publicKey)
}
