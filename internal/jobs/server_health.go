package jobs

import (
	"context"
	"log"
	"time"

	"github.com/piumyomin/vpn-backend/internal/nodes"
)

// ServerHealthJob keeps vpn_servers honest. For every active server it:
//  1. asks the node for its peers (local wgctrl, or the node agent) -> status online / offline
//     (an administrator's "maintenance" is never overwritten),
//  2. re-adds peers the database says are active but the node lost (a rebooted VPS or a restarted
//     WireGuard interface forgets runtime peers),
//  3. refreshes current_connections from the real number of active peers.
type ServerHealthJob struct {
	store    *nodes.Store
	router   *nodes.Router
	interval time.Duration
	// resyncLimit bounds the peers re-added per server per run, so one run cannot hang on a huge backlog.
	resyncLimit int
}

func NewServerHealthJob(store *nodes.Store, router *nodes.Router, interval time.Duration) *ServerHealthJob {
	return &ServerHealthJob{store: store, router: router, interval: interval, resyncLimit: 200}
}

func (j *ServerHealthJob) Start(ctx context.Context) {
	log.Printf("server_health: starting (interval=%s)", j.interval)
	ticker := time.NewTicker(j.interval)
	defer ticker.Stop()
	j.RunOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			j.RunOnce(ctx)
		}
	}
}

func (j *ServerHealthJob) RunOnce(ctx context.Context) {
	runCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	servers, err := j.store.List(runCtx, true)
	if err != nil {
		log.Printf("server_health: list: %v", err)
		return
	}
	for _, s := range servers {
		j.check(runCtx, s)
	}
}

func (j *ServerHealthJob) check(ctx context.Context, s nodes.Server) {
	status := "offline"
	var keys []string
	ctl, err := j.router.ForServer(s)
	if err == nil {
		keys, err = ctl.ListPeerKeys()
		if err == nil {
			status = "online"
		}
	}
	if err != nil {
		log.Printf("server_health: %s (%s) offline: %v", s.Code, s.Name, err)
	}

	if status == "online" && !(s.IsLocal() && j.router.LocalIsNoop) {
		j.resync(ctx, s, ctl, keys)
	}

	peers, err := j.store.ActivePeerCount(ctx, s)
	if err != nil {
		log.Printf("server_health: %s count peers: %v", s.Code, err)
		return
	}
	if err := j.store.SetHealth(ctx, s.ID, status, peers); err != nil {
		log.Printf("server_health: %s update: %v", s.Code, err)
		return
	}
	if status != s.Status && s.Status != "maintenance" {
		log.Printf("server_health: %s (%s) %s -> %s", s.Code, s.Name, s.Status, status)
	}
}

func (j *ServerHealthJob) resync(ctx context.Context, s nodes.Server, ctl nodes.PeerController, present []string) {
	have := make(map[string]struct{}, len(present))
	for _, k := range present {
		have[k] = struct{}{}
	}
	want, err := j.store.ActivePeers(ctx, s)
	if err != nil {
		log.Printf("server_health: %s load peers: %v", s.Code, err)
		return
	}
	added := 0
	for _, p := range want {
		if _, ok := have[p.PublicKey]; ok {
			continue
		}
		if added >= j.resyncLimit {
			break
		}
		if err := ctl.AddPeer(p.PublicKey, p.PresharedKey, p.AllowedIP); err != nil {
			log.Printf("server_health: %s re-add peer ip=%s: %v", s.Code, p.AllowedIP, err)
			return // the node just failed: do not hammer it with the rest
		}
		added++
	}
	if added > 0 {
		log.Printf("server_health: %s re-added %d peer(s) the node had lost", s.Code, added)
	}
}
