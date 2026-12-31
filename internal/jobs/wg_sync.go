package jobs

import (
	"context"
	"fmt"
	"log"

	"github.com/jackc/pgx/v5/pgxpool"
)

type PeerSyncer interface {
	AddPeer(publicKey, presharedKey, allowedIP string) error
	RemovePeer(publicKey string) error
	ListPeerKeys() ([]string, error)
}

// SyncWireGuard makes THIS host's WireGuard interface match the database. Peers that belong to a
// remote server (vpn_servers.control_url) are never added here: ServerHealthJob re-syncs those.
func SyncWireGuard(ctx context.Context, db *pgxpool.Pool, wg PeerSyncer, prune bool) error {
	present, err := wg.ListPeerKeys()
	if err != nil {
		return fmt.Errorf("list wg peers: %w", err)
	}
	onWG := make(map[string]struct{}, len(present))
	for _, k := range present {
		onWG[k] = struct{}{}
	}

	rows, err := db.Query(ctx, `
		SELECT public_key, COALESCE(preshared_key, ''), allowed_ip
		FROM vpn_peers
		WHERE is_active = TRUE
		  AND (server_id IS NULL
		       OR server_id IN (SELECT id FROM vpn_servers WHERE control_url IS NULL OR control_url = ''))
	`)
	if err != nil {
		return fmt.Errorf("query active peers: %w", err)
	}
	defer rows.Close()

	type peer struct{ pub, psk, ip string }
	var active []peer
	for rows.Next() {
		var p peer
		if err := rows.Scan(&p.pub, &p.psk, &p.ip); err != nil {
			return fmt.Errorf("scan peer: %w", err)
		}
		active = append(active, p)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("rows: %w", err)
	}

	wanted := make(map[string]struct{}, len(active))
	added, failed := 0, 0
	for _, p := range active {
		wanted[p.pub] = struct{}{}
		if _, ok := onWG[p.pub]; ok {
			continue
		}
		if err := wg.AddPeer(p.pub, p.psk, p.ip); err != nil {
			failed++
			log.Printf("wg_sync: re-add peer ip=%s failed: %v", p.ip, err)
			continue
		}
		added++
	}

	removed := 0
	if prune {
		for k := range onWG {
			if _, ok := wanted[k]; ok {
				continue
			}
			if err := wg.RemovePeer(k); err != nil {
				log.Printf("wg_sync: prune unknown peer failed: %v", err)
				continue
			}
			removed++
		}
	}

	log.Printf("wg_sync: db_active=%d on_wg=%d re-added=%d failed=%d pruned=%d (prune=%t)",
		len(active), len(present), added, failed, removed, prune)
	return nil
}
