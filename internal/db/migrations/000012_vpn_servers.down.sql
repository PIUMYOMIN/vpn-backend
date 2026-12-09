DROP INDEX IF EXISTS vpn_peers_server_active_idx;
ALTER TABLE vpn_peers DROP COLUMN IF EXISTS server_id;
DROP TABLE IF EXISTS vpn_servers;
