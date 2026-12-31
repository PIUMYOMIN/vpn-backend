ALTER TABLE vpn_servers DROP CONSTRAINT IF EXISTS vpn_servers_control_url_check;
ALTER TABLE vpn_servers DROP COLUMN IF EXISTS control_url;
