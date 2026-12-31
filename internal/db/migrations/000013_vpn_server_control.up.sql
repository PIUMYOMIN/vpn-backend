-- How the backend controls the WireGuard peers of a server.
--   NULL / empty : WireGuard runs on THIS host (local wgctrl), the original single-server setup.
--   https://...  : base URL of the node agent (cmd/node-agent) on that regional VPS.
-- The shared secret is NOT stored here: it comes from the environment variable
-- NODE_TOKEN_<SERVER_CODE> (server_code upper-cased, every non-alphanumeric character -> "_").
ALTER TABLE vpn_servers
    ADD COLUMN control_url VARCHAR(255);

ALTER TABLE vpn_servers
    ADD CONSTRAINT vpn_servers_control_url_check CHECK (
        control_url IS NULL
        OR control_url ~ '^https?://[^[:space:]]+$'
    );
