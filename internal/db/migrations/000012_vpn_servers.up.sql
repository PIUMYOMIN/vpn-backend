-- pgcrypto is enabled by migration 000001; IF NOT EXISTS also makes this safe
-- when the migration is applied to a database initialized independently.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE vpn_servers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Stable identifier for API paths and client selection.
    name VARCHAR(100) NOT NULL,
    server_code VARCHAR(30) NOT NULL UNIQUE,
    -- Location shown to clients. Coordinates are optional but must be paired.
    country VARCHAR(100) NOT NULL,
    country_code VARCHAR(2) NOT NULL CHECK (country_code ~ '^[A-Z]{2}$'),
    city VARCHAR(100),
    latitude DOUBLE PRECISION,
    longitude DOUBLE PRECISION,
    -- Administrative hostname/IP and the WireGuard endpoint advertised to clients.
    hostname VARCHAR(255) NOT NULL,
    public_ip INET NOT NULL,
    -- wg_endpoint is the client-facing host:port; keep it consistent with wg_port.
    wg_endpoint VARCHAR(255) NOT NULL,
    wg_port INTEGER NOT NULL DEFAULT 51820 CHECK (
        wg_port BETWEEN 1
        AND 65535
    ),
    wg_public_key TEXT NOT NULL UNIQUE,
    wg_interface VARCHAR(20) NOT NULL DEFAULT 'wg0',
    -- The application must update current_connections atomically during
    -- connect/disconnect and periodically reconcile it against active peers.
    max_connections INTEGER NOT NULL DEFAULT 1000,
    current_connections INTEGER NOT NULL DEFAULT 0,
    -- is_active is an administrative listing switch; status is operational health.
    status VARCHAR(20) NOT NULL DEFAULT 'offline',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    is_premium BOOLEAN NOT NULL DEFAULT FALSE,
    -- Health data is populated by the future monitoring implementation.
    latency_ms INTEGER,
    last_health_check TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT vpn_servers_status_check CHECK (status IN ('online', 'offline', 'maintenance')),
    CONSTRAINT vpn_servers_capacity_check CHECK (
        current_connections >= 0
        AND max_connections > 0
        AND current_connections <= max_connections
    ),
    CONSTRAINT vpn_servers_latency_check CHECK (
        latency_ms IS NULL
        OR latency_ms >= 0
    ),
    CONSTRAINT vpn_servers_coordinates_check CHECK (
        (
            latitude IS NULL
            AND longitude IS NULL
        )
        OR (
            latitude IS NOT NULL
            AND longitude IS NOT NULL
            AND latitude BETWEEN -90
            AND 90
            AND longitude BETWEEN -180
            AND 180
        )
    )
);

CREATE INDEX idx_vpn_servers_country ON vpn_servers(country_code);

CREATE INDEX idx_vpn_servers_status ON vpn_servers(status);

CREATE INDEX idx_vpn_servers_available ON vpn_servers(country_code, is_premium, server_code)
WHERE
    status = 'online'
    AND is_active = TRUE;

CREATE TRIGGER vpn_servers_set_updated_at BEFORE
UPDATE
    ON vpn_servers FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Nullable during migration so existing single-server peers remain compatible.
-- New multi-server connect flows should populate server_id.
ALTER TABLE
    vpn_peers
ADD
    COLUMN server_id UUID REFERENCES vpn_servers(id) ON DELETE RESTRICT;

CREATE INDEX vpn_peers_server_active_idx ON vpn_peers(server_id, is_active)
WHERE
    server_id IS NOT NULL;

-- Developer seed template only. Replace every placeholder with real VPS values
-- and review firewall/WireGuard reachability before running; do not uncomment
-- this in a shared schema migration.
--
-- INSERT INTO vpn_servers (
--     name, server_code, country, country_code, city, hostname, public_ip,
--     wg_endpoint, wg_port, wg_public_key, wg_interface, max_connections,
--     status, is_active, is_premium
-- ) VALUES (
--     'United States', 'US-01', 'United States', 'US', 'New York',
--     'usa.example.com', 'YOUR_USA_VPS_IP'::inet,
--     'YOUR_USA_VPS_IP:51820', 51820, 'YOUR_WIREGUARD_SERVER_PUBLIC_KEY',
--     'wg0', 1000, 'offline', TRUE, FALSE
-- );