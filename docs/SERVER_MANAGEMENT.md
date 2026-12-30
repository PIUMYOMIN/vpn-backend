# VPN server management

The backend is the **control plane**. The `vpn_servers` table lists the regions; every region runs its own
WireGuard and the phone's tunnel goes **straight to the server it picked** (never through the backend).

```
 app ──HTTPS──► backend (Funnel / domain) ──► PostgreSQL (vpn_servers, vpn_peers)
  │                 │  add/remove peers
  │                 ├──► this host's WireGuard (wgctrl)            control_url IS NULL
  │                 └──► node agent on a regional VPS (HTTPS)       control_url = https://...
  └──────────UDP 51820 (the VPN tunnel)──► the chosen server's WireGuard
```

## API (identity required: a guest `X-Install-ID` or a user token)

| Endpoint | Purpose |
|---|---|
| `GET  /api/v1/servers` | Active servers: `{"servers":[{id,name,server_code,country,country_code,city,status,is_active,is_premium,current_connections,max_connections,latency_ms}]}`. The WireGuard key/endpoint are **not** listed. |
| `GET  /api/v1/servers/{id}` | One server. |
| `GET  /api/v1/servers/{id}/health` | Last recorded health: `status`, `available`, connections, `last_health_check`. |
| `POST /api/v1/vpn/connect` `{"server_id"}` | Creates (or reuses) the caller's peer **on that server** and returns `{config, allowed_ip, endpoint}` with that server's own public key and endpoint. |
| `POST /api/v1/vpn/disconnect` `{"server_id"?}` | Revokes the caller's peer(s), optionally only on one server. Only the caller's own peers. |

`connect` answers: `404 server_not_found` (unknown, malformed or switched-off id) · `403 no_entitlement` (no VPN time,
same rule as `/api/vpn/config`) · `403 premium_required` (premium server, guest) · `503 server_unavailable`
(offline, maintenance, node unreachable, no token configured) · `503 server_full` (`max_connections` reached) ·
`400 missing_fields / invalid_body`.

The original `GET /api/vpn/config` keeps working. When the registry lists this host (same `wg_public_key`),
both endpoints share one peer; peers created before the registry existed (`server_id IS NULL`) are adopted on first use.

## Statuses

`ServerHealthJob` (every `NODE_HEALTH_INTERVAL`, default 30s) asks each active server for its peers:
answers → `online`, no answer → `offline`. **`maintenance` is yours**: set it to take a server out of rotation; the job
never overwrites it. The job also refreshes `current_connections` (real active peers) and **re-adds peers a node has
lost** (a rebooted VPS or restarted WireGuard forgets runtime peers). `latency_ms` is not populated yet (a backend-to-node
round trip would say little about the user's latency); the app already hides it when null.

## Add this host as a server

```sql
INSERT INTO vpn_servers (name, server_code, country, country_code, city, hostname, public_ip,
                         wg_endpoint, wg_port, wg_public_key, wg_interface, status, max_connections)
VALUES ('Home Server', 'LOCAL-01', 'Myanmar', 'MM', 'Yangon', 'home.example.com', '203.0.113.5',
        'home.example.com:51820', 51820, '<contents of /etc/wireguard/server.pub>', 'wg0', 'offline', 200);
```
`control_url` stays NULL. The health job flips it to `online` once it can talk to `wg0`.
`wg_endpoint` is what clients dial (host:port, must be reachable from the internet).
The `wg_public_key` must equal `WG_SERVER_PUBLIC_KEY` in `.env`: that is how the backend recognises its own row.

## Add a regional VPS

1. **On the VPS**: WireGuard interface `wg0` with **`Address = 10.0.0.1/24`**, `ListenPort = 51820`, IP forwarding and NAT
   (same as the home server). The client address pool (`10.0.0.2-254`) is shared by all servers, so every node uses the same subnet.
2. **Run the node agent** (`go build -o node-agent ./cmd/node-agent`). `/etc/vpn-node-agent.env` (chmod 600):
   ```ini
   AGENT_TOKEN=<openssl rand -hex 32>
   AGENT_LISTEN=0.0.0.0:8443
   AGENT_TLS_CERT=/etc/letsencrypt/live/us1.example.com/fullchain.pem
   AGENT_TLS_KEY=/etc/letsencrypt/live/us1.example.com/privkey.pem
   AGENT_SUBNET=10.0.0.0/24
   WG_INTERFACE=wg0
   ```
   `/etc/systemd/system/vpn-node-agent.service`:
   ```ini
   [Unit]
   Description=VPN node agent
   After=network-online.target wg-quick@wg0.service
   Wants=network-online.target

   [Service]
   EnvironmentFile=/etc/vpn-node-agent.env
   ExecStart=/usr/local/bin/node-agent
   AmbientCapabilities=CAP_NET_ADMIN
   DynamicUser=yes
   Restart=always
   RestartSec=3

   [Install]
   WantedBy=multi-user.target
   ```
   Firewall: `51820/udp` open to everyone, the agent port **only from the backend's IP**. The agent refuses anything without
   the bearer token and only accepts single client addresses inside `AGENT_SUBNET` (never `.0`, `.1` or the broadcast address).
   Without TLS in the agent, put Caddy/nginx in front, or run it on a private network.
3. **On the backend**: `NODE_TOKEN_US_01=<the same AGENT_TOKEN>` in `.env`, then restart the backend.
4. **Register it**:
   ```sql
   INSERT INTO vpn_servers (name, server_code, country, country_code, city, hostname, public_ip,
                            wg_endpoint, wg_port, wg_public_key, wg_interface, status, max_connections, control_url)
   VALUES ('US East 1', 'US-01', 'United States', 'US', 'Ashburn', 'us1.example.com', '198.51.100.20',
           'us1.example.com:51820', 51820, '<that VPS wg public key>', 'wg0', 'offline', 200,
           'https://us1.example.com:8443');
   ```
   `control_url` must be `https://` (set `NODE_ALLOW_INSECURE_HTTP=true` only in development). The secret is never stored in the database.

## Limits to know

* One IP pool for all servers (`10.0.0.2-254`, 253 peers in total); a per-server pool needs a schema change.
* The per-owner limit is 2 active peers across all servers; connecting to a third server evicts the oldest peer (on its own node).
* `GET /api/v1/network/ip-location` from the design notes is not implemented (it needs a geolocation provider).
* A node agent is a high-value target (its token can add peers to your VPN): keep the token secret, restrict the port, rotate it by
  changing `AGENT_TOKEN` and `NODE_TOKEN_<CODE>` together.
