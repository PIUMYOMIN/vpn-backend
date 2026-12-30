# VPN Project Working Flow

This document describes the end-to-end runtime flow implemented by the Android app and Go backend.

## System Overview

```mermaid
flowchart LR
    U[Android app] -->|HTTPS + JSON| API[Go REST backend]
    U -->|Android VPN permission| VPN[WireGuard Go backend]

    API -->|pgx| DB[(PostgreSQL)]
    API -->|wgctrl / noop| WG[WireGuard wg0]
    VPN -->|WireGuard UDP| WG
    ADMOB[Google AdMob] -->|Signed SSV callback| API
    API -->|Email API| EMAIL[Resend]

    subgraph Identity
        G[Guest install ID]
        R[Registered user + JWT]
    end

    G --> U
    R --> U
```

## Connect Decision Flow

```mermaid
flowchart TD
    START[User taps CONNECT] --> CONNECTED{Tunnel already connected?}
    CONNECTED -->|Yes| STOP[Disconnect tunnel]
    CONNECTED -->|No| AD{Rewarded ad state?}

    AD -->|Ready| PLAY[Show rewarded ad]
    AD -->|Loading| WAIT[Wait for ad]
    AD -->|Unavailable / consent blocked| EXISTING{Active entitlement?}

    WAIT -->|Ad becomes ready| PLAY
    WAIT -->|Timeout / load failure| EXISTING

    EXISTING -->|Yes| CONFIG[GET /api/vpn/config]
    EXISTING -->|No| GUEST[POST /api/entitlement/fallback]

    PLAY -->|Completed| CLAIM[Poll GET /api/entitlement]
    PLAY -->|Incomplete / failed| GUEST_OR_ERROR{Primary connect or ad-only action?}
    GUEST_OR_ERROR -->|Primary CONNECT| EXISTING
    GUEST_OR_ERROR -->|Watch ad only| NO_TUNNEL[Show ad error]

    GUEST -->|Grant granted| APPLY[Apply fallback entitlement]
    GUEST -->|Cooldown / unavailable| NO_GRANT[Show retry message]
    APPLY --> CONFIG
    CLAIM -->|Entitlement appears| CONFIG
    CLAIM -->|Callback late / network issue| WAIT_OR_ERROR[Show pending or late-reward message]

    CONFIG -->|200 WireGuard config| PERMISSION{Android VPN permission?}
    CONFIG -->|403 no entitlement| AD
    CONFIG -->|Network / server error| CONFIG_ERROR[Show connection error]

    PERMISSION -->|Denied| PERMISSION_ERROR[Show permission denied]
    PERMISSION -->|Granted| START_TUNNEL[Start WireGuardVpnService]
    START_TUNNEL --> WG_STATE{Tunnel state?}
    WG_STATE -->|UP| CONNECTED_OK[Status: Connected]
    WG_STATE -->|DOWN / failed| STOPPED_OR_FAILED[Status: Disconnected or Error]
```

## Identity and Authentication Flow

```mermaid
sequenceDiagram
    participant App as Android app
    participant API as Go backend
    participant DB as PostgreSQL

    App->>App: Persist install ID
    App->>API: Request + X-Install-ID
    API->>API: Resolve guest/user identity
    API->>DB: Auto-create/update anonymous install

    alt Register or login
        App->>API: POST /auth/register or /auth/login
        API->>DB: Create user or verify credentials
        API-->>App: Access token + refresh token
        App->>App: Store tokens
        opt Registration transfers guest data
            API->>DB: Transfer active entitlements and peers
            API->>DB: Remove guest install
        end
    end

    App->>API: API request with Bearer and X-Install-ID
    alt Access token valid
        API-->>App: Success response
    else Access token expired
        App->>API: POST /auth/refresh with refresh token
        API->>DB: Rotate refresh token
        API-->>App: New token pair
        App->>API: Retry original request
    end

    App->>API: POST /auth/logout
    API->>DB: Revoke refresh token
    App->>App: Clear local tokens
```

## Reward and Entitlement Flow

```mermaid
sequenceDiagram
    participant App as Android app
    participant AdMob as Google AdMob
    participant API as Go backend
    participant DB as PostgreSQL

    App->>AdMob: Load rewarded ad with custom_data
    App->>AdMob: Display ad
    AdMob-->>App: Reward earned
    AdMob->>API: Signed SSV callback
    API->>API: Verify signature, ad unit, timestamp
    API->>DB: Check transaction ID replay protection
    API->>DB: Stack grant on the current valid expiry
    DB-->>API: New expires_at
    API-->>AdMob: 200 OK

    App->>API: Poll GET /api/entitlement
    API->>DB: Read user's or install's latest active grant
    DB-->>API: Active, expiry, remaining time
    API-->>App: Entitlement state
```

## VPN Peer Provisioning and Expiry

```mermaid
flowchart TD
    REQ[GET /api/vpn/config] --> CHECK{Valid entitlement for owner?}
    CHECK -->|No| FORBIDDEN[403 no_entitlement]
    CHECK -->|Yes| PEER{Active peer and private key exist?}

    PEER -->|Yes| CONFIG[Build WireGuard config]
    PEER -->|No| LIMIT[Remove oldest peer if owner has 2 peers]
    LIMIT --> KEYS[Generate private key, public key, PSK]
    KEYS --> IP[Allocate next free 10.0.0.2-254]
    IP --> WGADD[Add peer to wg0]
    WGADD --> DBSAVE[Persist peer and private key]
    DBSAVE --> CONFIG

    CONFIG --> APP[Return config to Android]
    APP --> SERVICE[WireGuardVpnService starts tunnel]
    SERVICE --> TRAFFIC[AllowedIPs route all IPv4/IPv6 traffic through VPN]

    JOB[Expiry job every 5 minutes] --> EXPIRED{Owner has no entitlement in grace period?}
    EXPIRED -->|No| KEEP[Keep peer active]
    EXPIRED -->|Yes| REMOVE[Remove peer from wg0]
    REMOVE --> MARK[Mark peer is_active=false]
    MARK --> PURGE[After retention, delete peer row]
```

## Background Maintenance

The backend runs these maintenance activities in the expiry job:

1. Start once at server startup, then every 5 minutes.
2. Allow a 10-minute grace period before removing an expired owner's peer.
3. Remove inactive peers from WireGuard and mark database rows inactive.
4. Purge inactive peer rows after 1 hour.
5. Delete revoked or old refresh tokens.
6. Delete used or stale email tokens.
7. Delete stale guest installs after 30 days when they have no active entitlement.

WireGuard startup also performs a database-to-interface reconciliation:

- Active database peers are re-added to `wg0` if missing.
- Unknown interface peers can optionally be pruned.
- Development mode uses a no-op WireGuard service, so peer creation is simulated.

## Current Implementation Note

The Android app contains client calls for:

- `GET /api/v1/servers`
- `POST /api/v1/vpn/connect`

However, these routes are not registered by the current Go server. A `vpn_servers`
table exists and `vpn_peers.server_id` is available, but multi-server discovery and
selection are currently not connected to the live runtime.

The live production flow today uses `GET /api/vpn/config`, which returns the
single server configured by `WG_ENDPOINT`, `WG_PORT`, and `WG_SERVER_PUBLIC_KEY`.
