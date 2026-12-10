#!/usr/bin/env bash
# Give a TEST phone VPN time without going through AdMob.
#
# Replaces the old debug-app trick of sending a fake AdMob callback to the server, which only
# worked with SSV_DEV_SKIP=true and let ANYONE who knew the URL mint free VPN time.
# This talks to the database directly, so it needs shell access to the server and nothing
# is exposed over HTTP.
#
# Usage:   scripts/dev-grant.sh <install-id-prefix> [hours]
# Example: scripts/dev-grant.sh 3fa9c1d2 24
#   (the app shows the first 8 characters of its install ID on the home screen)
#
# Needs DATABASE_URL in the environment, or in ./.env (read with grep, so it is never "sourced").
set -euo pipefail

PREFIX="${1:-}"
HOURS="${2:-2}"

if [[ ! "$PREFIX" =~ ^[0-9a-fA-F-]{4,36}$ ]]; then
  echo "usage: $0 <install-id-prefix (4-36 hex chars)> [hours]" >&2
  exit 2
fi
if [[ ! "$HOURS" =~ ^[0-9]{1,4}$ ]] || (( HOURS < 1 )); then
  echo "hours must be a whole number between 1 and 9999" >&2
  exit 2
fi

if [[ -z "${DATABASE_URL:-}" && -f .env ]]; then
  DATABASE_URL="$(grep -E '^DATABASE_URL=' .env | head -1 | cut -d= -f2-)"
fi
: "${DATABASE_URL:?set DATABASE_URL (or run this from the repo root where .env lives)}"

MATCHES="$(psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -tA \
  -c "SELECT COUNT(*) FROM anonymous_installs WHERE install_id LIKE '${PREFIX}%'")"

if [[ "$MATCHES" != "1" ]]; then
  echo "found $MATCHES installs starting with '$PREFIX' - need exactly 1." >&2
  echo "(Open the app once so it registers its install ID, or use a longer prefix.)" >&2
  exit 1
fi

psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -tA \
  -c "INSERT INTO entitlements (install_id, granted_by, expires_at)
      SELECT id, 'manual', NOW() + interval '${HOURS} hours'
      FROM anonymous_installs WHERE install_id LIKE '${PREFIX}%'
      RETURNING 'granted until ' || expires_at"
