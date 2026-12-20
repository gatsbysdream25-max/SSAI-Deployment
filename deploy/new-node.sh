#!/usr/bin/env bash
# Run on the HUB: create a single-use enrollment code for a new machine and print the command to run there.
#   deploy/new-node.sh [--node-id NAME] [--ttl MINUTES] [--url http://HUB:5000 | --tailscale]
# Prints a command for a machine on this network and, when this hub has Tailscale, one for a machine at another location.
# --tailscale prints only the Tailscale one. The hub's admin key is read from .env and never printed or sent anywhere but
# this machine's own API.
set -euo pipefail
NODE_ID="" TTL=60 URL="" PORT="${SSAI_PORT:-5000}" TAILSCALE_ONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --node-id) NODE_ID="${2:-}"; shift 2 ;;
    --ttl) TTL="${2:-}"; shift 2 ;;
    --url) URL="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --tailscale) TAILSCALE_ONLY=1; shift ;;
    -h|--help) sed -n '2,6p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$REPO/.env"
[ -r "$ENV_FILE" ] || { echo "error: cannot read $ENV_FILE (run this as the user that installed the hub, or with sudo)" >&2; exit 1; }
KEY="$(grep -E '^SSAI_API_KEY=' "$ENV_FILE" | head -1 | cut -d= -f2-)"
[ -n "$KEY" ] || { echo "error: no SSAI_API_KEY in $ENV_FILE: is this a hub?" >&2; exit 1; }
grep -qE '^SSAI_ROLE=node' "$ENV_FILE" && { echo "error: this machine is a node; run this on the hub" >&2; exit 1; }

# The addresses other machines can use (backend/hub_addresses.py, the same list Settings > Machines offers): the first
# local-network one and the first Tailscale one. Worked out before the code is made, so a failed --tailscale wastes none.
# Before 2026-12-20 this took the first `hostname -I` address, which can be a Docker bridge.
LAN_URL="" TS_URL="" LOCAL_ONLY=0
if [ -z "$URL" ]; then
  BIND="$(grep -E '^SSAI_BIND=' "$ENV_FILE" | head -1 | cut -d= -f2- || true)"
  while read -r kind url; do
    case "$kind" in
      lan) [ -n "$LAN_URL" ] || LAN_URL="$url" ;;
      tailscale) [ -n "$TS_URL" ] || TS_URL="$url" ;;
      local_only) LOCAL_ONLY=1 ;;
    esac
  done < <(SSAI_PORT="$PORT" SSAI_BIND="${BIND:-0.0.0.0}" python3 - "$REPO/backend" <<'EOF' 2>/dev/null || true
import sys
sys.path.insert(0, sys.argv[1])
import hub_addresses
r = hub_addresses.reachable()
for a in r["addresses"]:
    print(a["kind"], a["url"])
if r["local_only"]:
    print("local_only -")
EOF
)
  if [ "$TAILSCALE_ONLY" = 1 ] && [ -z "$TS_URL" ]; then
    echo "error: this hub has no Tailscale address (is Tailscale installed and connected? check: tailscale ip -4). No code was made." >&2
    exit 1
  fi
fi

body="$(python3 -c 'import json,sys; d={"ttl_minutes": int(sys.argv[2])}; d.update({"node_id": sys.argv[1]} if sys.argv[1] else {}); print(json.dumps(d))' "$NODE_ID" "$TTL")"
# The key goes to curl on stdin, not on the command line, so it never shows in the process list.
resp="$(printf 'X-API-Key: %s\n' "$KEY" | curl -sS -m 15 -w '\n%{http_code}' -X POST -H @- -H 'Content-Type: application/json' \
        -d "$body" "http://127.0.0.1:$PORT/api/nodes/enrollment-codes")" || { echo "error: cannot reach the hub on port $PORT (is it running? use --port)" >&2; exit 1; }
status="${resp##*$'\n'}"; json="${resp%$'\n'*}"
[ "$status" = 200 ] || { echo "error: the hub answered HTTP $status: $json" >&2; exit 1; }
read -r CODE EXPIRES NAME < <(printf '%s' "$json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["code"], d["ttl_minutes"], d.get("node_id") or "-")')
EXTRA="$([ -z "$NODE_ID" ] || echo " --node-id $NODE_ID")"
command_for() { echo "  sudo deploy/install.sh --role node --hub-url $1 --enroll-code $CODE$EXTRA"; }

echo
echo "Enrollment code:  $CODE"
echo "Single use, expires in $EXPIRES minutes.$([ "$NAME" = "-" ] || echo " Bound to machine name: $NAME")"
echo "Use it on ONE machine. On that machine:"
echo "  git clone https://github.com/gatsbysdream25-max/SSAI-Deployment.git && cd SSAI-Deployment"
if [ -n "$URL" ]; then
  command_for "$URL"
  exit 0
fi
if [ "$LOCAL_ONLY" = 1 ]; then
  echo
  echo "warning: this hub listens on this machine only (SSAI_BIND=127.0.0.1), so no other machine can reach it." >&2
  echo "         Run the installer again with --bind 0.0.0.0 first." >&2
fi
if [ "$TAILSCALE_ONLY" = 0 ]; then
  echo
  echo "On this network:"
  command_for "${LAN_URL:-http://HUB-ADDRESS:$PORT}"
  [ -n "$LAN_URL" ] || [ "$LOCAL_ONLY" = 1 ] || echo "  (no local-network address found: put this machine's address in place of HUB-ADDRESS; hostname -I shows it)"
fi
if [ -n "$TS_URL" ]; then
  echo
  echo "At another location, over Tailscale (Tailscale on both machines; this address stays the same):"
  command_for "$TS_URL"
  command -v ufw >/dev/null && echo "  If ufw is active here: sudo ufw allow in on tailscale0 to any port $PORT proto tcp"
fi
exit 0
