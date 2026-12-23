#!/usr/bin/env bash
# What this SwarmSentinel machine is doing, in plain words (install test, 2026-12-04). No sudo needed.
#
#   ssai-status            (installed as a command by deploy/install.sh; the same as deploy/status.sh)
#   ssai-status --json     the raw status file, for scripts
#
# Answers: are the services running, is the hub reachable right now, when did this machine last get through to it, and how
# many findings are waiting on this machine to be sent. Exit code 0 = all good, 1 = something needs a look.
set -uo pipefail

SELF="$(readlink -f "${BASH_SOURCE[0]}")"
REPO="$(cd "$(dirname "$SELF")/.." && pwd)"
ENV_FILE="$REPO/.env"
STATUS="$REPO/backend/instance/node_status.json"
PY="$REPO/swarmsentinel-env/bin/python3"
[ -x "$PY" ] || PY=python3

if [ "${1:-}" = "--json" ]; then cat "$STATUS" 2>/dev/null || echo '{}'; exit 0; fi
case "${1:-}" in -h|--help) sed -n '2,8p' "$SELF" | sed 's/^# \{0,1\}//'; exit 0 ;; esac

green() { printf '\033[32m%s\033[0m' "$*"; }
yellow() { printf '\033[33m%s\033[0m' "$*"; }
red() { printf '\033[31m%s\033[0m' "$*"; }
PROBLEMS=0
problem() { PROBLEMS=$((PROBLEMS + 1)); printf '   %s %s\n' "$(red '!')" "$*"; }

# .env is owner-only (it holds the credential); without permission to read it, fall back to the status file.
env_value() { grep -E "^$1=" "$ENV_FILE" 2>/dev/null | head -1 | cut -d= -f2- || true; }
ROLE="$(env_value SSAI_ROLE)"; ROLE="${ROLE:-hub}"
HUB_API="$(env_value SSAI_API)"

field() {            # field NAME: one value from the status file ('' when missing)
  "$PY" -c 'import json,sys
try:
    v = json.load(open(sys.argv[1])).get(sys.argv[2])
except Exception:
    v = None
print("" if v is None else v)' "$STATUS" "$1" 2>/dev/null || true
}
ago() {              # ago ISO-TIME: "42 s ago" / "3 min ago" / "2 h ago"
  "$PY" -c 'import sys
from datetime import datetime, timezone
try:
    t = datetime.fromisoformat(sys.argv[1])
    t = t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    s = int((datetime.now(timezone.utc) - t).total_seconds())
except Exception:
    print("unknown"); sys.exit()
print(f"{s} s ago" if s < 120 else f"{s // 60} min ago" if s < 7200 else f"{s // 3600} h ago")' "$1" 2>/dev/null || echo unknown
}

[ -f "$STATUS" ] && [ -z "$HUB_API" ] && HUB_API="$(field hub)/api"
HUB="${HUB_API%/api}"
NODE_ID="$(env_value SSAI_NODE_ID)"; [ -n "$NODE_ID" ] || NODE_ID="$(field node_id)"; [ -n "$NODE_ID" ] || NODE_ID="$(hostname)"

echo "SwarmSentinel on $(hostname) ($ROLE$([ "$ROLE" = node ] && echo ", named '$NODE_ID' on the hub"))"

# ── services ──
if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then      # skipped where systemd is not running (Docker)
  if [ "$ROLE" = hub ]; then SVCS="swarmsentinel ssai-agents"; else SVCS="ssai-agents"; fi
  for s in $SVCS; do
    if systemctl is-active --quiet "$s" 2>/dev/null; then printf '   %-16s %s\n' "$s" "$(green running)"
    else printf '   %-16s %s\n' "$s" "$(red "not running")"; problem "start it: sudo systemctl restart $s   (why it stopped: journalctl -u $s -n 50)"; fi
  done
fi

# ── agents and hub contact, from the status file the agent runner writes every 30 s ──
if [ -f "$STATUS" ]; then
  updated="$(field updated_at)"
  printf '   %-16s %s of %s running (checked %s)\n' "agents" "$(field agents_alive)" "$(field agents_total)" "$(ago "$updated")"
  stale="$("$PY" -c 'import sys
from datetime import datetime, timezone
try:
    t = datetime.fromisoformat(sys.argv[1]); t = t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    print(1 if (datetime.now(timezone.utc) - t).total_seconds() > 180 else 0)
except Exception:
    print(1)' "$updated" 2>/dev/null || echo 1)"
  # An agent can be running and still see nothing (a missing log, a tool that fails): name each one and the reason.
  while IFS=$'\t' read -r kind name why; do
    [ -n "$name" ] || continue
    if [ "$kind" = failing ]; then problem "$name keeps failing: $why   (details: journalctl -u ssai-agents -n 100)"
    else printf '   %-16s %s\n' "$name" "$(yellow "$why")"; fi
  done < <("$PY" -c 'import json, sys
clean = lambda v: " ".join(str(v or "").split())
for p in json.load(open(sys.argv[1])).get("agent_problems") or []:
    print("failing" if p.get("failing") else "note", clean(p.get("name")), clean(p.get("error")), sep="\t")' "$STATUS" 2>/dev/null || true)
  [ "$stale" = 0 ] || problem "the agent runner has not updated its status for over 3 minutes: sudo systemctl restart ssai-agents"
else
  printf '   %-16s %s\n' "agents" "$(yellow "no status yet (the agent runner writes it within 30 s of starting)")"
fi

# ── the hub, right now ──
if [ -n "$HUB" ] && command -v curl >/dev/null; then
  code="$(curl -sS -m 6 -o /dev/null -w '%{http_code}' "$HUB/health" 2>/dev/null || true)"
  if [ "$code" = 200 ]; then printf '   %-16s %s %s\n' "hub" "$HUB" "$(green "answers")"
  else
    printf '   %-16s %s %s\n' "hub" "$HUB" "$(red "does not answer")"
    if [ "$ROLE" = node ]; then
      problem "this machine cannot reach its hub. Is the hub on? (on the hub: ssai-status)  Did its address change? (on the hub: hostname -I)"
      echo "     This machine looks for its hub by itself after about 2 minutes. To look now:  sudo ssai-hub find"
      echo "     Or give the new address:  sudo ssai-hub set http://NEW-ADDRESS:5000"
      case " $(hostname -I 2>/dev/null) " in *" 10.0.2.15 "*)
        echo "     VirtualBox: this VM is on the default NAT (10.0.2.15), where VMs cannot reach each other. Use a NAT Network or Bridged Adapter." ;;
      esac
    else
      problem "the dashboard does not answer on this machine: sudo systemctl restart swarmsentinel"
    fi
  fi
fi

if [ -f "$STATUS" ]; then
  ok_at="$(field hub_ok_at)"; err_at="$(field hub_error_at)"
  if [ -n "$ok_at" ]; then printf '   %-16s %s\n' "last got through" "$(ago "$ok_at")"; fi
  if [ -n "$err_at" ] && { [ -z "$ok_at" ] || [[ "$err_at" > "$ok_at" ]]; }; then
    printf '   %-16s %s: %s\n' "last failure" "$(ago "$err_at")" "$(field hub_error | cut -c1-140)"
  fi
  moved_at="$(field hub_moved_at)"
  [ -z "$moved_at" ] || printf '   %-16s %s\n' "hub moved" "$(ago "$moved_at"): found it by itself (it was at $(field hub_moved_from))"
  if [ -n "$(field credential_refused_at)" ]; then
    problem "the hub refuses this machine's credential (revoked?). Get a new code from the hub admin, then: sudo $REPO/deploy/install.sh --role node --hub-url $HUB --re-enroll --enroll-code CODE"
  fi
  waiting="$(field waiting)"; dropped="$(field dropped)"
  if [ "${waiting:-0}" != 0 ]; then
    printf '   %-16s %s\n' "waiting to send" "$(yellow "$waiting finding(s), sent automatically when the hub answers")"
  else
    printf '   %-16s %s\n' "waiting to send" "nothing"
  fi
  [ "${dropped:-0}" = 0 ] || printf '   %-16s %s\n' "lost" "$(yellow "$dropped finding(s) were dropped because too many were waiting (SSAI_OUTBOX_MAX)")"
fi

echo
if [ "$PROBLEMS" = 0 ]; then
  echo "$(green "All good:") running$([ "$ROLE" = node ] && echo " and connected to the hub")."
  exit 0
fi
echo "$(red "Needs a look:") $PROBLEMS problem(s) above."
exit 1
