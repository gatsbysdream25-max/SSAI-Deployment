#!/usr/bin/env bash
# Which hub this machine reports to, and moving it to the hub's new address (2026-12-09). Installed as `ssai-hub`.
#
#   ssai-hub                       where this machine reports, and which hub it trusts
#   sudo ssai-hub set URL          report to the hub at URL (it must prove it is the same hub; the credential is kept)
#   sudo ssai-hub find [--scan]    look for this machine's hub now: by name, by its beacon, and with --scan the local /24
#
# Details: backend/agents/hub_finder.py.
set -euo pipefail
SELF="$(readlink -f "${BASH_SOURCE[0]}")"
REPO="$(cd "$(dirname "$SELF")/.." && pwd)"
PY="$REPO/swarmsentinel-env/bin/python3"
[ -x "$PY" ] || PY=python3
case "${1:-}" in -h|--help|help) sed -n '2,8p' "$SELF" | sed 's/^# \{0,1\}//'; exit 0 ;; esac
cd "$REPO/backend"
DATA_DIR="$REPO" PYTHONPATH="$REPO/backend" exec "$PY" agents/hub_finder.py "$@"
