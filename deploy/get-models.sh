#!/usr/bin/env bash
# Put local AI models on THIS machine over the internet, sized to its memory, and put them on the panel.
#
#   sudo deploy/get-models.sh                      pick models by this machine's memory, install Ollama, pull them, switch them on
#   sudo deploy/get-models.sh --dry-run            say what it would do and change nothing
#   sudo deploy/get-models.sh --models "gemma4:12b"         choose the models yourself
#   sudo deploy/get-models.sh --user NAME          the account SwarmSentinel runs as (default: the user who ran sudo)
#
# Use this on a normal connected machine. (deploy/local-ai.sh is the offline twin: it copies models from a USB kit.)
# Needs internet for the Ollama program and for each model (several GB). Safe to run again: models already there are kept.
# Models listen on 127.0.0.1 only, so they are never reachable from the network.
set -euo pipefail
say() { printf '\n== %s\n' "$*"; }
die() { echo "ERROR: $*" >&2; exit 1; }

DRY=0 MODELS="" USER_NAME="${SUDO_USER:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1; shift ;;
    --models) MODELS="${2:-}"; shift 2 ;;
    --user) USER_NAME="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done
[ "$(id -u)" = 0 ] || die "run with sudo"
[ -n "$USER_NAME" ] || die "cannot tell which account SwarmSentinel runs as; pass --user NAME"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# ── how much memory? (the smaller of the machine's memory and any container limit, like the capability check) ──
ram_gb() {
  local kb limit
  kb=$(awk '/MemTotal/ {print $2}' /proc/meminfo)
  limit=$(cat /sys/fs/cgroup/memory.max 2>/dev/null || echo max)
  if [ "$limit" != max ] && [ "$limit" -lt $((kb * 1024)) ] 2>/dev/null; then kb=$((limit / 1024)); fi
  echo $((kb / 1024 / 1024))
}
RAM=$(ram_gb)
FREE_GB=$(df -BG --output=avail "$REPO" | tail -1 | tr -dc '0-9')

# ── which models? Only ones that measured well (2026-12-14). Mistral used to be picked as a third local voice, but it hedged
# on nearly everything (strict recall 20%, measured 2026-09-19) and config/ai_models.json says to keep it off; under the
# majority rule a hedger pushes verdicts toward "suspicious". gemma4:12b measured best of the local models (F1 96.4 on 80
# indicators, 2026-10-15). hermes3 catches a lot but raises false alarms, so it is the second voice, not the first.
# Two local voices plus one free cloud voice (Groq) make the panel's minimum of 3. With no cloud key, verdicts say
# "degraded" until a third voice is added: that is the honest label, not a fault.
if [ -z "$MODELS" ]; then
  if   [ "$RAM" -ge 15 ]; then MODELS="gemma4:12b hermes3"             # about 12 GB of disk, one in memory at a time
  elif [ "$RAM" -ge 8 ];  then MODELS="hermes3"                        # about 5 GB of disk; gemma4:12b needs more memory than this
  else die "only $RAM GB of memory: too little for a useful local model. Use free cloud keys instead (Settings, AI models and API keys)"
  fi
fi
NEED_GB=$(( $(echo "$MODELS" | wc -w) * 8 + 4 ))
say "this machine: ${RAM} GB memory, ${FREE_GB} GB free disk. Models: $MODELS (needs about ${NEED_GB} GB)"
[ "$FREE_GB" -ge "$NEED_GB" ] || die "not enough free disk: have ${FREE_GB} GB, need about ${NEED_GB} GB"
if [ "$DRY" = 1 ]; then echo "[dry-run] would install Ollama if missing, pull: $MODELS, then switch them on for the panel"; exit 0; fi

# ── the Ollama program: its own official installer, downloaded to a file first so it can be read ──
if ! command -v ollama >/dev/null; then
  say "installing Ollama (official installer from ollama.com)"
  TMP="$(mktemp)"; trap 'rm -f "$TMP"' EXIT
  curl -fsSL https://ollama.com/install.sh -o "$TMP" || die "could not download the Ollama installer (is the internet up?)"
  sh "$TMP"
fi
if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
  systemctl enable --now ollama >/dev/null 2>&1 || true
else
  die "this machine has no systemd, so Ollama cannot be kept running here. On WSL2, enable systemd first (deploy/install-windows.ps1 does)"
fi
for _ in $(seq 1 30); do curl -fsS -m 2 http://127.0.0.1:11434/api/tags >/dev/null 2>&1 && break; sleep 1; done
curl -fsS -m 2 http://127.0.0.1:11434/api/tags >/dev/null 2>&1 || die "Ollama did not start: check 'journalctl -u ollama'"

# ── the models ──
for m in $MODELS; do
  say "pulling $m (this can take several minutes)"
  ollama pull "$m" || die "could not pull $m"
done

# ── put them on the panel (only installed models that config/ai_models.json describes; never touches cloud settings) ──
say "switching the installed models on for the panel"
sudo -u "$USER_NAME" "$REPO/swarmsentinel-env/bin/python3" "$REPO/backend/tools/enable_local_models.py"
if systemctl is-active --quiet ssai-agents 2>/dev/null; then systemctl restart ssai-agents; fi
say "done. Settings, then the Protection level card, shows the level this machine reached."
