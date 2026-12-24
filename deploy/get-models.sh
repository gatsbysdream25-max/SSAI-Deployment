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

# ── which models? Three from three different makers, so the panel reaches a full verdict with no cloud key. All of them passed the
# voter exam (backend/config/ai_exam_results.json, 2026-12-24; a test checks this list against it). All three are asked at once and the
# panel waits 150 s: on 4 processor threads without a graphics card gemma4:e2b, granite4.1:3b and qwen3.5:4b took 45 to 71 s per
# finding. olmo-3 is more accurate than granite but took up to 121 s that way, and gemma4:12b about 97 s alone, so both need a card.
GPU_GB=$(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits 2>/dev/null | head -1 | awk '{print int($1/1000)}' || true)
GPU_GB=${GPU_GB:-0}
if [ -z "$MODELS" ]; then
  if   [ "$RAM" -ge 15 ] && [ "$GPU_GB" -ge 8 ]; then MODELS="gemma4:12b olmo-3:7b-instruct qwen3.5:4b"   # 15 GB of disk
  elif [ "$RAM" -ge 7 ];  then MODELS="gemma4:e2b granite4.1:3b qwen3.5:4b"                               # 10 GB
  elif [ "$RAM" -ge 4 ];  then MODELS="granite4.1:3b"                                                   # 2 GB; add free cloud keys
  else die "only $RAM GB of memory: too little for a useful local model. Use free cloud keys instead (Settings, AI models and API keys)"
  fi
fi
NEED_GB=$(( $(echo "$MODELS" | wc -w) * 5 + 4 ))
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

# ── one model in memory at a time on a small machine ──
# The panel asks all its models at once and Ollama loads as many as it thinks fit. With 8 GB that is too many: Linux then kills
# Ollama for lack of memory and no finding gets a verdict (seen 2026-12-24 on a fresh 8 GB Ubuntu). One at a time is slower and works;
# the offline setup (deploy/systemd/ssai-ollama.service.in) does the same. A value you set yourself is left alone.
DROPIN=/etc/systemd/system/ollama.service.d/swarmsentinel.conf
if [ "$RAM" -lt 15 ] && ! systemctl show ollama -p Environment | grep -q OLLAMA_MAX_LOADED_MODELS; then
  say "small machine: telling Ollama to keep one model in memory at a time ($DROPIN)"
  mkdir -p "$(dirname "$DROPIN")"
  printf '# Written by SwarmSentinel deploy/get-models.sh: this machine has too little memory for several models at once.\n[Service]\nEnvironment=OLLAMA_MAX_LOADED_MODELS=1\n' > "$DROPIN"
  systemctl daemon-reload
  systemctl restart ollama
  for _ in $(seq 1 30); do curl -fsS -m 2 http://127.0.0.1:11434/api/tags >/dev/null 2>&1 && break; sleep 1; done
fi

# ── the models ──
for m in $MODELS; do
  say "pulling $m (this can take several minutes)"
  ollama pull "$m" || die "could not pull $m"
done

# ── put them on the panel (only models that passed the voter exam; never touches cloud settings) ──
say "switching the installed models on for the panel"
sudo -u "$USER_NAME" "$REPO/swarmsentinel-env/bin/python3" "$REPO/backend/tools/enable_local_models.py"
for m in $MODELS; do              # a model the project has not examined takes the exam here (minutes to an hour) and votes if it passes
  if ! grep -qF "\"model\": \"$m\"" "$REPO/backend/config/ai_exam_results.json"; then
    say "examining $m: it votes only if it passes"
    sudo -u "$USER_NAME" "$REPO/swarmsentinel-env/bin/python3" "$REPO/backend/tools/ai_voters.py" add "$m" || true
  fi
done
if systemctl is-active --quiet ssai-agents 2>/dev/null; then systemctl restart ssai-agents; fi
say "done. Settings, then the Protection level card, shows the level this machine reached."
