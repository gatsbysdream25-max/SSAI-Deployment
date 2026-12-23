#!/usr/bin/env bash
# SwarmSentinel one-line installer for Linux. Downloads the newest published release, checks it, unpacks it, and runs
# deploy/install.sh on it. Nothing needs to be cloned or edited first.
#
# A fresh machine may not have curl, which this line itself needs. Install it first:  sudo apt install -y curl
#
#   curl -fsSL https://github.com/gatsbysdream25-max/SSAI-Deployment/releases/latest/download/get-ssai.sh | sudo bash
#       a hub: dashboard + API + agents on this machine (the new admin password is shown once at the end)
#   curl -fsSL .../get-ssai.sh | sudo bash -s -- --role node --hub-url http://HUB:5000 --enroll-code XXXX-XXXX-XXXX-XXXX
#       an extra machine that reports to a hub (the code comes from Settings -> Machines on the hub)
#
# Options for this script (everything else is handed to deploy/install.sh unchanged; see its --help):
#   --dir DIR        where to unpack (default: SwarmSentinel in the home folder of the user who ran sudo)
#   --version TAG    install this release instead of the newest one (for example v0.1.5)
#   --signer KEY     the publisher's release key ("ssh-ed25519 AAAA...") that you got from them separately: the release must be
#                    signed with it, and must list it for its own later updates (also read from SSAI_RELEASE_SIGNER)
#   -h, --help       this text
#
# Private repository: put a read-only GitHub access token in SSAI_UPDATE_TOKEN (sudo keeps it with --preserve-env). The files are then
# fetched through GitHub's API, the token is saved owner-only in DIR/.update-token so deploy/update.sh can use it later, and it
# is never printed or put on a command line. Typing it so it is not kept in your shell history:
#   read -rsp "GitHub token: " SSAI_UPDATE_TOKEN; export SSAI_UPDATE_TOKEN
#   printf 'Authorization: Bearer %s\n' "$SSAI_UPDATE_TOKEN" | curl -fsSL -H @- -H "Accept: application/vnd.github.raw" \
#     https://api.github.com/repos/gatsbysdream25-max/SSAI-Deployment/contents/deploy/get-ssai.sh | sudo --preserve-env=SSAI_UPDATE_TOKEN bash
#
# What it checks: the package is downloaded over https, its SHA-256 must match the checksum published beside it, it must look
# like SwarmSentinel and carry the version it claims, and its file paths must stay inside its own folder. The checksum proves
# the download is whole and is the file that was published; it does not prove WHO published it. That needs --signer, a key you got
# from the publisher some other way (their site, a call, a printed sheet): a key read from the release page proves nothing if that
# page was taken over. Without --signer, the fingerprint of the key the release trusts for updates is shown, to compare with theirs.
# Run again any time: if this version is already unpacked in DIR it just re-runs the installer there, which repairs or finishes it.
set -euo pipefail

SLUG="${SSAI_UPDATE_REPO:-gatsbysdream25-max/SSAI-Deployment}"
VALID_TAG='^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
VALID_TOKEN='^[A-Za-z0-9_-]{20,255}$'
TOKEN="${SSAI_UPDATE_TOKEN:-}"
VALID_KEY='^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/]+={0,3}$'

say() { printf '\033[1m==>\033[0m %s\n' "$*"; }
die() { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

# Everything below is in functions and the last line calls main: when this script is piped from curl, bash must have read the
# whole of it before anything runs, so a download cut short can never run half an installer.

show_help() { sed -n '2,23p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' || true; }

parse_arguments() {
  DIR="" WANT_TAG="" PASS_ON=() PRIVATE=0 SIGNER="${SSAI_RELEASE_SIGNER:-}"
  while [ $# -gt 0 ]; do
    case "$1" in
      --dir) DIR="${2:-}"; [ -n "$DIR" ] || die "--dir needs a folder"; shift 2 ;;
      --version) WANT_TAG="${2:-}"; shift 2 ;;
      --signer) SIGNER="${2:-}"; [ -n "$SIGNER" ] || die "--signer needs the release key"; shift 2 ;;
      -h|--help) show_help; exit 0 ;;
      *) PASS_ON+=("$1"); shift ;;
    esac
  done
}

# Installing services needs root. A trial run (--dry-run) or an install without services (--no-systemd) does not.
check_privileges() {
  local uid="${SSAI_GET_UID:-$(id -u)}" arg
  [ "$uid" = 0 ] && return 0
  for arg in ${PASS_ON[@]+"${PASS_ON[@]}"}; do
    case "$arg" in --no-systemd|--dry-run) return 0 ;; esac
  done
  die "this installs services, so it needs root. Run it as:  curl -fsSL <this script's address> | sudo bash -s -- <options>"
}

check_tools() {
  local tool
  for tool in curl tar sha256sum awk sed grep; do
    command -v "$tool" >/dev/null || die "$tool is not installed (Debian/Ubuntu: sudo apt-get install -y curl)"
  done
  if [ -n "$TOKEN" ]; then
    printf '%s' "$TOKEN" | grep -Eq "$VALID_TOKEN" || die "SSAI_UPDATE_TOKEN does not look like a GitHub access token (letters, digits, - and _ only)"
    command -v python3 >/dev/null || die "python3 is needed to read the private release (Debian/Ubuntu: sudo apt-get install -y python3)"
  fi
  if [ -n "$SIGNER" ]; then
    SIGNER="$(key_of "$SIGNER")"
    printf '%s' "$SIGNER" | grep -Eq "$VALID_KEY" || die "--signer does not look like an OpenSSH public key (ssh-ed25519 AAAA...)"
    command -v ssh-keygen >/dev/null || die "--signer needs ssh-keygen to check the signature (Debian/Ubuntu: sudo apt-get install -y openssh-client)"
  fi
}

# key_of TEXT: "type base64" out of a public key line, an allowed-signers line or a .pub file's text (comments dropped).
key_of() {
  printf '%s\n' "$1" | awk '!/^[[:space:]]*#/ { for (i = 1; i < NF; i++) if ($i ~ /^(ssh-|ecdsa-)/) { print $i, $(i + 1); exit } }'
}

# verify_signature: with --signer, the package must carry a signature made with that key, or nothing is installed.
verify_signature() {
  [ -n "$SIGNER" ] || return 0
  local name="swarmsentinel-$TAG.tar.gz.sig" sig_url
  if [ "$PRIVATE" = 1 ]; then
    sig_url="$(asset_url "$name")"
    [ -n "$sig_url" ] || die "the release has no $name attached, so who published it cannot be checked; nothing was installed"
  else
    sig_url="$BASE/$name"
  fi
  fetch "$sig_url" "$WORK/package.sig" || die "the release has no signature ($name) or it could not be downloaded; nothing was installed"
  printf 'ssai-release namespaces="ssai-release" %s\n' "$SIGNER" > "$WORK/signers"
  ssh-keygen -Y verify -f "$WORK/signers" -I ssai-release -n ssai-release -s "$WORK/package.sig" < "$WORK/package.tar.gz" >/dev/null 2>&1 \
    || die "the package is not signed with the key given by --signer; nothing was installed"
  say "signature valid: signed with the key you gave"
}

# check_release_key: the key(s) the unpacked package trusts for its own later updates (deploy/release-signers). With --signer that
# key must be among them, or updates would be checked against some other key. Without it, show the fingerprints to compare.
check_release_key() {
  local signers="$NEW/deploy/release-signers" listed
  listed="$( [ -f "$signers" ] && grep -vE '^[[:space:]]*(#|$)' "$signers" | while IFS= read -r line; do key_of "$line"; done || true)"
  if [ -n "$SIGNER" ]; then
    grep -qxF "$SIGNER" <<< "$listed" \
      || die "the package does not list the key given by --signer in deploy/release-signers, so its updates would not be checked against it; nothing was installed"
    return 0
  fi
  if [ -z "$listed" ]; then
    say "this release does not use a signing key (checked by checksum only)"
  elif command -v ssh-keygen >/dev/null; then
    printf '%s\n' "$listed" | while IFS= read -r key; do
      say "updates will only be accepted if signed by $(printf '%s\n' "$key" | ssh-keygen -l -f - 2>/dev/null | awk '{print $2}'); compare it with the publisher's fingerprint (or install with --signer)"
    done
  fi
}

# default_folder: SwarmSentinel in the home folder of the person who ran sudo (so they can read and update it).
default_folder() {
  local owner="${SUDO_USER:-$(id -un)}" home
  home="$(getent passwd "$owner" | cut -d: -f6)"
  [ -n "$home" ] || home="$HOME"
  printf '%s/SwarmSentinel' "$home"
}

# fetch URL FILE: download over https. Tests point the check at local files and say so with SSAI_UPDATE_API.
fetch() {
  local protocols='=https'
  [ -z "${SSAI_UPDATE_API:-}" ] || protocols='=https,file'
  if [ -n "$TOKEN" ] && [[ "$1" == https://api.github.com/* ]]; then        # the token goes to curl on stdin and only to GitHub's API
    printf 'header = "Authorization: Bearer %s"\nheader = "Accept: application/octet-stream"\n' "$TOKEN" \
      | curl -fsSL --proto "$protocols" -m 900 -K - -o "$2" "$1"
  else
    curl -fsSL --proto "$protocols" -m 900 -o "$2" "$1"
  fi
}

# asset_url NAME: the API address of one file attached to the release read into $WORK/release.json (private repositories only).
asset_url() {
  python3 -c 'import json,sys
r = json.load(open(sys.argv[1]))
print(next((a["url"] for a in r.get("assets", []) if a.get("name") == sys.argv[2]), ""))' "$WORK/release.json" "$1"
}

# find_tag: which release to install. Sets TAG and BASE (the address its files are under).
find_tag() {
  local api
  if [ -n "$TOKEN" ] && [ -z "${SSAI_UPDATE_API:-}" ]; then
    # A private release has no public download address: read it (the newest, or the one asked for) and use its files' API addresses.
    if [ -n "$WANT_TAG" ]; then api="https://api.github.com/repos/$SLUG/releases/tags/$WANT_TAG"
    else api="https://api.github.com/repos/$SLUG/releases/latest"; fi
    fetch "$api" "$WORK/release.json" || die "could not read the release from GitHub (is the access token right and allowed to read $SLUG?)"
    TAG="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$WORK/release.json" | head -1)"
    PRIVATE=1
  elif [ -n "$WANT_TAG" ]; then
    TAG="$WANT_TAG"
  else
    api="${SSAI_UPDATE_API:-https://api.github.com/repos/$SLUG/releases/latest}"
    fetch "$api" "$WORK/release.json" || die "could not read the newest release from $api (no internet, or none is published yet)"
    TAG="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$WORK/release.json" | head -1)"
  fi
  printf '%s' "$TAG" | grep -Eq "$VALID_TAG" || die "the release has no usable version tag ('$TAG')"
  BASE="${SSAI_GET_BASE:-https://github.com/$SLUG/releases/download/$TAG}"
}

download_and_check() {
  local name="swarmsentinel-$TAG.tar.gz" expected actual
  say "downloading SwarmSentinel $TAG"
  if [ "$PRIVATE" = 1 ]; then
    local pkg_url sum_url
    pkg_url="$(asset_url "$name")"; sum_url="$(asset_url "$name.sha256")"
    [ -n "$pkg_url" ] && [ -n "$sum_url" ] || die "the release has no $name (and $name.sha256) attached"
    fetch "$pkg_url" "$WORK/package.tar.gz" || die "download of $name failed"
    fetch "$sum_url" "$WORK/package.sha256" || die "download of the checksum file failed"
  else
    fetch "$BASE/$name" "$WORK/package.tar.gz" || die "download of $name failed"
    fetch "$BASE/$name.sha256" "$WORK/package.sha256" || die "download of the checksum file failed"
  fi
  expected="$(awk '{print $1; exit}' "$WORK/package.sha256")"
  actual="$(sha256sum "$WORK/package.tar.gz" | awk '{print $1}')"
  [ -n "$expected" ] && [ "$expected" = "$actual" ] || die "the download does not match its published checksum; nothing was installed"
  say "checksum matches"
}

unpack_and_inspect() {
  # Listed to a file first: with `tar | grep -q`, grep stops at the first bad path, tar dies of the closed pipe, and
  # pipefail turned that into "no bad path found", so a large package with one early got through this check.
  tar tzf "$WORK/package.tar.gz" > "$WORK/listing" || die "the package cannot be read (damaged?); nothing was installed"
  if grep -qE '(^/|(^|/)\.\.(/|$))' "$WORK/listing"; then
    die "the package contains paths that point outside its own folder; refusing it"
  fi
  mkdir -p "$WORK/new"
  tar xzf "$WORK/package.tar.gz" -C "$WORK/new"
  NEW="$WORK/new/SwarmSentinel"
  [ -f "$NEW/backend/app.py" ] && [ -f "$NEW/deploy/install.sh" ] && [ -f "$NEW/VERSION" ] \
    || die "the package does not look like SwarmSentinel; nothing was installed"
  [ "$(awk '{print $1; exit}' "$NEW/VERSION")" = "$TAG" ] \
    || die "the package says it is version $(awk '{print $1; exit}' "$NEW/VERSION"), not $TAG; refusing it"
}

# place_files: put the package at DIR, or reuse DIR when this exact version is already there (a repair or a second try).
place_files() {
  if [ -f "$DIR/backend/app.py" ]; then
    if [ "$(awk '{print $1; exit}' "$DIR/VERSION" 2>/dev/null)" = "$TAG" ]; then
      say "$TAG is already unpacked in $DIR; running the installer there again"
      return 0
    fi
    die "$DIR already holds SwarmSentinel ($(awk '{print $1; exit}' "$DIR/VERSION" 2>/dev/null || echo unknown)). To update it run: bash $DIR/deploy/update.sh"
  fi
  [ ! -e "$DIR" ] || [ -z "$(ls -A "$DIR" 2>/dev/null)" ] || die "$DIR exists and is not empty; choose another folder with --dir"
  mkdir -p "$(dirname "$DIR")"
  rmdir "$DIR" 2>/dev/null || true
  mv "$NEW" "$DIR"
  ( cd "$DIR" && find . -type f | sed 's,^\./,,' | sort ) > "$DIR/.release-files"      # lets the updater remove files a later release drops
  local owner="${SUDO_USER:-}"
  if [ "${SSAI_GET_UID:-$(id -u)}" = 0 ] && [ -n "$owner" ] && [ "$owner" != root ]; then chown -R "$owner:" "$DIR"; fi
  say "unpacked to $DIR"
}

# keep_token: save the access token beside the install (owner-only) so deploy/update.sh can fetch later releases of a private repository.
keep_token() {
  [ -n "$TOKEN" ] || return 0
  ( umask 077; printf '%s\n' "$TOKEN" > "$DIR/.update-token" )
  local owner="${SUDO_USER:-}"
  if [ "${SSAI_GET_UID:-$(id -u)}" = 0 ] && [ -n "$owner" ] && [ "$owner" != root ]; then chown "$owner:" "$DIR/.update-token"; fi
  say "saved the access token in $DIR/.update-token (readable only by its owner)"
}

main() {
  parse_arguments "$@"
  check_privileges
  check_tools
  WORK="$(mktemp -d)"
  trap 'rm -rf "$WORK"' EXIT
  [ -n "$DIR" ] || DIR="$(default_folder)"
  find_tag
  download_and_check
  verify_signature
  unpack_and_inspect
  check_release_key
  place_files
  keep_token
  say "running the installer"
  bash "$DIR/deploy/install.sh" ${PASS_ON[@]+"${PASS_ON[@]}"}
}

main "$@"
