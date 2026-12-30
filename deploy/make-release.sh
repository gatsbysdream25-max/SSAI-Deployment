#!/usr/bin/env bash
# Build the downloadable SwarmSentinel package from a commit: one .tar.gz a customer unpacks and installs, with no
# access to this repository and no git history (only the files of that commit, minus what .gitattributes marks
# export-ignore: ledger data, internal plans, the lab's network map, legacy code).
#
#   deploy/make-release.sh                 package HEAD into dist/
#   deploy/make-release.sh --ref v0.4.0    package a tag or commit
#   deploy/make-release.sh --out /tmp/x    somewhere else
#   deploy/make-release.sh --version v0.4.0   name the version (use the same text as the GitHub release tag: installs compare it)
#
# Prints the package path and its SHA-256 (also written next to it), and signs it with SSAI_RELEASE_SIGNING_KEY when set
# (required once deploy/release-signers lists a key). Install on a fresh machine:
#   tar xzf swarmsentinel-<version>.tar.gz && cd SwarmSentinel && sudo deploy/install.sh
set -euo pipefail
REF=HEAD OUT="" NAME=""
while [ $# -gt 0 ]; do
  case "$1" in
    --ref) REF="${2:-}"; shift 2 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    --version) NAME="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,14p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
git rev-parse --verify --quiet "$REF^{commit}" >/dev/null || { echo "no such commit: $REF" >&2; exit 1; }
SHA="$(git rev-parse --short=12 "$REF")"
VERSION="${NAME:-$(git describe --tags --always "$REF" 2>/dev/null || echo "$SHA")}"
case "$VERSION" in *[!A-Za-z0-9._-]*) echo "the version may only use letters, digits, dot, dash and underscore" >&2; exit 2 ;; esac
OUT="${OUT:-$REPO/dist}"
mkdir -p "$OUT"
PKG="$OUT/swarmsentinel-$VERSION.tar.gz"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
printf '%s\n' "$VERSION ($SHA)" > "$tmp/VERSION"          # read by lineage.code_version() when there is no .git
git show "$REF:backend/app.py" | sha256sum | cut -d" " -f1 > "$tmp/RELEASE-SHA256"    # lets the file watcher tell an update from tampering
git -c core.autocrlf=false -c core.eol=lf archive --format=tar --prefix=SwarmSentinel/ "$REF" > "$tmp/pkg.tar"
tar --transform 's,^,SwarmSentinel/,' -C "$tmp" -rf "$tmp/pkg.tar" VERSION RELEASE-SHA256
gzip -9n < "$tmp/pkg.tar" > "$PKG"

# Never ship a secret or the lab's own data by accident: refuse if the package carries any of these.
bad="$(tar tzf "$PKG" | grep -E '(^|/)\.env$|\.db$|/instance/|known_threats\.json|Topography|\.pem$|id_rsa' || true)"
if [ -n "$bad" ]; then
  rm -f "$PKG"
  echo "refusing: the package would contain:" >&2
  echo "$bad" >&2
  exit 1
fi
( cd "$OUT" && sha256sum "$(basename "$PKG")" > "$(basename "$PKG").sha256" )
echo "$PKG"
cat "$PKG.sha256"
# Signing. Once deploy/release-signers lists a key, installs refuse an unsigned package (update-package.sh verify_signature), so a
# release built from such a commit must be signed: SSAI_RELEASE_SIGNING_KEY=<private key file> writes <package>.sig.
signers_listed=0
if git show "$REF:deploy/release-signers" > "$tmp/release-signers" 2>/dev/null && grep -qvE '^[[:space:]]*(#|$)' "$tmp/release-signers"; then
  signers_listed=1
fi
rm -f "$PKG.sig"
if [ -n "${SSAI_RELEASE_SIGNING_KEY:-}" ]; then
  ssh-keygen -Y sign -f "$SSAI_RELEASE_SIGNING_KEY" -n ssai-release "$PKG" >/dev/null
  if [ "$signers_listed" = 1 ] && ! ssh-keygen -Y verify -f "$tmp/release-signers" -I ssai-release -n ssai-release \
       -s "$PKG.sig" < "$PKG" >/dev/null 2>&1; then
    rm -f "$PKG" "$PKG.sha256" "$PKG.sig"
    echo "refusing: the signing key is not the one deploy/release-signers lists, so installs would refuse this package" >&2
    exit 1
  fi
  echo "$PKG.sig"
elif [ "$signers_listed" = 1 ]; then
  rm -f "$PKG" "$PKG.sha256"
  echo "refusing: deploy/release-signers lists a key, so installs refuse unsigned packages; set SSAI_RELEASE_SIGNING_KEY" >&2
  exit 1
fi
# The one-line installer is attached to every release beside the package (people run it before they have anything else).
git -C "$REPO" show "$REF:deploy/get-ssai.sh" > "$OUT/get-ssai.sh"
echo "$OUT/get-ssai.sh"
