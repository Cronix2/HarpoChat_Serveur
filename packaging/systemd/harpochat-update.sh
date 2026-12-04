#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Automatic node update, run by harpochat-update.timer (docs/operators/services.md).
#
# 1. Finds the latest release of the repository.
# 2. Checks that SHA256SUMS was signed by the repository's Release workflow
#    (Sigstore keyless, as scripts/verify-release.sh), then the binary's hash.
# 3. Installs it, keeping the previous binary, and restarts the nodes one
#    at a time: if one does not stay up, puts the previous binary back,
#    restarts what was restarted, and never retries that release.
#
# Pull only: the machine opens no port and holds no secret for this.
# Settings (optional) in /etc/default/harpochat-update:
#   REPO=Cronix2/HarpoChat_Serveur
#   BIN=/usr/local/bin/harpochat-server
#   SERVICES="harpochat-server harpochat-n2"   # default: every active harpochat-*.service
#   PAUSE=30                                   # seconds between two nodes
set -euo pipefail

REPO="${REPO:-Cronix2/HarpoChat_Serveur}"
BIN="${BIN:-/usr/local/bin/harpochat-server}"
PAUSE="${PAUSE:-30}"
STATE="${STATE_DIRECTORY:-/var/lib/harpochat-update}"
mkdir -p "$STATE"

log() { echo "harpochat-update: $*"; }
die() { log "$*" >&2; exit 1; }

command -v cosign >/dev/null || die "cosign absent : la signature ne peut pas être vérifiée, rien n'est installé"

case "$(uname -m)" in
  aarch64 | arm64) asset=harpochat-server-linux-aarch64 ;;
  x86_64 | amd64) asset=harpochat-server-linux-x86_64 ;;
  *) die "architecture non prise en charge : $(uname -m)" ;;
esac

# Latest release, from the redirect of /releases/latest (no API quota).
url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")"
tag="${url##*/}"
echo "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || die "dernière release illisible : $url"

installed="$(cat "$STATE/installed" 2>/dev/null || true)"
[ "$tag" = "$installed" ] && exit 0
if [ "$tag" = "$(cat "$STATE/rejected" 2>/dev/null || true)" ]; then
  exit 0 # already failed here: wait for the next release
fi
if [ -n "$installed" ] && [ "$(printf '%s\n%s\n' "$installed" "$tag" | sort -V | tail -1)" != "$tag" ]; then
  die "$tag est plus ancienne que $installed : refusée"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
base="https://github.com/$REPO/releases/download/$tag"
for f in SHA256SUMS SHA256SUMS.cosign.bundle; do
  curl -fsSL -o "$f" "$base/$f"
done
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.cosign.bundle \
  --certificate-identity-regexp "^https://github.com/$REPO/\.github/workflows/release\.yml@refs/(heads/main|tags/.+)\$" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null ||
  die "$tag : signature de SHA256SUMS invalide, rien n'est installé"
want="$(awk -v a="$asset" '$2 == a { print $1 }' SHA256SUMS)"
[ -n "$want" ] || die "$tag : $asset absent de SHA256SUMS"

# Already this binary (first run, or installed by hand): just remember it.
if [ -f "$BIN" ] && [ "$(sha256sum "$BIN" | cut -d' ' -f1)" = "$want" ]; then
  echo "$tag" >"$STATE/installed"
  log "$tag déjà en place"
  exit 0
fi

curl -fsSL -o new "$base/$asset"
[ "$(sha256sum new | cut -d' ' -f1)" = "$want" ] || die "$tag : empreinte du binaire incorrecte"
chmod 755 new
./new --version >/dev/null || die "$tag : le binaire ne se lance pas sur cette machine"

if [ -n "${SERVICES:-}" ]; then
  read -r -a units <<<"$SERVICES"
else
  mapfile -t units < <(systemctl list-units --type=service --state=active --no-legend --plain 'harpochat-*' |
    awk '{ print $1 }' | grep -v '^harpochat-update' || true)
fi

# Install: same directory then rename, so the swap is atomic. Running nodes
# keep the old file open until they restart.
[ -f "$BIN" ] && cp -p "$BIN" "$BIN.prev"
install -m 755 new "$BIN.new"
mv -f "$BIN.new" "$BIN"
log "$tag installée, redémarrage de : ${units[*]:-aucun nœud}"

# Up for 10 s, then still the same process 10 s later (no restart loop).
stays_up() {
  sleep 10
  local pid
  pid="$(systemctl show -p MainPID --value "$1")"
  sleep 10
  systemctl is-active --quiet "$1" && [ "$pid" != 0 ] &&
    [ "$(systemctl show -p MainPID --value "$1")" = "$pid" ]
}

done_units=()
for i in "${!units[@]}"; do
  u="${units[$i]}"
  [ "$i" -gt 0 ] && sleep "$PAUSE" # let the mesh see the previous node back
  systemctl restart "$u" || true
  done_units+=("$u")
  if ! stays_up "$u"; then
    log "$u ne tient pas avec $tag : retour au binaire précédent" >&2
    if [ -f "$BIN.prev" ]; then
      cp -p "$BIN.prev" "$BIN.new" && mv -f "$BIN.new" "$BIN"
      for d in "${done_units[@]}"; do systemctl restart "$d" || true; done
    fi
    echo "$tag" >"$STATE/rejected"
    exit 1
  fi
  log "$u à jour"
done

echo "$tag" >"$STATE/installed"
log "$tag en service"
