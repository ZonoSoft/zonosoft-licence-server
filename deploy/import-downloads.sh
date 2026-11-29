#!/usr/bin/env bash
# Brings new app installers onto the server for the website's Download page.
# Builds are published on the repository's "dist" branch encrypted to this server's import key (RSA-OAEP wrapped
# AES-256), so only this server can read them; GitHub never holds a readable copy. Run as root (the updater does).
set -euo pipefail
REPO="https://github.com/ZonoSoft/zonosoft-licence-server.git"
DIST=/opt/zonosoft-licence/dist
KEY=/etc/zonosoft-licence/import.key
# ZonoSoft's release signing public key: a build is only put on the Download page with ZonoSoft's signature on it
RELEASE_PUB=/etc/zonosoft-licence/release.pub
DL=/var/lib/zonosoft-licence/downloads
RUNAS=zonosoft
# ZonoSoft's own ZonoSoft HR Server package: root only, never on the Download page (deploy/install-hr-server.sh)
PKGS=/var/lib/zonosoft-hr-packages
[ -f "$KEY" ] || exit 0
git ls-remote --exit-code --heads "$REPO" dist >/dev/null 2>&1 || exit 0
if [ -d "$DIST/.git" ]; then
  git -C "$DIST" fetch -q --depth 1 origin dist && git -C "$DIST" reset -q --hard origin/dist
else
  rm -rf "$DIST"; git clone -q --depth 1 --branch dist --single-branch "$REPO" "$DIST"
fi
[ -f "$DIST/dist/manifest.txt" ] || exit 0
install -d -o "$RUNAS" -g "$RUNAS" -m 0750 "$DL"
[ -f "$RELEASE_PUB" ] || { echo "!! No release signing key installed: builds can't be checked, so none were imported"; exit 0; }
while read -r sha name sig; do
  [[ "$name" =~ ^(ZonoSoftHR|Shifenza)[A-Za-z0-9._-]+$ ]] || continue
  [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || continue
  [[ "${sig:-}" =~ ^[A-Za-z0-9+/=]+$ ]] || { echo "!! $name has no release signature, so it wasn't imported"; continue; }
  dest="$DL"; owner="$RUNAS"
  if [[ "$name" =~ ^ZonoSoftHRServer- ]]; then install -d -m 0700 "$PKGS"; dest="$PKGS"; owner=root; fi
  if [ -f "$dest/$name" ] && [ "$(cat "$dest/$name.sha256" 2>/dev/null)" = "$sha" ]; then continue; fi
  tmp=$(mktemp -d)
  printf '%s' "$sig" | base64 -d > "$tmp/sig" 2>/dev/null || true
  if ! printf 'ZonoSoftHR release %s %s' "$name" "$sha" | openssl dgst -sha256 -verify "$RELEASE_PUB" -signature "$tmp/sig" >/dev/null 2>&1; then
    echo "!! $name isn't signed by ZonoSoft, so it wasn't imported"
    rm -rf "$tmp"
    continue
  fi
  if openssl pkeyutl -decrypt -inkey "$KEY" -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 \
       -in "$DIST/dist/$name.key.enc" -out "$tmp/k" 2>/dev/null \
     && openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 -in "$DIST/dist/$name.enc" -out "$tmp/f" -pass "file:$tmp/k" 2>/dev/null \
     && [ "$(sha256sum "$tmp/f" | cut -d' ' -f1)" = "$sha" ]; then
    install -o "$owner" -g "$owner" -m 0640 "$tmp/f" "$dest/$name"
    echo "$sha" > "$dest/$name.sha256"; chown "$owner:$owner" "$dest/$name.sha256"
    echo "$sig" > "$dest/$name.sig"; chown "$owner:$owner" "$dest/$name.sig"
    echo "== Imported $name"
  else
    echo "!! $name couldn't be imported (wrong key or damaged file)"
  fi
  rm -rf "$tmp"
done < "$DIST/dist/manifest.txt"
