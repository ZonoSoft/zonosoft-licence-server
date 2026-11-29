#!/usr/bin/env bash
# Installs or updates ZonoSoft's own ZonoSoft HR Server on this machine, for ZonoSoft's own staff and testing only
# (customers run their own; their data is never kept here). Run as root by install.sh and by the updater.
# The package arrives encrypted and signed by ZonoSoft through deploy/import-downloads.sh, into a folder only root
# can read. The server runs as its own user, on this machine only (port 5090), behind Caddy at $DOMAIN.
set -euo pipefail
PKGS=/var/lib/zonosoft-hr-packages
APP=/opt/zonosoft-hr-server
DATA=/var/lib/zonosoft-hr-server
ETC=/etc/zonosoft-hr-server
LETC=/etc/zonosoft-licence
DOMAIN="${HR_DOMAIN:-hr.administration.zonosoft.co.uk}"
PORT=5090
RUNAS=zonosoft-hr
BACKUPS=/var/backups/zonosoft-hr-server

[ "$(id -u)" = 0 ] || { echo "Run this as root."; exit 1; }
pkg=$(ls -1 "$PKGS"/ZonoSoftHRServer-v*-linux-x64.tar.gz 2>/dev/null | sort -V | tail -1 || true)
[ -n "$pkg" ] || exit 0
sha=$(cat "$pkg.sha256")
version=$(basename "$pkg" | sed -E 's/^ZonoSoftHRServer-v([0-9.]+)-linux-x64\.tar\.gz$/\1/')

if [ "$(cat "$APP/.package" 2>/dev/null || true)" != "$sha" ]; then
  echo "== Installing ZonoSoft HR Server $version for $DOMAIN"
  tmp=$(mktemp -d)
  tar -xzf "$pkg" -C "$tmp" --no-same-owner
  dir=$(find "$tmp" -mindepth 1 -maxdepth 1 -type d | head -1)
  if [ -z "$dir" ] || [ ! -f "$dir/zonosoft-hr-server" ] || [ ! -f "$dir/zonosoft-hr-server.service" ]; then
    echo "!! The ZonoSoft HR Server package is damaged; not installed"; rm -rf "$tmp"; exit 1
  fi
  id "$RUNAS" >/dev/null 2>&1 || useradd --system --home "$DATA" --shell /usr/sbin/nologin "$RUNAS"
  install -d -m 0700 -o "$RUNAS" -g "$RUNAS" "$DATA"
  install -d -m 0750 -o root -g "$RUNAS" "$ETC"
  # Settings: listen on this machine only; Caddy gives it https and passes on who the visitor is
  cat > "$ETC/server.env" <<ENV
# Written by deploy/install-hr-server.sh (changes here are replaced at the next update)
Urls=http://127.0.0.1:$PORT
BehindProxy=true
DataFolder=$DATA
ENV
  chown root:"$RUNAS" "$ETC/server.env"; chmod 0640 "$ETC/server.env"

  systemctl stop zonosoft-hr-server 2>/dev/null || true
  rm -rf "$APP.new"; install -d -m 0755 "$APP.new"
  find "$dir" -maxdepth 1 -type f ! -name 'install-*' ! -name '*.service' ! -name 'Dockerfile' -exec install -m 0644 {} "$APP.new/" \;
  chmod 0755 "$APP.new/zonosoft-hr-server"
  rm -rf "$APP.old"; [ -d "$APP" ] && mv "$APP" "$APP.old"; mv "$APP.new" "$APP"
  install -m 0644 "$dir/zonosoft-hr-server.service" /etc/systemd/system/zonosoft-hr-server.service
  rm -rf "$tmp"
  echo "$sha" > "$APP/.package"
  systemctl daemon-reload
  systemctl enable -q zonosoft-hr-server
  systemctl restart zonosoft-hr-server
  # A new server writes its setup token when it first starts
  for _ in $(seq 1 30); do
    [ -f "$DATA/server.json" ] || [ -f "$DATA/setup-token.txt" ] && break
    sleep 1
  done
  if ! curl -fsS -m 5 "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && [ -d "$APP.old" ]; then
    echo "!! ZonoSoft HR Server $version didn't answer; putting the previous version back"
    systemctl stop zonosoft-hr-server || true
    rm -rf "$APP"; mv "$APP.old" "$APP"
    systemctl restart zonosoft-hr-server || true
  fi

  # A nightly backup (the service stops for a few seconds so the copy is complete), kept for 30 days, root only
  cat > /etc/cron.daily/zonosoft-hr-server-backup <<CRON
#!/bin/sh
install -d -m 0700 $BACKUPS
systemctl stop zonosoft-hr-server
tar -czf $BACKUPS/zonosoft-hr-server-\$(date +%F).tar.gz -C $DATA . 2>/dev/null
systemctl start zonosoft-hr-server
chmod 0600 $BACKUPS/*.tar.gz
find $BACKUPS -name '*.tar.gz' -mtime +30 -delete
CRON
  chmod 0755 /etc/cron.daily/zonosoft-hr-server-backup
fi

# For the licence admin page: the address, version, whether it's running and, until it's set up, the setup token
# (readable only by root and the licence service)
SERVER_IP=$(hostname -I | awk '{print $1}')
address=""
if getent ahostsv4 "$DOMAIN" | awk '{print $1}' | grep -qx "$SERVER_IP"; then address="https://$DOMAIN"; fi
running=no; systemctl is-active -q zonosoft-hr-server && running=yes
printf 'address=%s\nversion=%s\nrunning=%s\nchecked=%s\n' "$address" "$version" "$running" "$(date -u +%FT%TZ)" > "$LETC/hr-server.txt.new"
chown root:zonosoft "$LETC/hr-server.txt.new"; chmod 0640 "$LETC/hr-server.txt.new"; mv "$LETC/hr-server.txt.new" "$LETC/hr-server.txt"
if [ -f "$DATA/setup-token.txt" ]; then
  install -o root -g zonosoft -m 0640 "$DATA/setup-token.txt" "$LETC/hr-setup-token"
else
  rm -f "$LETC/hr-setup-token"
fi
