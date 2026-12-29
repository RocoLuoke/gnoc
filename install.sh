#!/usr/bin/env bash
# GNOC installer. Idempotent: safe to re-run for upgrades.
#
# Installs the collector, API, dashboard, and passphrase tool under
# /opt/gnoc, both systemd units, and /etc/gnoc/gnoc.env (created from
# gnoc.env.example only if it does not already exist).
#
# This script does NOT touch firewall rules, Nezha, billing, or any
# existing service. It does not enable or start the GNOC services;
# configure /etc/gnoc/gnoc.env first, then enable them yourself.
#
# Prerequisites (see README.md):
#   - Linux with systemd, Python 3.10+
#   - GCP firewall deny rule for inbound TCP 22 with logging enabled
#   - Service account: roles/logging.viewer plus compute.firewalls.get,
#     compute.firewalls.update, compute.networks.updatePolicy
#   - VM access scopes: Cloud Logging (full), Compute Engine (read/write)
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"

for f in collector.py api.py dashboard.html set_passphrase.py \
         gnoc-collector.service gnoc-api.service gnoc.env.example; do
  if [ ! -f "$SRC/$f" ]; then
    echo "Missing required file: $SRC/$f" >&2
    exit 1
  fi
done

id gnoc >/dev/null 2>&1 || \
  sudo useradd --system --home /var/lib/gnoc --shell /usr/sbin/nologin gnoc

sudo install -d -o gnoc -g gnoc -m 750 /opt/gnoc /var/lib/gnoc
sudo install -d -o root -g gnoc -m 750 /etc/gnoc

# Application files.
sudo install -o gnoc -g gnoc -m 640 "$SRC/collector.py"      /opt/gnoc/collector.py
sudo install -o gnoc -g gnoc -m 640 "$SRC/api.py"            /opt/gnoc/api.py
sudo install -o gnoc -g gnoc -m 640 "$SRC/dashboard.html"    /opt/gnoc/dashboard.html
sudo install -o root -g gnoc -m 750 "$SRC/set_passphrase.py" /opt/gnoc/set_passphrase.py

# systemd units.
sudo install -o root -g root -m 644 "$SRC/gnoc-collector.service" \
  /etc/systemd/system/gnoc-collector.service
sudo install -o root -g root -m 644 "$SRC/gnoc-api.service" \
  /etc/systemd/system/gnoc-api.service

# Configuration: create once, never overwrite an existing env file.
if [ ! -f /etc/gnoc/gnoc.env ]; then
  sudo install -o root -g gnoc -m 640 "$SRC/gnoc.env.example" /etc/gnoc/gnoc.env
  echo "Created /etc/gnoc/gnoc.env from the example template."
else
  echo "Kept existing /etc/gnoc/gnoc.env (not overwritten)."
fi

sudo systemctl daemon-reload

cat <<'NEXT'

Next steps:
  1. Edit /etc/gnoc/gnoc.env (GCP_PROJECT, NEZHA_URL, NEZHA_TOKEN, ...).
  2. Set the dashboard passphrase:
       sudo python3 /opt/gnoc/set_passphrase.py
  3. Verify the collector once:
       sudo -u gnoc env $(cat /etc/gnoc/gnoc.env | xargs) \
         python3 /opt/gnoc/collector.py --once
       sudo -u gnoc env $(cat /etc/gnoc/gnoc.env | xargs) \
         python3 /opt/gnoc/collector.py --status
  4. Enable the services:
       sudo systemctl enable --now gnoc-collector gnoc-api
  5. Publish via Cloudflare Tunnel or a reverse proxy to 127.0.0.1:8787.
     Never expose port 8787 directly to the public internet.
NEXT
