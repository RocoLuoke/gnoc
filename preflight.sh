#!/usr/bin/env bash
# GNOC preflight — READ ONLY. Run on your collector VM (for example via IAP SSH).
# Prints deployment evidence. Changes nothing. Never prints tokens/secrets.
set -u
echo "== host =="; hostname; date -Is; uptime
echo "== os / resources =="; grep PRETTY /etc/os-release; nproc; free -h; df -h /
echo "== listening ports (occupancy: 80/443/8008 vs GNOC 8787) =="
ss -tlnp 2>/dev/null | head -n 30
echo "== services =="; systemctl is-active nezha* caddy nginx docker 2>/dev/null; true
echo "== attached service account (email only, no token) =="
curl -s -H "Metadata-Flavor: Google" \
  http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email; echo
echo "== scopes =="
curl -s -H "Metadata-Flavor: Google" \
  http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/scopes; echo
echo "== project =="
curl -s -H "Metadata-Flavor: Google" \
  http://metadata.google.internal/computeMetadata/v1/project/project-id; echo
echo "== python =="; python3 --version
echo "== time sync =="; timedatectl 2>/dev/null | grep -E "synchronized|NTP" || true
echo "PREFLIGHT DONE (read-only, nothing changed)"
