#!/usr/bin/env bash
# GNOC v4 rollback — stop collector only. Does NOT touch firewall rules,
# Nezha, or the deny-ssh-public rule/logging state.
set -eu
sudo systemctl disable --now gnoc-collector || true
echo "collector stopped. Data kept in /var/lib/gnoc (delete manually if CEO orders)."
echo "v13 Space and current v4 Space are unaffected."
