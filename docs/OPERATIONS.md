# GNOC Operations Guide

Day-to-day operation, upgrade, rollback, and troubleshooting for a GNOC
deployment. All examples use placeholders; substitute your own values on
your own server, and never paste real output containing IPs, domains, or
project IDs into public issues.

## Health checks

```bash
systemctl status gnoc-collector gnoc-api
curl -s http://127.0.0.1:8787/healthz
sudo -u gnoc env $(cat /etc/gnoc/gnoc.env | xargs) \
  python3 /opt/gnoc/collector.py --status
```

A healthy collector reports a recent `last_success`, an advancing cursor,
stored events, monthly log volume well below the warning threshold, and
breaker state `armed`. A healthy API answers `/healthz` and returns
`401` for `/api/summary` when you are not logged in — that rejection is
the passphrase gate working, not an error.

## Logs

```bash
journalctl -u gnoc-collector -u gnoc-api --since today
```

## Upgrade

```bash
cd /path/to/your/gnoc/checkout
git pull
bash install.sh
sudo systemctl restart gnoc-collector gnoc-api
```

`install.sh` is idempotent and preserves `/etc/gnoc/gnoc.env` and the
SQLite database. Re-check `/healthz` and `--status` after restarting.

## Rollback

```bash
bash rollback.sh
```

Rollback stops the GNOC services and restores previously installed files
where backups exist. It does not delete your database or env file, and it
never touches firewall rules. To return to service afterwards, re-run
`bash install.sh` from the version you want and restart both services.

## Circuit breaker recovery

If monthly log volume reaches `BREAK_BYTES`, GNOC turns **logging off** on
the deny rule and records the trip. Traffic keeps being denied; only log
generation stops. Before re-enabling logging:

1. Check `--status` and the journal for when and why volume spiked.
2. Confirm the deny rule still exists, still denies inbound TCP 22, and
   only its logging flag changed.
3. Re-enable logging on the rule deliberately, then watch volume for a
   day before trusting the new baseline.

Do not raise `BREAK_BYTES` just to silence the breaker without
understanding the volume source.

## Troubleshooting

| Symptom | Likely cause | Check |
| --- | --- | --- |
| Collector reads zero events | Deny rule logging disabled, wrong rule name, or no scans yet | Rule name in `FIREWALL_RULE`; logging enabled on the rule; `--once` output |
| `ACCESS_TOKEN_SCOPE_INSUFFICIENT` | VM access scopes too narrow | Cloud Logging scope must be full; changing scopes requires stopping the VM |
| Permission denied reading logs | Service account lacks `roles/logging.viewer` | IAM bindings for the VM's service account |
| Breaker cannot toggle logging | Missing `compute.firewalls.get/update` or `compute.networks.updatePolicy` | Custom role contents; Compute scope read/write |
| Node panels empty | Nezha unreachable or token invalid | `NEZHA_URL` from the API host; token is read-only and current |
| Login always rejected | Passphrase hash not set, or env file not reloaded | Run `set_passphrase.py`; restart `gnoc-api` |
| Dashboard loads but data is stale | Collector stopped, or cloud log delay | `systemctl status gnoc-collector`; `last_success` in `--status` |
| Locked out of SSH | Deny rule outranks your admin allow rule | Use the cloud console / IAP; fix rule priorities before anything else |

## Backup

Back up two things: `/etc/gnoc/gnoc.env` (contains secrets — store it
encrypted, never in git) and the SQLite database at `GNOC_DB`. Everything
else can be reinstalled from this repository.
