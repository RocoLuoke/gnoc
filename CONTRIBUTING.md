# Contributing to GNOC

Thanks for your interest in improving GNOC.

## Ground rules

- **Never paste real operational data into issues or pull requests**: no
  real IP addresses, domains, cloud project IDs, firewall log excerpts,
  tokens, passphrases, or screenshots showing real infrastructure. Use
  placeholders such as `203.0.113.10`, `example.com`, and
  `REPLACE_WITH_YOUR_PROJECT_ID`.
- Keep the dependency footprint at zero: Python 3.10+ standard library only
  for the backend, and a single self-contained `dashboard.html` for the
  frontend.
- Preserve the safety invariants:
  - the cost circuit breaker may only stop log collection; it must never
    delete, disable, or weaken the firewall deny rule;
  - the API binds to loopback by default and fails closed without a
    passphrase hash;
  - secrets stay server-side in `/etc/gnoc/gnoc.env`, never in the
    frontend or the repository.

## Development

```bash
python3 -m unittest discover -s tests
bash -n install.sh preflight.sh rollback.sh
```

Add or update unit tests for collector and geo-backfill changes. For UI
changes, describe the viewport sizes you verified (desktop and phone at a
minimum) and attach screenshots made with fictional data only.

## Pull requests

- One logical change per pull request, with a clear description of what
  changed and how you verified it.
- Update `README.md` and `CHANGELOG.md` when behavior or configuration
  changes.
- Mark anything you could not test as untested rather than implying it was
  verified.
