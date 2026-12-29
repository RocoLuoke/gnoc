# Security Policy

## Reporting a vulnerability

Please do **not** open a public issue for a security problem. Use GitHub's
private vulnerability reporting for this repository (Security tab →
"Report a vulnerability") so the report stays private until a fix is
available.

When reporting, please include:

- the affected component (`collector.py`, `api.py`, `dashboard.html`,
  install scripts, or documentation);
- steps to reproduce using **fictional data only** — never real IP
  addresses, domains, project IDs, logs, tokens, or passphrases;
- the impact you believe it has, and any suggested fix.

## Scope and expectations

GNOC is a self-hosted dashboard. Its security model assumes:

- the API listens on loopback and is published only through an
  authenticated tunnel or TLS reverse proxy;
- `/etc/gnoc/gnoc.env` is readable only by `root:gnoc` (mode `640`);
- the Nezha token is read-only and the cloud service account holds only
  the minimal permissions listed in the README;
- the dashboard passphrase is strong and unique.

Reports that depend on violating those assumptions (for example, exposing
port 8787 directly to the internet) are still welcome as hardening
suggestions, but they are not treated as vulnerabilities in GNOC itself.

## Supported versions

Only the latest commit on `main` is supported. Please verify a report
against current `main` before submitting.
