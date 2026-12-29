# Changelog

All notable changes to GNOC are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and versions follow
[Semantic Versioning](https://semver.org/) once tagged releases begin.

## [1.0.0] - 2026-12-29

### Fixed

- `install.sh` now installs the complete application — collector, API,
  dashboard, passphrase tool, and both systemd units — matching the
  README quick start. Previously only the collector was installed, so
  enabling `gnoc-api` on a fresh clone would fail.
- `gnoc.env.example` now documents every variable the code reads,
  including `NEZHA_URL`, `NEZHA_TOKEN`, the API bind settings, and the
  geo-backfill options.

### Changed

- README rewritten to a full project standard: prerequisites, minimal
  IAM permissions, configuration reference, cost-control and security
  model, operations, and contributing/security/changelog links.
- Wording corrected from "real-time" to "near-real-time" to reflect
  polling and cloud log ingestion delay.
- Project title unified as "GNOC — Global Node Operations Center".

### Added

- `CONTRIBUTING.md`, `SECURITY.md`, this changelog, and
  `docs/OPERATIONS.md` (health checks, upgrade, rollback,
  troubleshooting).
- Fictional-data demo illustration (`docs/demo.svg`) embedded in the
  README; no real infrastructure, addresses, or metrics are shown.

## Initial open-source release

- Self-hosted NOC dashboard: Nezha node metrics, GCP firewall deny-log
  SSH scan visualization, source-country ranking, scan frequency, and
  latest-events stream.
- Passphrase gate with 30-minute idle lock; cost circuit breaker that
  stops log collection only while preserving the deny rule.
- Bilingual UI (Chinese default), three themes, layer toggle, fullscreen.
- MIT license.
