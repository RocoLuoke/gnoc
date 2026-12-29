# GNOC — Global Node Operations Center

> 全球节点运维中心：自托管运维大屏，准实时节点指标 + SSH 扫描来源可视化。
> Self-hosted operations dashboard: near-real-time node metrics and SSH scan-source visualization.

GNOC is a self-hosted network operations center (NOC) dashboard for a small
fleet of servers. It combines node metrics from a [Nezha](https://nezha.wiki/)
monitoring dashboard with SSH scan events taken from Google Cloud firewall
deny logs, and renders them on a world map: routes converging on a hub,
scan-source arcs blocked at the firewall, a source-country ranking, scan
frequency, and the latest events (newest first).

GNOC 是面向小型服务器集群的自托管运维大屏。它把 Nezha 探针的节点指标与
Google Cloud 防火墙拒绝日志中的 SSH 扫描事件结合起来，在世界地图上呈现：
节点航线汇聚枢纽、被防火墙拦截的扫描来源弧线、来源国家排行、扫描频率与
最新事件（新记录顶掉旧记录）。

This repository contains **no real domains, IP addresses, passphrases, tokens,
project IDs, or personal data**. All examples use placeholders. You bring your
own servers, cloud project, and credentials, which stay on your own machine.

本仓库**不包含任何真实域名、IP 地址、口令、令牌、项目 ID 或个人数据**，
所有示例均为占位符。服务器、云项目与凭证由使用者自行提供，并只保存在
使用者自己的机器上。

![GNOC dashboard demo with fictional data](docs/demo.svg)

*Demo illustration with fictional data only — node names, metrics, scan
sources, and addresses (documentation ranges) are invented for display.
演示图全部为虚构数据：节点名、指标、扫描来源与地址均为示意。*

## Features / 功能

- **Scan events from real firewall logs** — polls GCP firewall deny logs
  every 30 s with a cursor, an overlap window, and `insertId` de-duplication;
  events are stored in SQLite.
- **Near-real-time node metrics** — CPU, memory, disk, traffic, load, and
  uptime via a Nezha read-only token, fetched server-side and cached
  (10 s refresh). "Near-real-time" is deliberate: polling plus cloud log
  ingestion delay means this is not a hard real-time system.
- **Passphrase gate** — server-side session with a 30-minute idle lock.
  Only a PBKDF2 hash is stored, never the passphrase itself.
- **Cost circuit breaker** — local byte counting warns at 1 GiB and stops
  *log collection only* at 3 GiB. The firewall deny rule itself is never
  deleted, disabled, or weakened by the breaker.
- **IP country backfill** — cached and rate-limited; unknown stays unknown
  instead of being guessed.
- **Bilingual UI** — Chinese by default, English available; dark / light /
  follow-system themes; layer toggle (all / scan arcs only / node routes
  only); fullscreen; responsive layout for desktop and phone. Tablet widths
  should be verified on your own device before you rely on them.

## Architecture / 架构

```mermaid
flowchart LR
    FW[GCP firewall deny logs] -->|30 s poll| COL[collector.py]
    COL --> DB[(SQLite)]
    NEZ[Nezha dashboard] -->|read-only token, server-side| API[api.py<br/>127.0.0.1:8787]
    DB --> API
    API --> UI[dashboard.html]
    TUN[Cloudflare Tunnel or reverse proxy] --> API
```

- `collector.py` — polls firewall deny logs, de-duplicates, stores events,
  tracks monthly log volume, and operates the cost circuit breaker.
- `api.py` — read-only aggregation API bound to `127.0.0.1:8787` by default,
  passphrase gate, idle lock, Nezha metrics proxy with caching.
- `dashboard.html` — single-file frontend (HTML/CSS/JavaScript).
- `set_passphrase.py` — writes only the PBKDF2 hash into the env file,
  clears existing sessions, and restarts the API service.
- `install.sh` / `preflight.sh` / `rollback.sh` — install, pre-flight
  checks, and rollback helpers.
- `tests/` — unit tests for the collector and geo backfill.

## Prerequisites / 前置条件

- A Linux VM with `systemd` (the reference deployment uses Ubuntu).
- Python 3.10 or newer. No third-party Python packages are required.
- A Google Cloud project where:
  - a firewall **deny** rule for inbound TCP 22 exists with **logging
    enabled**, targeting the instances you want to watch;
  - an allow rule for your own administrative access (for example IAP TCP
    forwarding) has higher priority than the deny rule, so you do not lock
    yourself out;
  - the VM's service account can read logs and, for the circuit breaker,
    get/update that one firewall rule (see "IAM permissions" below);
  - the VM's access scopes allow Cloud Logging (full) and Compute Engine
    (read/write). Changing scopes requires stopping the VM.
- A Nezha dashboard reachable from the API host, with a read-only token.
- A way to expose the API safely: Cloudflare Tunnel or your own reverse
  proxy with TLS. **Never expose port 8787 directly to the public internet.**

## IAM permissions / IAM 最小权限

Grant the VM's service account only what GNOC needs:

| Permission | Why |
| --- | --- |
| `roles/logging.viewer` | Read firewall deny logs |
| `compute.firewalls.get` | Read the deny rule before/after breaker actions |
| `compute.firewalls.update` | Toggle **logging only** on the deny rule |
| `compute.networks.updatePolicy` | Required by the API for firewall updates |

A custom role containing exactly the three `compute.*` permissions above is
the recommended way to scope this. GNOC never needs permission to delete
firewall rules, create instances, or change billing.

## Quick start / 快速开始

```bash
git clone https://github.com/RocoLuoke/gnoc.git
cd gnoc
bash install.sh
```

`install.sh` is idempotent. It creates the `gnoc` system user, installs the
collector, API, dashboard, and passphrase tool under `/opt/gnoc`, installs
both systemd units, and creates `/etc/gnoc/gnoc.env` from
`gnoc.env.example` if it does not exist yet. It does **not** touch firewall
rules, Nezha, or any existing service.

Then edit the configuration and set your passphrase:

```bash
sudoedit /etc/gnoc/gnoc.env          # fill in the values below
sudo python3 /opt/gnoc/set_passphrase.py
```

Verify the collector once before enabling the services:

```bash
sudo -u gnoc env $(cat /etc/gnoc/gnoc.env | xargs) \
  python3 /opt/gnoc/collector.py --once
sudo -u gnoc env $(cat /etc/gnoc/gnoc.env | xargs) \
  python3 /opt/gnoc/collector.py --status
```

`--status` should report stored events, the cursor position, the last
successful poll, monthly log volume, and breaker state. When that looks
right, enable both services:

```bash
sudo systemctl enable --now gnoc-collector gnoc-api
curl -s http://127.0.0.1:8787/healthz
```

Finally, publish the dashboard through Cloudflare Tunnel or a reverse proxy
pointing at `127.0.0.1:8787`, and open it in your browser. Log in with the
passphrase you set. The session locks after 30 minutes idle.

Run the tests at any time with:

```bash
python3 -m unittest discover -s tests
```

## Configuration / 配置

All configuration lives in `/etc/gnoc/gnoc.env` (mode `640`, owned by
`root:gnoc`). See `gnoc.env.example` for a commented template.

| Variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `GCP_PROJECT` | Yes | — | Your Google Cloud project ID |
| `FIREWALL_RULE` | Yes | `deny-ssh-public` | Deny rule whose logs are collected |
| `FIREWALL_NETWORK` | No | `default` | VPC network name |
| `GNOC_DB` | No | `/var/lib/gnoc/gnoc.db` | SQLite database path |
| `POLL_SECONDS` | No | `30` | Log polling interval |
| `OVERLAP_SECONDS` | No | `300` | Overlap window for de-duplication |
| `WARN_BYTES` | No | `1073741824` (1 GiB) | Monthly volume warning threshold |
| `BREAK_BYTES` | No | `3221225472` (3 GiB) | Monthly volume circuit-breaker threshold |
| `IDLE_LOCK_SECONDS` | No | `1800` | Dashboard idle lock |
| `GNOC_API_HOST` | No | `127.0.0.1` | API bind address (keep it loopback) |
| `GNOC_API_PORT` | No | `8787` | API port |
| `GNOC_PASSPHRASE_HASH` | Yes | — | Set by `set_passphrase.py`; never type a passphrase here |
| `NEZHA_URL` | Yes | `http://127.0.0.1:8008/api/v1/server` | Nezha server-list API endpoint |
| `NEZHA_TOKEN` | Yes | — | Nezha read-only token, server-side only |
| `GEO_ENABLED` | No | `1` | Enable IP country backfill (`0` disables) |
| `GEO_MAX_PER_POLL` | No | `20` | Max geo lookups per poll |
| `GEO_MIN_INTERVAL` | No | `1.1` | Min seconds between geo lookups |
| `GEO_NEGATIVE_TTL` | No | `86400` | Seconds to cache an "unknown" result |

Two display mappings ship with fictional example values and should be
adjusted to your own deployment in `dashboard.html`: the hub location
(`id:"hub"`, rounded example coordinates) and the VM-name-to-node mapping
(`example-vm-a` / `example-vm-b`). Use your own instance names there —
never commit real instance names, addresses, or locations you consider
private to a public fork.

## Cost control / 成本控制

Firewall log volume is normally tiny (a few MB per month for a small fleet),
but a scan storm should never turn into a surprise bill. GNOC counts the
bytes it ingests locally: at 1 GiB in a month it warns, and at 3 GiB it
turns **logging off on the deny rule** and records that it did so. The deny
rule keeps blocking traffic; only log generation stops. Re-enabling logging
after a breaker trip is a deliberate manual action — check what caused the
volume first. Note that a cloud budget alert only sends email; it does not
stop spending. The breaker is a local safeguard, not a billing cap.

## Security / 安全

- No secrets in this repository. The passphrase hash and Nezha token live
  only in `/etc/gnoc/gnoc.env` on your server.
- The API binds to loopback by default and fails closed when no passphrase
  hash is configured.
- Scanner IP addresses shown on the dashboard are the sources recorded in
  your own firewall logs. Country labels are database approximations, not
  proof of an attacker's location.
- Never commit real domains, IP addresses, project IDs, tokens, or
  passphrases. See [SECURITY.md](SECURITY.md) for how to report a problem.

## Operations / 运维

- **Health:** `curl -s http://127.0.0.1:8787/healthz` and
  `systemctl status gnoc-collector gnoc-api`.
- **Logs:** `journalctl -u gnoc-collector -u gnoc-api`.
- **Upgrade:** pull the new code, re-run `bash install.sh`, then
  `sudo systemctl restart gnoc-collector gnoc-api`. Your env file and
  database are preserved.
- **Rollback:** `bash rollback.sh` stops the services and restores the
  previous installed files where backups exist; it never deletes your
  database or env file unless you remove them yourself.
- **Troubleshooting:** see [docs/OPERATIONS.md](docs/OPERATIONS.md).

## Contributing / 参与

Issues and pull requests are welcome. Please read
[CONTRIBUTING.md](CONTRIBUTING.md) first — in particular, never paste real
logs, IPs, domains, or credentials into an issue.

## Changelog / 变更日志

See [CHANGELOG.md](CHANGELOG.md).

## License / 许可证

MIT © GingSoek. See [LICENSE](LICENSE).
