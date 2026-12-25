<p align="center">
  <img src="assets/hero.svg" alt="Alderson SOC Monitor" width="100%">
</p>

# Alderson SOC Monitor

A self-hosted SOC layer for the [Alderson](https://github.com/divergentlabsxyz/alderson) ONNX telemetry classifier. It turns raw host, audit, container, runtime, network-flow, integrity, and vulnerability signals into scored events, deduplicated alerts, cases, entity timelines, Telegram notifications, and approval-based response actions.

The monitor is plain Python 3 with no third-party runtime dependencies. The heavy scoring stays in the Alderson sidecar.

## What it adds

| Area | Capability |
|---|---|
| Dashboard access | Username/password login, PBKDF2-SHA256 password hashes, HMAC-signed session cookies (`HttpOnly`, `Secure`, `SameSite=Strict`), CSRF nonce for state-changing calls, login throttling, logout and revoke-all-sessions |
| Coverage drift | Watchdog checks collector heartbeat, connected source count, layer coverage, queue depth, sidecar health, AUDITD status/lost events, and SQLite backup freshness; alerts on degradation and recovery |
| Alert lifecycle | Ack, snooze, false-positive, resolve, and reopen actions from the dashboard or Telegram inline buttons; dedupe remembers ack/false-positive state; cases group related alerts with notes and status |
| Correlation and intelligence | Multi-stage rules (probe 404 to exploit 200, SSH failures to login success, persistence change to suspicious process), entity timeline, IOC feed cache for IPs, baseline and allowlist hooks |
| Response playbook | Temporary nftables blocks with TTL, IPv4 global-address validation, host-IP and config whitelist protection, dry-run mode, and an audit log of every block/unblock action |
| Telemetry layers | Journald and file log collector, AUDITD rules, runtime process monitoring, eBPF outbound-flow monitoring via bpftrace, AIDE file integrity checks, weekly Trivy filesystem scans, shirudo LSM status checks, Docker log collection, Hermes log collection |
| Operations | Live dashboard, Prometheus text metrics, SLO view, CSV/JSON alert export, SQLite retention pruning, daily SOC report, timestamped GZip SQLite backups, systemd hardening for every service |

## Architecture

```text
host logs / journald / Docker / Hermes logs
        |
        +--> AUDITD rules ------------------------------+--> collector
        +--> runtime process monitor --> runtime.log --+
        +--> eBPF flow monitor (bpftrace) -> ids.log ---+
        +--> AIDE integrity check ------> integrity.log |
        +--> shirudo LSM status -------> shirudo.log --+
        +--> Trivy vulnerability scan ---> vuln.log ----+      v
                                                               Alderson sidecar :8097
                                                                      |
                                                                      v
                                                            SQLite (events, alerts,
                                                            cases, actions, meta)
                                                               |              |
                                                               v              v
                                                      dashboard :8098     Telegram alerts
                                                      (cookie login)     + inline actions
                                                               |
                                                               v
                                                      watchdog + timers
                                                      (coverage, backup, report)
```

The collector scores grouped events through the local Alderson sidecar, stores only retained events in SQLite, creates deduplicated alerts, and optionally sends Telegram notifications. The dashboard and Telegram listener read and update the same database.

## Repository layout

- `monitor/` — collector, scorer, dashboard, case manager, correlation, IOC, playbook, Telegram sender/listener, telemetry collectors, watchdog, daily report, backup, static UI.
- `monitor/config.example.json` — copy to `config.json` and edit paths/chat IDs.
- `monitor/dashboard-auth.env.example` — login and session configuration template.
- `monitor/telegram.env.example` — bot token template.
- `monitor/aide-alderson.conf` — AIDE baseline definition.
- `deploy/systemd/` — service and timer units for the sidecar, monitor components, and scheduled jobs.
- `deploy/audit/10-alderson.rules` — AUDITD watch and syscall rules, including the self-noise filter for `bpftrace`.

## Requirements

- Linux with systemd (tested on Debian/Ubuntu-family hosts).
- Python 3.11+; the monitor uses only the standard library.
- The Alderson ONNX sidecar reachable at `http://127.0.0.1:8097`. Install it from the upstream repository and keep its model bundle outside this repository.
- `bpftrace` for the outbound-flow monitor.
- `auditd` and `augenrules` for AUDITD rules.
- `aide` for file-integrity monitoring.
- `trivy` for vulnerability scans.
- `nftables` for the response playbook.
- An HTTPS entry point (Cloudflare Tunnel or a reverse proxy) for the dashboard. Session cookies are always `Secure`; do not expose the dashboard directly over plain HTTP.

Example package installation on Debian/Ubuntu:

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv auditd aide bpftrace nftables
# Install Trivy according to its official documentation, then verify:
trivy --version
```

## Installation

The units in this repository use these fixed paths:

```text
/opt/alderson/venv        Python environment used by all services (including the sidecar)
/opt/alderson/monitor     this repository's monitor/ directory
/var/lib/alderson         SQLite database, AIDE database, sequence state, reports
/var/log/soc-telemetry    runtime.log, ids.log, integrity.log, vuln.log
/var/backups/alderson     GZip SQLite backups
/var/cache/trivy-alderson Trivy vulnerability database cache
```

1. Create directories and copy the monitor:

```bash
sudo mkdir -p /opt/alderson/monitor /opt/alderson/venv \
  /var/lib/alderson /var/log/soc-telemetry /var/backups/alderson \
  /var/cache/trivy-alderson
sudo cp -a monitor/. /opt/alderson/monitor/
sudo chmod 0700 /var/cache/trivy-alderson
sudo chmod 0750 /var/log/soc-telemetry /var/backups/alderson
```

2. Install and configure the upstream Alderson sidecar in `/opt/alderson`, then verify:

```bash
curl -sS http://127.0.0.1:8097/health
systemctl status alderson.service
```

3. Create `config.json`:

```bash
cd /opt/alderson/monitor
sudo cp config.example.json config.json
sudo chmod 0640 config.json
```

Set `telegram_chat` to your Telegram chat ID or leave it empty and put `TELEGRAM_HOME_CHANNEL` in `telegram.env`. Adjust `file_globs`, `hermes_files`, `sidecar_url`, and the response playbook `dry_run` flag for your host. Keep `dry_run: true` until you have verified nftables and the whitelist on the target machine.

4. Configure the dashboard login:

```bash
cd /opt/alderson/monitor
sudo cp dashboard-auth.env.example dashboard-auth.env
sudo /opt/alderson/venv/bin/python - <<'PY'
import sys
sys.path.insert(0, '/opt/alderson/monitor')
from auth import hash_password
print(hash_password('replace-with-a-strong-password'))
PY
openssl rand -base64 48
```

Put the generated hash into `DASHBOARD_PASSWORD_HASH` and a generated random value into `DASHBOARD_SESSION_SECRET`. Set `DASHBOARD_USER` to the account name you want. Do not leave the example placeholder values in place.

```bash
sudo chmod 0640 dashboard-auth.env telegram.env
sudo chgrp nogroup dashboard-auth.env telegram.env
```

The dashboard runs as `nobody:nogroup`; make sure it can read the application files and read/write the SQLite database and its `-wal`/`-shm` files:

```bash
sudo chgrp -R nogroup /var/lib/alderson
sudo chmod -R g+rwX /var/lib/alderson
```

5. Configure Telegram:

```bash
cd /opt/alderson/monitor
sudo cp telegram.env.example telegram.env
# edit telegram.env and set TELEGRAM_BOT_TOKEN
sudo chmod 0640 telegram.env
```

6. Install AUDITD rules and load them:

```bash
sudo cp deploy/audit/10-alderson.rules /etc/audit/rules.d/10-alderson.rules
sudo augenrules --load
sudo auditctl -l | grep -E 'identity|persistence|module_load|bpf'
```

The `bpf` rule is scoped to `auid>=1000` on purpose. The flow monitor's own `bpftrace` process runs as root with an unset login UID; without that filter, every bpftrace map operation is written to `audit.log` and creates a noisy event storm.

7. Initialize the AIDE baseline before enabling the integrity timer. Re-run this command after every intentional change to monitored files, otherwise the next integrity check raises a legitimate change alert.

```bash
sudo /opt/alderson/venv/bin/python /opt/alderson/monitor/telemetry_integrity.py --reinit
```

8. Install the systemd units:

```bash
sudo cp deploy/systemd/*.service deploy/systemd/*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now alderson.service alderson-collector.service \
  alderson-dashboard.service alderson-flow-monitor.service \
  alderson-runtime-monitor.service
sudo systemctl enable --now alderson-watchdog.timer alderson-integrity.timer \
  alderson-shirudo.timer alderson-vuln.timer alderson-daily-report.timer alderson-backup.timer
```

The first vulnerability scan runs on its timer; you can run it once manually:

```bash
sudo systemctl start alderson-vuln.service
```

9. Expose the dashboard through an HTTPS tunnel or reverse proxy. For a quick Cloudflare Tunnel:

```bash
cloudflared tunnel --url http://127.0.0.1:8098
```

Open the HTTPS URL and sign in with the account configured in `dashboard-auth.env`. The legacy `?token=` URL authentication is removed; sessions are issued only after a successful login.

## Services and timers

| Unit | Purpose |
|---|---|
| `alderson.service` | Upstream ONNX scoring sidecar on `127.0.0.1:8097` |
| `alderson-collector.service` | Log/source ingestion, scoring, alert and case creation |
| `alderson-dashboard.service` | Authenticated dashboard and API on `127.0.0.1:8098` |
| `alderson-flow-monitor.service` | eBPF outbound-flow events via bpftrace |
| `alderson-runtime-monitor.service` | Suspicious process detection from `/proc` |
| `alderson-watchdog.timer` | Coverage drift and dead-man checks every 60 seconds |
| `alderson-integrity.timer` | AIDE check every 15 minutes |
| `alderson-shirudo.timer` | shirudo LSM status check every 2 minutes |
| `alderson-vuln.timer` | Weekly Trivy filesystem scan |
| `alderson-daily-report.timer` | Daily SOC summary |
| `alderson-backup.timer` | Daily GZip SQLite backup with retention |

## Alert lifecycle and response

Alerts are deduplicated by tier, category, surface, entity, and syntax evidence. An ack or false-positive action is remembered for the same dedupe key so the same noisy signal does not page again during its cooldown.

Telegram alerts carry inline actions for ack, one-hour snooze, false positive, and a temporary block where the entity is a valid public IPv4 address. Alert messages are sent as Bot API 10.1 rich messages (native tables, headings, collapsible raw log) with automatic fallback to HTML then plain text; shirudo LSM alerts render in their own separated `Shirudo LSM` section with a verdict and LSM state table. The dashboard exposes the same lifecycle, case notes, timeline, and playbook controls. Playbook blocks use a dedicated nftables set with a timeout, default to a 300-second TTL, reject private/non-global addresses and host-owned or whitelisted addresses, and record every action and error in SQLite. The example config ships with `dry_run: true`; set it to `false` only after testing on a host where nftables is available.

## Dashboard API

All `/api/*` endpoints require a valid session cookie. State-changing requests additionally require `X-CSRF-Token`, whose value is returned by `GET /api/auth/session`.

- `GET /healthz` — liveness check; no authentication.
- `GET /api/overview`, `/api/slo`, `/api/coverage`, `/api/events`, `/api/alerts`, `/api/sources`, `/api/templates`, `/api/cases`, `/api/cases/<id>`, `/api/timeline?entity=...&hours=24`, `/api/watchdog`, `/api/health` — read-only views.
- `GET /api/playbook/status`, `/api/playbook/blocks` — nftables playbook state.
- `GET /api/metrics` — Prometheus text exposition.
- `GET /api/export` — CSV/JSON export from the dashboard UI.
- `POST /api/alerts/<id>/action` — alert/case lifecycle action.
- `POST /api/cases/<id>/notes` — add an investigation note.
- `POST /api/playbook/block`, `/api/playbook/unblock` — temporary nftables block controls.
- `POST /api/auth/logout`, `/api/auth/logout-all` — clear the cookie and optionally revoke all existing sessions.

## Security notes

- The collector, runtime monitor, flow monitor, test timers, and backup run as root because they read host logs, AUDITD, `/proc`, eBPF, AIDE, and nftables. Each unit uses systemd hardening (`NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`, read-only home, restricted kernel tunables/control groups, `RestrictSUIDSGID`, memory caps, and narrow `ReadWritePaths`).
- The dashboard and sidecar run as `nobody:nogroup` and bind to loopback.
- Secrets such as Telegram tokens, password hashes, and session signing keys live in `*.env` files owned by root with mode `0640`; they are not part of this repository and are ignored by `.gitignore`.
- The response playbook accepts only public IPv4 addresses and refuses host addresses and configured whitelist entries. Individual hosts can also be protected by a rule on the nftables set; review nftables policy before setting `dry_run: false`.
- The monitor is a defensive sensor and response helper, not a boundary firewall. Run it alongside existing controls and review alerts before automated blocking.
- The IOC cache is refreshed from public IP blocklists and is stored locally; treat it as enrichment, not proof.

## Verification checklist

```bash
systemctl is-active alderson.service alderson-collector.service \
  alderson-dashboard.service alderson-flow-monitor.service \
  alderson-runtime-monitor.service
curl -sS http://127.0.0.1:8098/healthz
curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' http://127.0.0.1:8098/
curl -sS http://127.0.0.1:8098/login | head -5
systemctl list-timers --all --no-pager | grep alderson
journalctl -u alderson-integrity.service -n 5 --no-pager
journalctl -u alderson-watchdog.service -n 5 --no-pager
```

Expected behavior after a clean install:

- `GET /` without a session redirects to `/login`.
- `GET /api/overview` without a session returns `401`.
- The integrity check reports `{"ok": true, "changes": 0}` immediately after `--reinit`.
- The watchdog reports a healthy state once the collector heartbeat, sources, queues, sidecar, AUDITD, and backup checks pass.
- An alert ack or false-positive action stops the same dedupe key from repeating; logout-all revokes older cookies.

## License and credits

This repository contains the SOC monitoring layer around Alderson. Alderson itself is an upstream project by its respective authors and is licensed under Apache-2.0; see the upstream repository for the sidecar source, model bundle, and installation details. See `LICENSE` for the license text included with this repository.
