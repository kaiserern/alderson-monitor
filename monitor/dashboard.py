#!/usr/bin/env python3
"""Alderson SOC dashboard: cookie-authenticated UI, case workflow and JSON API."""
from __future__ import annotations

import argparse
import collections
import csv
import hmac
import io
import json
import os
import re
import sqlite3
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

from auth import (
    clear_cookie,
    load_auth,
    make_cookie,
    parse_cookies,
    sign_session,
    verify_password,
    verify_session,
)
from cases import add_case_note, apply_alert_action, context_json
from common import hostname, load_config
from db import get_meta, set_meta
from playbook import block_ip, list_blocks, playbook_status, unblock_ip
from soc import describe_alert

SECURITY_SQL = (
    "('http','auth','firewall','kernel','audit','fail2ban',"
    "'runtime','ids','vulnerability','integrity','shirudo','correlation','ioc')"
)
INDEX_PATH = "/opt/alderson/monitor/static/index.html"
LOGIN_PATH = "/opt/alderson/monitor/static/login.html"
AUTH_ENV_PATH = "/opt/alderson/monitor/dashboard-auth.env"
COOKIE_NAME = "alderson_session"


def db_connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=8)
    conn.row_factory = sqlite3.Row
    return conn


def db_write(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=15000")
    return conn


def scalar(conn, sql, params=(), default=0):
    row = conn.execute(sql, params).fetchone()
    if row is None or row[0] is None:
        return default
    return row[0]


def _json_meta(meta: dict, key: str) -> dict:
    try:
        value = json.loads(meta.get(key) or "{}")
        return value if isinstance(value, dict) else {}
    except Exception:
        return {}


def build_overview(db_path: str) -> dict:
    conn = db_connect(db_path)
    try:
        now = time.time()
        minute_now = int(now // 60)
        hour_now = int(now // 3600)
        day_start = minute_now - 1440
        five_start = minute_now - 5
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta")}
        sidecar_health = _json_meta(meta, "sidecar_health")

        tiers_all = [
            {"tier": r["tier"], "events": int(r["events"] or 0), "lines": int(r["lines"] or 0)}
            for r in conn.execute(
                "SELECT tier, SUM(events) events, SUM(lines) lines FROM stats WHERE minute >= ? GROUP BY tier",
                (day_start,),
            )
        ]
        tiers_security = [
            {"tier": r["tier"], "events": int(r["events"] or 0), "lines": int(r["lines"] or 0)}
            for r in conn.execute(
                f"SELECT tier, SUM(events) events, SUM(lines) lines FROM stats WHERE minute >= ? "
                f"AND category IN {SECURITY_SQL} GROUP BY tier",
                (day_start,),
            )
        ]
        categories = [
            {"category": r["category"], "events": int(r["events"] or 0)}
            for r in conn.execute(
                f"SELECT category, SUM(events) events FROM stats WHERE minute >= ? "
                f"AND category IN {SECURITY_SQL} GROUP BY category ORDER BY events DESC",
                (day_start,),
            )
        ]
        surfaces = [
            {"surface": r["surface"], "events": int(r["events"] or 0)}
            for r in conn.execute(
                f"SELECT surface, SUM(events) events FROM stats WHERE minute >= ? "
                f"AND category IN {SECURITY_SQL} GROUP BY surface ORDER BY events DESC",
                (day_start,),
            )
        ]
        rate = conn.execute(
            "SELECT COALESCE(SUM(events),0) ev, COALESCE(SUM(lines),0) ln FROM stats WHERE minute >= ?",
            (five_start,),
        ).fetchone()
        sec_rate = conn.execute(
            f"SELECT COALESCE(SUM(events),0) ev FROM stats WHERE minute >= ? AND category IN {SECURITY_SQL}",
            (five_start,),
        ).fetchone()
        src = conn.execute(
            "SELECT COUNT(*) total, COALESCE(SUM(connected),0) connected, COALESCE(SUM(events),0) events, "
            "COALESCE(SUM(lines),0) lines, COALESCE(SUM(errors),0) errors FROM sources"
        ).fetchone()
        alerts = conn.execute(
            "SELECT COUNT(*) total, COALESCE(SUM(CASE WHEN status='sent' THEN 1 ELSE 0 END),0) sent, "
            "COALESCE(SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END),0) failed, "
            "COALESCE(SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END),0) pending FROM alerts"
        ).fetchone()
        by_case_status = {
            str(r["case_status"] or "open"): int(r["n"] or 0)
            for r in conn.execute("SELECT case_status, COUNT(*) n FROM alerts GROUP BY case_status")
        }
        case_counts = {
            str(r["status"] or "open"): int(r["n"] or 0)
            for r in conn.execute("SELECT status, COUNT(*) n FROM cases GROUP BY status")
        }
        open_cases = sum(
            v for k, v in case_counts.items() if k in ("open", "ack", "snoozed")
        )
        recent_alerts = []
        for row in conn.execute(
            "SELECT id, ts, tier, category, source, surface, entity_id, template_key, syntax_evidence, "
            "event_score, entity_score, raw, status, error, telegram_message_id, case_id, case_status, "
            "ack_at, ack_by, resolved_at, snooze_until, notes, context FROM alerts "
            "ORDER BY id DESC LIMIT 12"
        ):
            item = dict(row)
            item["soc"] = describe_alert(item)
            recent_alerts.append(item)
        recent_cases = [
            dict(r)
            for r in conn.execute(
                "SELECT id, opened_ts, updated_ts, closed_ts, title, entity_id, severity, status, "
                "summary, ack_by, ack_at, snooze_until, alert_count FROM cases "
                "ORDER BY updated_ts DESC LIMIT 8"
            )
        ]
        templates = [
            dict(r)
            for r in conn.execute(
                "SELECT template_key, surface, category, tier, SUM(events) events FROM templates "
                "WHERE hour >= ? GROUP BY template_key, surface, category, tier ORDER BY events DESC LIMIT 10",
                (hour_now - 24,),
            )
        ]
        watchdog = _json_meta(meta, "watchdog_summary")
        ioc_counts = _json_meta(meta, "ioc_counts")
        return {
            "now": now,
            "hostname": hostname(),
            "service": {
                "heartbeat": float(meta.get("heartbeat") or 0),
                "started_at": float(meta.get("started_at") or 0),
                "collector_version": meta.get("collector_version") or "",
                "sidecar_ok": str(meta.get("sidecar_ok") or "0") == "1",
                "sidecar_health": sidecar_health,
                "sidecar_last_error": meta.get("sidecar_last_error") or "",
                "sidecar_errors": int(meta.get("sidecar_errors") or 0),
                "queue_raw": int(meta.get("queue_raw") or 0),
                "queue_scored": int(meta.get("queue_scored") or 0),
                "queue_results": int(meta.get("queue_results") or 0),
                "events_total": int(meta.get("events_total") or 0),
                "lines_total": int(meta.get("lines_total") or 0),
                "alerts_created": int(meta.get("alerts_created") or 0),
                "alerts_sent": int(meta.get("alerts_sent") or 0),
                "alerts_failed": int(meta.get("alerts_failed") or 0),
                "alerts_suppressed": int(meta.get("alerts_suppressed") or 0),
            },
            "tiers_all": tiers_all,
            "tiers_security": tiers_security,
            "categories": categories,
            "surfaces": surfaces,
            "rate": {
                "events_per_min": round(float(rate["ev"] or 0) / 5.0, 2),
                "lines_per_min": round(float(rate["ln"] or 0) / 5.0, 2),
                "security_events_per_min": round(float(sec_rate["ev"] or 0) / 5.0, 2),
            },
            "sources": {
                "total": int(src["total"] or 0),
                "connected": int(src["connected"] or 0),
                "events": int(src["events"] or 0),
                "lines": int(src["lines"] or 0),
                "errors": int(src["errors"] or 0),
            },
            "alerts": {
                "total": int(alerts["total"] or 0),
                "sent": int(alerts["sent"] or 0),
                "failed": int(alerts["failed"] or 0),
                "pending": int(alerts["pending"] or 0),
                "by_case_status": by_case_status,
            },
            "cases": {"by_status": case_counts, "open": open_cases, "recent": recent_cases},
            "recent_alerts": recent_alerts,
            "templates": templates,
            "watchdog": watchdog,
            "ioc": ioc_counts,
            "slo": build_slo(db_path),
        }
    finally:
        conn.close()


_COVERAGE_CACHE = {"ts": 0.0, "data": None}
_COVERAGE_LOCK = threading.Lock()


def _auditctl_status() -> dict:
    result = {"active": False, "lost": 0, "backlog": 0, "backlog_limit": 0}
    try:
        check = subprocess.run(
            ["systemctl", "is-active", "auditd"], capture_output=True, text=True, timeout=5
        )
        result["active"] = check.stdout.strip() == "active"
    except Exception:
        result["active"] = False
    try:
        out = subprocess.run(["auditctl", "-s"], capture_output=True, text=True, timeout=5)
        for line in (out.stdout or "").splitlines():
            parts = line.split()
            if len(parts) >= 2:
                key, value = parts[0], parts[1]
                if key in ("lost", "backlog", "backlog_limit"):
                    try:
                        result[key] = int(value)
                    except ValueError:
                        pass
    except Exception:
        pass
    return result


def build_coverage(db_path: str) -> dict:
    """Report which running services and telemetry layers have connected sources."""
    now = time.time()
    with _COVERAGE_LOCK:
        if _COVERAGE_CACHE["data"] is not None and now - _COVERAGE_CACHE["ts"] < 30:
            return _COVERAGE_CACHE["data"]
    result = {
        "now": now,
        "systemd": {"running": 0, "covered": 0, "mechanism": "journald", "gaps": []},
        "docker": {"running": 0, "covered": 0, "gaps": []},
        "logs": {"connected": 0, "total": 0},
        "auditd": {},
        "layers": [],
        "gaps": [],
    }
    conn = db_connect(db_path)
    try:
        rows = list(conn.execute("SELECT source, kind, connected FROM sources"))
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta")}
    finally:
        conn.close()
    by_source = {str(r["source"]): int(r["connected"] or 0) for r in rows}
    watchdog = _json_meta(meta, "watchdog_summary")
    result["watchdog"] = {
        "last_run": float(watchdog.get("last_run") or 0),
        "healthy": bool(watchdog.get("healthy")),
    }

    def add_gap(message: str) -> None:
        if message not in result["gaps"]:
            result["gaps"].append(message)

    def add_layer(layer_id: str, label: str, covered: int, total: int, detail: str = "") -> None:
        result["layers"].append({
            "id": layer_id,
            "label": label,
            "covered": int(covered),
            "total": int(total),
            "detail": detail,
            "ok": int(covered) >= int(total) and int(total) > 0,
        })

    journald_ok = by_source.get("journald", 0) == 1
    try:
        out = subprocess.run(
            ["systemctl", "list-units", "--type=service", "--state=running",
             "--plain", "--no-legend", "--no-pager"],
            capture_output=True, text=True, timeout=8,
        )
        units = [line.split()[0] for line in out.stdout.splitlines() if line.strip()]
        units = [u for u in units if u.endswith(".service")]
        result["systemd"]["running"] = len(units)
        result["systemd"]["covered"] = len(units) if journald_ok else 0
        if not journald_ok and units:
            result["systemd"]["gaps"] = units
            add_gap("journald disconnected")
    except Exception as exc:
        result["systemd"]["error"] = f"{type(exc).__name__}"
    add_layer("systemd", "systemd", result["systemd"]["covered"], result["systemd"]["running"],
              "semua service running via journald" if journald_ok else "journald disconnected")
    try:
        out = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}"],
            capture_output=True, text=True, timeout=8,
        )
        names = [line.strip() for line in out.stdout.splitlines() if line.strip()]
        result["docker"]["running"] = len(names)
        covered = [n for n in names if by_source.get(f"docker:{n}", 0) == 1]
        result["docker"]["covered"] = len(covered)
        gaps = [n for n in names if n not in covered]
        result["docker"]["gaps"] = gaps
        if gaps:
            add_gap(f"docker: {', '.join(gaps[:8])}")
    except Exception as exc:
        result["docker"]["error"] = f"{type(exc).__name__}"
    add_layer("docker", "docker", result["docker"]["covered"], result["docker"]["running"],
              "semua container running tercakup")

    log_rows = [r for r in rows if str(r["kind"]) in ("file", "hermes", "app")]
    result["logs"]["total"] = len(log_rows)
    result["logs"]["connected"] = sum(1 for r in log_rows if int(r["connected"] or 0) == 1)
    if result["logs"]["connected"] < result["logs"]["total"]:
        add_gap("ada log source yang belum connected")

    for layer_id, label, kinds in (
        ("app", "app logs", ("app",)),
        ("hermes", "Hermes", ("hermes",)),
        ("file", "file logs", ("file",)),
    ):
        subset = [r for r in rows if str(r["kind"]) in kinds]
        connected = sum(1 for r in subset if int(r["connected"] or 0) == 1)
        total = len(subset)
        if connected < total:
            add_gap(f"{label}: {total - connected} belum connected")
        add_layer(layer_id, label, connected, total, f"{connected}/{total} source connected")

    audit_meta = _auditctl_status()
    result["auditd"] = audit_meta
    audit_connected = by_source.get("file:audit/audit.log", 0) == 1
    audit_ok = audit_meta.get("active") and audit_connected and int(audit_meta.get("lost") or 0) == 0
    if not audit_meta.get("active"):
        add_gap("auditd tidak active")
    if not audit_connected:
        add_gap("audit.log belum connected")
    if int(audit_meta.get("lost") or 0) > 0:
        add_gap(f"auditd lost={audit_meta.get('lost')}")
    add_layer(
        "auditd",
        "auditd",
        1 if audit_ok else 0,
        1,
        f"syscall/FIM rules + audit.log; lost={audit_meta.get('lost', 0)} backlog={audit_meta.get('backlog', 0)}"
        if audit_ok
        else "auditd/audit.log belum siap atau ada lost events",
    )

    network_sources = ("file:auth", "file:ufw", "file:fail2ban")
    net_connected = sum(1 for src in network_sources if by_source.get(src, 0) == 1)
    net_missing = [src.split(":", 1)[1] for src in network_sources if by_source.get(src, 0) != 1]
    if net_missing:
        add_gap("network logs: " + ", ".join(net_missing))
    add_layer("network", "auth/UFW/fail2ban", net_connected, len(network_sources),
              "auth.log, ufw, fail2ban source")

    telemetry = (
        ("ids", "Network flow (eBPF connect)", "file:soc-telemetry/ids.log"),
        ("runtime", "Runtime proses", "file:soc-telemetry/runtime.log"),
        ("vulnerability", "Vulnerability scan", "file:soc-telemetry/vuln.log"),
        ("integrity", "File integrity (AIDE)", "file:soc-telemetry/integrity.log"),
        ("shirudo", "Shirudo LSM", "file:soc-telemetry/shirudo.log"),
    )
    for layer_id, label, source in telemetry:
        ok = by_source.get(source, 0) == 1
        if not ok:
            add_gap(f"{label}: telemetry source belum connected")
        add_layer(layer_id, label, 1 if ok else 0, 1, source)

    wd_last = float(watchdog.get("last_run") or 0)
    if not wd_last or now - wd_last > 180:
        add_gap("watchdog heartbeat stale / belum pernah jalan")

    result["ok"] = not result["gaps"]
    with _COVERAGE_LOCK:
        _COVERAGE_CACHE.update({"ts": now, "data": result})
    return result


def build_slo(db_path: str) -> dict:
    """Compact SLO view used by the dashboard, metrics and daily report."""
    now = time.time()
    conn = db_connect(db_path)
    try:
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta")}
        src = conn.execute(
            "SELECT COUNT(*) total, COALESCE(SUM(connected),0) connected FROM sources"
        ).fetchone()
        alert_status = {
            str(r["status"] or ""): int(r["n"] or 0)
            for r in conn.execute("SELECT status, COUNT(*) n FROM alerts GROUP BY status")
        }
        open_cases = scalar(conn, "SELECT COUNT(*) FROM cases WHERE status IN ('open','ack','snoozed')")
    finally:
        conn.close()
    coverage = build_coverage(db_path)
    layers = coverage.get("layers") or []
    layers_ok = sum(1 for layer in layers if layer.get("ok"))
    sources_ok = int(src["total"] or 0) > 0 and int(src["connected"] or 0) >= int(src["total"] or 0)
    watchdog = _json_meta(meta, "watchdog_summary")
    backup = _json_meta(meta, "last_backup")
    hb = float(meta.get("heartbeat") or 0)
    hb_age = (now - hb) if hb else None
    sent = int(alert_status.get("sent") or 0)
    failed = int(alert_status.get("failed") or 0)
    delivered = sent + failed
    delivery_ratio = (sent / delivered) if delivered else 1.0
    backup_age = (now - float(backup.get("ts") or 0)) if backup else None
    checks = [
        {
            "name": "coverage",
            "ok": bool(coverage.get("ok")),
            "value": f"{layers_ok}/{len(layers)} layer",
            "target": "semua layer ok",
        },
        {
            "name": "sources",
            "ok": bool(sources_ok),
            "value": f"{int(src['connected'] or 0)}/{int(src['total'] or 0)}",
            "target": "semua source connected",
        },
        {
            "name": "watchdog",
            "ok": bool(watchdog.get("healthy")) and bool(watchdog.get("last_run"))
            and (now - float(watchdog.get("last_run") or 0)) <= 180,
            "value": (f"{round(now - float(watchdog.get('last_run') or 0))}s lalu"
                      if watchdog.get("last_run") else "belum jalan"),
            "target": "healthy, heartbeat < 180s",
        },
        {
            "name": "collector",
            "ok": hb_age is not None and hb_age <= 30,
            "value": (f"{round(hb_age)}s lalu" if hb_age is not None else "belum ada"),
            "target": "heartbeat < 30s",
        },
        {
            "name": "alert_delivery",
            "ok": delivery_ratio >= 0.99 and failed == 0,
            "value": f"{sent}/{delivered} terkirim" if delivered else "belum ada alert",
            "target": ">= 99% sukses, 0 failed",
        },
        {
            "name": "backup",
            "ok": bool(backup.get("ok")) and backup_age is not None and backup_age <= 36 * 3600,
            "value": (f"{round(backup_age / 3600, 1)}j lalu" if backup_age is not None else "belum ada"),
            "target": "harian, < 36 jam",
        },
        {
            "name": "auditd",
            "ok": bool(coverage.get("auditd", {}).get("active"))
            and int(coverage.get("auditd", {}).get("lost") or 0) == 0,
            "value": f"lost={coverage.get('auditd', {}).get('lost', 0)}",
            "target": "active, lost=0",
        },
    ]
    return {
        "generated_at": now,
        "ok": all(c["ok"] for c in checks),
        "checks": checks,
        "layers_ok": layers_ok,
        "layers_total": len(layers),
        "open_cases": int(open_cases or 0),
        "delivery_ratio": round(delivery_ratio, 4),
        "backup_age_sec": backup_age,
    }


def build_metrics(db_path: str) -> str:
    now = time.time()
    lines: list[str] = []
    conn = db_connect(db_path)
    try:
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta")}
        src = conn.execute(
            "SELECT COUNT(*) total, COALESCE(SUM(connected),0) connected FROM sources"
        ).fetchone()
        alerts = conn.execute(
            "SELECT COALESCE(SUM(CASE WHEN case_status='open' THEN 1 ELSE 0 END),0) open,"
            "COALESCE(SUM(CASE WHEN case_status='ack' THEN 1 ELSE 0 END),0) ack,"
            "COALESCE(SUM(CASE WHEN case_status='snoozed' THEN 1 ELSE 0 END),0) snoozed,"
            "COALESCE(SUM(CASE WHEN case_status IN ('resolved','false_positive') THEN 1 ELSE 0 END),0) closed "
            "FROM alerts"
        ).fetchone()
        cases_open = scalar(conn, "SELECT COUNT(*) FROM cases WHERE status IN ('open','ack','snoozed')")
        coverage = build_coverage(db_path)
        layers_ok = sum(1 for layer in coverage.get("layers", []) if layer.get("ok"))
        connected_sources = int(src["connected"] or 0)
        total_sources = int(src["total"] or 0)
        def gauge(name: str, value, help_text: str) -> None:
            lines.append(f"# HELP {name} {help_text}")
            lines.append(f"# TYPE {name} gauge")
            lines.append(f"{name} {value}")
        gauge("alderson_up", 1, "Alderson dashboard process is up")
        gauge("alderson_collector_heartbeat_timestamp_seconds", meta.get("heartbeat") or 0, "Collector heartbeat")
        gauge("alderson_sidecar_up", 1 if str(meta.get("sidecar_ok") or "0") == "1" else 0, "Local scorer sidecar health")
        gauge("alderson_sources_total", total_sources, "Configured sources")
        gauge("alderson_sources_connected", connected_sources, "Connected sources")
        gauge("alderson_coverage_layers_ok", layers_ok, "Coverage layers fully covered")
        gauge("alderson_coverage_layers_total", len(coverage.get("layers", [])), "Coverage layers")
        gauge("alderson_queue_raw", meta.get("queue_raw") or 0, "Raw queue depth")
        gauge("alderson_queue_scored", meta.get("queue_scored") or 0, "Scored queue depth")
        gauge("alderson_queue_results", meta.get("queue_results") or 0, "Result queue depth")
        gauge("alderson_events_total", meta.get("events_total") or 0, "Events processed")
        gauge("alderson_alerts_created_total", meta.get("alerts_created") or 0, "Alerts created")
        gauge("alderson_alerts_sent_total", meta.get("alerts_sent") or 0, "Alerts sent")
        gauge("alderson_alerts_failed_total", meta.get("alerts_failed") or 0, "Alerts failed")
        gauge("alderson_alerts_suppressed_total", meta.get("alerts_suppressed") or 0, "Alerts suppressed")
        gauge("alderson_alerts_open", alerts["open"], "Alerts with open status")
        gauge("alderson_alerts_ack", alerts["ack"], "Alerts acknowledged")
        gauge("alderson_alerts_snoozed", alerts["snoozed"], "Alerts snoozed")
        gauge("alderson_cases_open", cases_open, "Open cases")
        gauge("alderson_auditd_lost", coverage.get("auditd", {}).get("lost", 0), "auditd lost events")
        gauge("alderson_auditd_backlog", coverage.get("auditd", {}).get("backlog", 0), "auditd backlog")
        watchdog = _json_meta(meta, "watchdog_summary")
        if watchdog:
            gauge("alderson_watchdog_last_run_timestamp_seconds", watchdog.get("last_run") or 0, "Watchdog last run")
            gauge("alderson_watchdog_healthy", 1 if watchdog.get("healthy") else 0, "Watchdog state")
        backup = _json_meta(meta, "last_backup")
        gauge("alderson_last_backup_timestamp_seconds", (backup or {}).get("ts") or 0, "Last successful SQLite backup")
        gauge("alderson_last_backup_ok", 1 if (backup or {}).get("ok") else 0, "Last backup succeeded")
        slo = build_slo(db_path)
        lines.append("# HELP alderson_slo_ok SLO check pass=1 fail=0")
        lines.append("# TYPE alderson_slo_ok gauge")
        for check in slo.get("checks", []):
            value = 1 if check.get("ok") else 0
            lines.append(f'alderson_slo_ok{{check="{check.get("name")}"}} {value}')
        for row in conn.execute(
            f"SELECT category, COALESCE(SUM(events),0) n FROM stats WHERE minute >= ? AND category IN {SECURITY_SQL} GROUP BY category",
            (int(now // 60) - 1440,),
        ):
            lines.append(f'alderson_security_events_24h{{category="{row["category"]}"}} {int(row["n"] or 0)}')
    finally:
        conn.close()
    return "\n".join(lines) + "\n"


def _alert_row(conn, row) -> dict:
    item = dict(row)
    item["soc"] = describe_alert(item)
    return item


def query_events(db_path: str, query: dict, limit_cap: int = 200) -> list[dict]:
    conn = db_connect(db_path)
    try:
        where = ["1=1"]
        params: list = []
        filt = (query.get("filter") or ["all"])[0]
        if filt == "watch":
            where.append("tier IN ('watch','verify','incident_page','auto_block')")
        elif filt == "incident":
            where.append("tier IN ('incident_page','auto_block')")
        elif filt == "security":
            where.append(f"category IN {SECURITY_SQL}")
        tier = (query.get("tier") or [""])[0]
        if tier:
            where.append("tier=?")
            params.append(tier)
        category = (query.get("category") or [""])[0]
        if category:
            where.append("category=?")
            params.append(category)
        source = (query.get("source") or [""])[0]
        if source:
            where.append("source=?")
            params.append(source)
        q = (query.get("q") or [""])[0].strip()
        if q:
            like = f"%{q}%"
            where.append("(raw LIKE ? OR template_key LIKE ? OR entity_id LIKE ? OR source LIKE ?)")
            params += [like, like, like, like]
        try:
            limit = max(1, min(limit_cap, int((query.get("limit") or ["60"])[0])))
        except Exception:
            limit = 60
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, ts, source, surface, category, entity_id, tier, event_score, entity_score, "
                "syntax_hit, syntax_evidence, template_key, raw, lines, alert_eligible FROM events "
                f"WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT ?",
                (*params, limit),
            )
        ]
        return rows
    finally:
        conn.close()


def query_alerts(db_path: str, query: dict, limit_cap: int = 200, offset: int = 0) -> dict:
    conn = db_connect(db_path)
    try:
        where = ["1=1"]
        params: list = []
        q = (query.get("q") or [""])[0].strip()
        if q:
            like = f"%{q}%"
            where.append("(raw LIKE ? OR entity_id LIKE ? OR template_key LIKE ? OR syntax_evidence LIKE ? OR source LIKE ?)")
            params += [like, like, like, like, like]
        case_status = (query.get("case_status") or query.get("status") or [""])[0]
        if case_status:
            where.append("case_status=?")
            params.append(case_status)
        category = (query.get("category") or [""])[0]
        if category:
            where.append("category=?")
            params.append(category)
        delivery = (query.get("delivery") or [""])[0]
        if delivery:
            where.append("status=?")
            params.append(delivery)
        try:
            limit = max(1, min(limit_cap, int((query.get("limit") or ["40"])[0])))
        except Exception:
            limit = 40
        try:
            offset = max(0, int(offset or (query.get("offset") or ["0"])[0]))
        except Exception:
            offset = 0
        total = scalar(conn, f"SELECT COUNT(*) FROM alerts WHERE {' AND '.join(where)}", tuple(params), 0)
        rows = []
        for r in conn.execute(
            "SELECT id, ts, tier, category, source, surface, entity_id, template_key, syntax_evidence, "
            "event_score, entity_score, raw, status, error, telegram_message_id, case_id, case_status, "
            "ack_at, ack_by, resolved_at, snooze_until, notes, context FROM alerts "
            f"WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT ? OFFSET ?",
            (*params, limit, offset),
        ):
            rows.append(_alert_row(conn, r))
        return {"alerts": rows, "total": int(total), "limit": limit, "offset": offset}
    finally:
        conn.close()


def build_timeline(db_path: str, entity: str, hours: float = 24.0, limit: int = 200) -> dict:
    entity = str(entity or "").strip()
    if not entity:
        return {"entity": "", "events": [], "alerts": [], "cases": [], "correlations": [], "notes": [], "actions": []}
    conn = db_connect(db_path)
    try:
        now = time.time()
        hours = max(1.0, min(168.0, float(hours)))
        since = now - hours * 3600
        limit = max(10, min(500, int(limit)))
        like = f"%{entity}%"
        events = [
            dict(r)
            for r in conn.execute(
                "SELECT id, ts, source, surface, category, entity_id, tier, event_score, entity_score, "
                "syntax_hit, syntax_evidence, template_key, raw, lines, alert_eligible FROM events "
                "WHERE (entity_id=? OR raw LIKE ?) AND ts>=? ORDER BY ts DESC LIMIT ?",
                (entity, like, since, limit),
            )
        ]
        alert_rows = []
        for r in conn.execute(
            "SELECT id, ts, tier, category, source, surface, entity_id, template_key, syntax_evidence, "
            "event_score, entity_score, raw, status, error, telegram_message_id, case_id, case_status, "
            "ack_at, ack_by, resolved_at, snooze_until, notes, context FROM alerts "
            "WHERE (entity_id=? OR raw LIKE ?) AND ts>=? ORDER BY ts DESC LIMIT ?",
            (entity, like, since, limit),
        ):
            alert_rows.append(_alert_row(conn, r))
        cases = [
            dict(r)
            for r in conn.execute(
                "SELECT id, opened_ts, updated_ts, closed_ts, title, entity_id, severity, status, "
                "summary, ack_by, ack_at, snooze_until, alert_count FROM cases "
                "WHERE entity_id=? ORDER BY updated_ts DESC LIMIT 50",
                (entity,),
            )
        ]
        correlations = [
            dict(r)
            for r in conn.execute(
                "SELECT id, ts, rule, entity_id, alert_id, summary, evidence FROM correlations "
                "WHERE entity_id=? AND ts>=? ORDER BY ts DESC LIMIT 50",
                (entity, since),
            )
        ]
        case_ids = [int(c["id"]) for c in cases]
        notes = []
        if case_ids:
            marks = ",".join("?" for _ in case_ids)
            notes = [
                dict(r)
                for r in conn.execute(
                    f"SELECT id, case_id, ts, author, note, kind FROM case_notes WHERE case_id IN ({marks}) "
                    "ORDER BY ts DESC LIMIT 100",
                    tuple(case_ids),
                )
            ]
        alert_ids = [int(a["id"]) for a in alert_rows]
        actions = []
        if alert_ids:
            marks = ",".join("?" for _ in alert_ids)
            actions = [
                dict(r)
                for r in conn.execute(
                    f"SELECT id, ts, alert_id, action, target, actor, ttl_sec, status, detail FROM response_actions "
                    f"WHERE alert_id IN ({marks}) ORDER BY ts DESC LIMIT 100",
                    tuple(alert_ids),
                )
            ]
        return {
            "entity": entity,
            "since": since,
            "hours": hours,
            "events": events,
            "alerts": alert_rows,
            "cases": cases,
            "correlations": correlations,
            "notes": notes,
            "actions": actions,
        }
    finally:
        conn.close()


def list_cases(db_path: str, query: dict) -> dict:
    conn = db_connect(db_path)
    try:
        where = ["1=1"]
        params: list = []
        status = (query.get("status") or [""])[0]
        if status:
            where.append("status=?")
            params.append(status)
        q = (query.get("q") or [""])[0].strip()
        if q:
            like = f"%{q}%"
            where.append("(title LIKE ? OR entity_id LIKE ? OR summary LIKE ? OR CAST(id AS TEXT)=?)")
            params += [like, like, like, q]
        try:
            limit = max(1, min(200, int((query.get("limit") or ["60"])[0])))
        except Exception:
            limit = 60
        rows = [
            dict(r)
            for r in conn.execute(
                f"SELECT id, opened_ts, updated_ts, closed_ts, title, entity_id, severity, status, "
                f"summary, ack_by, ack_at, snooze_until, alert_count FROM cases WHERE {' AND '.join(where)} "
                "ORDER BY updated_ts DESC LIMIT ?",
                (*params, limit),
            )
        ]
        counts = {
            str(r["status"] or "open"): int(r["n"] or 0)
            for r in conn.execute("SELECT status, COUNT(*) n FROM cases GROUP BY status")
        }
        return {"cases": rows, "counts": counts}
    finally:
        conn.close()


def get_case_detail(db_path: str, case_id: int) -> tuple[int, dict]:
    conn = db_connect(db_path)
    try:
        cur = conn.execute(
            "SELECT id, opened_ts, updated_ts, closed_ts, title, entity_id, severity, status, "
            "summary, ack_by, ack_at, snooze_until, alert_count FROM cases WHERE id=?",
            (int(case_id),),
        )
        row = cur.fetchone()
        if row is None:
            return 404, {"error": "case_not_found"}
        case = dict(row)
        alerts = []
        for r in conn.execute(
            "SELECT a.id, a.ts, a.tier, a.category, a.source, a.surface, a.entity_id, a.template_key, "
            "a.syntax_evidence, a.event_score, a.entity_score, a.raw, a.status, a.error, a.telegram_message_id, "
            "a.case_id, a.case_status, a.ack_at, a.ack_by, a.resolved_at, a.snooze_until, a.notes, a.context "
            "FROM alerts a JOIN case_alerts ca ON ca.alert_id=a.id WHERE ca.case_id=? ORDER BY a.ts DESC LIMIT 100",
            (int(case_id),),
        ):
            alerts.append(_alert_row(conn, r))
        notes = [
            dict(r)
            for r in conn.execute(
                "SELECT id, ts, author, note, kind FROM case_notes WHERE case_id=? ORDER BY ts DESC LIMIT 100",
                (int(case_id),),
            )
        ]
        alerts_all = conn.execute(
            "SELECT id, raw FROM alerts a JOIN case_alerts ca ON ca.alert_id=a.id WHERE ca.case_id=?",
            (int(case_id),),
        ).fetchall()
        timeline = []
        entity = case.get("entity_id") or ""
        if entity:
            hours = max(1.0, min(168.0, (time.time() - float(case["opened_ts"])) / 3600 + 1))
            timeline = build_timeline(db_path, entity, hours=hours, limit=150)["events"]
        return 200, {"case": case, "alerts": alerts, "notes": notes, "timeline": timeline}
    finally:
        conn.close()


def handle_api(db_path: str, path: str, query: dict, cfg: dict) -> tuple[int, dict]:
    if path == "/api/overview":
        return 200, build_overview(db_path)
    if path == "/api/slo":
        return 200, build_slo(db_path)
    if path == "/api/coverage":
        return 200, build_coverage(db_path)
    if path == "/api/events":
        return 200, {"events": query_events(db_path, query), "count": 0}
    if path == "/api/alerts":
        return 200, query_alerts(db_path, query)
    if path == "/api/sources":
        conn = db_connect(db_path)
        try:
            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT source, kind, path, connected, lines, events, errors, last_ts, last_error, updated_at "
                    "FROM sources ORDER BY events DESC, lines DESC"
                )
            ]
            return 200, {"sources": rows}
        finally:
            conn.close()
    if path == "/api/templates":
        conn = db_connect(db_path)
        try:
            hour_now = int(time.time() // 3600)
            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT template_key, surface, category, tier, SUM(events) events FROM templates "
                    "WHERE hour >= ? GROUP BY template_key, surface, category, tier ORDER BY events DESC LIMIT 20",
                    (hour_now - 24,),
                )
            ]
            return 200, {"templates": rows}
        finally:
            conn.close()
    if path == "/api/cases":
        return 200, list_cases(db_path, query)
    m = re.fullmatch(r"/api/cases/(\d+)", path)
    if m:
        return get_case_detail(db_path, int(m.group(1)))
    if path == "/api/timeline":
        entity = (query.get("entity") or [""])[0]
        try:
            hours = float((query.get("hours") or ["24"])[0])
        except Exception:
            hours = 24.0
        try:
            limit = int((query.get("limit") or ["200"])[0])
        except Exception:
            limit = 200
        return 200, build_timeline(db_path, entity, hours, limit)
    if path == "/api/playbook/status" or path == "/api/playbook/blocks":
        cfg_with_db = dict(cfg)
        cfg_with_db["db_path"] = cfg.get("db_path") or db_path
        return 200, {"playbook": playbook_status(cfg_with_db), "blocks": list_blocks(cfg_with_db)}
    if path == "/api/watchdog":
        conn = db_connect(db_path)
        try:
            meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta")}
        finally:
            conn.close()
        return 200, {
            "watchdog": _json_meta(meta, "watchdog_summary"),
            "coverage": build_coverage(db_path),
            "service": {
                "heartbeat": float(meta.get("heartbeat") or 0),
                "sidecar_ok": str(meta.get("sidecar_ok") or "0") == "1",
                "queue_raw": int(meta.get("queue_raw") or 0),
                "queue_scored": int(meta.get("queue_scored") or 0),
                "queue_results": int(meta.get("queue_results") or 0),
            },
        }
    if path == "/api/health":
        cov = build_coverage(db_path)
        return 200, {"ok": bool(cov.get("ok")), "gaps": cov.get("gaps", []), "layers": cov.get("layers", [])}
    return 404, {"error": "not_found"}


def handle_post(db_path: str, path: str, body: dict, cfg: dict, session: dict) -> tuple[int, dict]:
    actor = f"dashboard:{session.get('u', 'operator')}"
    m = re.fullmatch(r"/api/alerts/(\d+)/action", path)
    if m:
        aid = int(m.group(1))
        action = str(body.get("action") or "").strip().lower()
        if action == "block":
            conn = db_write(db_path)
            try:
                row = conn.execute("SELECT entity_id FROM alerts WHERE id=?", (aid,)).fetchone()
            finally:
                conn.close()
            if row is None:
                return 404, {"error": "alert_not_found"}
            entity = str(row["entity_id"] or "")
            cfg_with_db = dict(cfg)
            cfg_with_db["db_path"] = db_path
            result = block_ip(
                entity,
                cfg_with_db,
                ttl_sec=int(body.get("ttl_sec") or 300),
                alert_id=aid,
                actor=actor,
                reason=str(body.get("note") or "dashboard one-click"),
                db_path=db_path,
            )
            if not result.get("ok"):
                return 400, result
            return 200, result
        conn = db_write(db_path)
        try:
            result = apply_alert_action(
                conn,
                aid,
                action,
                actor,
                note=str(body.get("note") or ""),
                snooze_sec=int(body.get("snooze_sec") or 3600),
            )
            conn.commit()
        finally:
            conn.close()
        if not result.get("ok"):
            return 400, result
        return 200, result
    m = re.fullmatch(r"/api/cases/(\d+)/notes", path)
    if m:
        case_id = int(m.group(1))
        note = str(body.get("note") or "").strip()
        if not note:
            return 400, {"error": "note_required"}
        conn = db_write(db_path)
        try:
            exists = conn.execute("SELECT id FROM cases WHERE id=?", (case_id,)).fetchone()
            if exists is None:
                return 404, {"error": "case_not_found"}
            note_id = add_case_note(conn, case_id, actor, note, str(body.get("kind") or "note"))
            conn.commit()
            return 200, {"ok": True, "note_id": note_id}
        finally:
            conn.close()
    if path == "/api/playbook/block":
        cfg_with_db = dict(cfg)
        cfg_with_db["db_path"] = db_path
        result = block_ip(
            str(body.get("target") or ""),
            cfg_with_db,
            ttl_sec=int(body.get("ttl_sec") or 300),
            alert_id=int(body["alert_id"]) if body.get("alert_id") else None,
            actor=actor,
            reason=str(body.get("reason") or "dashboard playbook"),
            db_path=db_path,
        )
        return (200, result) if result.get("ok") else (400, result)
    if path == "/api/playbook/unblock":
        cfg_with_db = dict(cfg)
        cfg_with_db["db_path"] = db_path
        result = unblock_ip(str(body.get("target") or ""), cfg_with_db, actor=actor, db_path=db_path)
        return (200, result) if result.get("ok") else (400, result)
    return 404, {"error": "not_found"}


def export_payload(db_path: str, query: dict) -> tuple[str, str, bytes]:
    kind = (query.get("type") or ["alerts"])[0].lower()
    fmt = (query.get("format") or ["csv"])[0].lower()
    if kind == "alerts":
        data = query_alerts(db_path, query, limit_cap=5000)["alerts"]
        flat = []
        for row in data:
            flat.append({
                "id": row.get("id"), "ts": row.get("ts"), "tier": row.get("tier"),
                "category": row.get("category"), "source": row.get("source"),
                "surface": row.get("surface"), "entity_id": row.get("entity_id"),
                "case_id": row.get("case_id"), "case_status": row.get("case_status"),
                "ack_by": row.get("ack_by"), "snooze_until": row.get("snooze_until"),
                "resolved_at": row.get("resolved_at"), "delivery_status": row.get("status"),
                "severity": (row.get("soc") or {}).get("severity"),
                "title": (row.get("soc") or {}).get("title"),
                "raw": row.get("raw"),
            })
        fields = ["id", "ts", "tier", "category", "source", "surface", "entity_id", "case_id",
                  "case_status", "ack_by", "snooze_until", "resolved_at", "delivery_status",
                  "severity", "title", "raw"]
        filename = "alderson-alerts"
    elif kind == "events":
        data = query_events(db_path, query, limit_cap=5000)
        fields = ["id", "ts", "source", "surface", "category", "entity_id", "tier",
                  "event_score", "entity_score", "syntax_evidence", "template_key", "raw"]
        filename = "alderson-events"
    elif kind == "cases":
        data = list_cases(db_path, {**query, "limit": ["5000"]})["cases"]
        fields = ["id", "opened_ts", "updated_ts", "closed_ts", "title", "entity_id",
                  "severity", "status", "summary", "ack_by", "ack_at", "snooze_until", "alert_count"]
        filename = "alderson-cases"
    else:
        return "application/json", "unknown.json", b"{}"
    if fmt == "json":
        return "application/json; charset=utf-8", filename + ".json", json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in data:
        writer.writerow(row)
    return "text/csv; charset=utf-8", filename + ".csv", buf.getvalue().encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = "AldersonDash/2.0"
    db_path = ""
    config: dict = {}
    auth_secret = ""
    auth_user = "admin"
    password_hash = ""
    session_ttl = 43200
    index_path = INDEX_PATH
    login_path = LOGIN_PATH
    fail_lock = threading.Lock()
    login_failures: dict[str, list[float]] = collections.defaultdict(list)

    def log_message(self, format, *args):
        return

    def _base_headers(self, extra: dict | None = None) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cache-Control", "no-store")
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)

    def _send_bytes(self, code: int, body: bytes, content_type: str, extra: list[tuple[str, str]] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._base_headers()
        for key, value in extra or []:
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _send_json(self, code: int, payload: dict, extra: list[tuple[str, str]] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send_bytes(code, body, "application/json; charset=utf-8", extra)

    def _send_text(self, code: int, text: str, content_type: str, extra: list[tuple[str, str]] | None = None) -> None:
        self._send_bytes(code, text.encode("utf-8"), content_type, extra)

    def _redirect(self, location: str, extra: list[tuple[str, str]] | None = None) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self._base_headers()
        for key, value in extra or []:
            self.send_header(key, value)
        self.end_headers()

    def _session_revoked_before(self) -> float:
        try:
            conn = db_connect(self.db_path)
            try:
                return float(get_meta(conn, "dashboard_sessions_revoked_at", "0") or 0)
            finally:
                conn.close()
        except Exception:
            return 0.0

    def _session(self) -> dict | None:
        cookies = parse_cookies(self.headers.get("Cookie"))
        token = cookies.get(COOKIE_NAME, "")
        if not token:
            return None
        return verify_session(self.auth_secret, token, self._session_revoked_before())

    def _csrf_ok(self, session: dict) -> bool:
        given = str(self.headers.get("X-CSRF-Token") or "")
        expected = str(session.get("c") or "")
        return bool(given and expected and hmac.compare_digest(given, expected))

    def _serve_login(self, error: str = "", status: int = 200) -> None:
        try:
            with open(self.login_path, "rb") as fh:
                body = fh.read().decode("utf-8", "replace")
        except OSError:
            self._send_json(404, {"error": "login_page_missing"})
            return
        if error:
            body = body.replace("{{ERROR}}", error.replace("<", "&lt;").replace(">", "&gt;"))
            body = body.replace("{{ERROR_STYLE}}", "")
        else:
            body = body.replace("{{ERROR}}", "")
            body = body.replace("{{ERROR_STYLE}}", "hidden")
        self._send_bytes(status, body.encode("utf-8"), "text/html; charset=utf-8")

    def _client_ip(self) -> str:
        for header in ("CF-Connecting-IP", "X-Forwarded-For", "X-Real-IP"):
            value = (self.headers.get(header) or "").strip()
            if value:
                return value.split(",")[0].strip()[:80]
        return str(self.client_address[0] if self.client_address else "unknown")

    def _login_blocked(self, key: str) -> bool:
        now = time.time()
        with self.fail_lock:
            failures = [t for t in self.login_failures.get(key, []) if now - t < 300]
            self.login_failures[key] = failures
            return len(failures) >= 5

    def _record_login_failure(self, key: str) -> None:
        with self.fail_lock:
            now = time.time()
            failures = [t for t in self.login_failures.get(key, []) if now - t < 300]
            failures.append(now)
            self.login_failures[key] = failures[-20:]

    def _clear_login_failures(self, key: str) -> None:
        with self.fail_lock:
            self.login_failures.pop(key, None)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        path = parsed.path or "/"
        if path == "/healthz":
            self._send_json(200, {"status": "ok", "service": "alderson-dashboard"})
            return
        if path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return
        session = self._session()
        if path == "/login":
            if session:
                self._redirect("/")
                return
            if self._login_blocked(self._client_ip()):
                self._serve_login("Terlalu banyak percobaan login. Coba lagi beberapa menit.", 429)
                return
            self._serve_login()
            return
        if session is None:
            if path.startswith("/api/"):
                self._send_json(401, {"error": "unauthorized"})
            else:
                self._redirect("/login?next=" + quote(self.path if self.path.startswith("/") else "/", safe="/"))
            return
        if path == "/":
            try:
                with open(self.index_path, "rb") as fh:
                    body = fh.read()
            except OSError:
                self._send_json(404, {"error": "index_missing"})
                return
            self._send_bytes(200, body, "text/html; charset=utf-8")
            return
        if path == "/api/auth/session":
            self._send_json(200, {"user": session.get("u"), "csrf": session.get("c")})
            return
        if path == "/api/metrics":
            self._send_text(200, build_metrics(self.db_path), "text/plain; version=0.0.4; charset=utf-8")
            return
        if path == "/api/export":
            try:
                content_type, filename, body = export_payload(self.db_path, query)
            except Exception as exc:
                self._send_json(500, {"error": f"{type(exc).__name__}: {exc}"})
                return
            self._send_bytes(
                200,
                body,
                content_type,
                [("Content-Disposition", f'attachment; filename="{filename}"')],
            )
            return
        if path.startswith("/api/"):
            try:
                code, payload = handle_api(self.db_path, path, query, self.config)
            except sqlite3.Error as exc:
                code, payload = 503, {"error": f"db: {exc}"}
            except Exception as exc:
                code, payload = 500, {"error": f"{type(exc).__name__}: {exc}"}
            self._send_json(code, payload)
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        length = int(self.headers.get("Content-Length") or 0)
        if path == "/login":
            key = self._client_ip()
            if self._login_blocked(key):
                self._serve_login("Terlalu banyak percobaan login. Coba lagi beberapa menit.", 429)
                return
            if length > 4096:
                self._serve_login("Request terlalu besar.", 400)
                return
            raw = self.rfile.read(length).decode("utf-8", "replace")
            form = parse_qs(raw)
            username = (form.get("username") or [""])[0].strip()
            password = (form.get("password") or [""])[0]
            next_url = (form.get("next") or ["/"])[0]
            if not next_url.startswith("/") or next_url.startswith("//"):
                next_url = "/"
            if username and password and hmac.compare_digest(username, self.auth_user) and verify_password(password, self.password_hash):
                self._clear_login_failures(key)
                session_value = sign_session(self.auth_secret, username, self.session_ttl)
                cookie = make_cookie(COOKIE_NAME, session_value, self.session_ttl, secure=True)
                self._redirect(next_url, [("Set-Cookie", cookie)])
                return
            self._record_login_failure(key)
            self._serve_login("Username atau password salah.", 401)
            return
        session = self._session()
        if session is None:
            self._send_json(401, {"error": "unauthorized"})
            return
        if path in ("/api/auth/logout", "/api/auth/logout-all"):
            if not self._csrf_ok(session):
                self._send_json(403, {"error": "csrf_failed"})
                return
            extra = [("Set-Cookie", clear_cookie(COOKIE_NAME, secure=True))]
            if path == "/api/auth/logout-all":
                conn = db_write(self.db_path)
                try:
                    set_meta(conn, "dashboard_sessions_revoked_at", time.time() + 1)
                    conn.commit()
                finally:
                    conn.close()
            self._send_json(200, {"ok": True}, extra)
            return
        if not path.startswith("/api/"):
            self._send_json(404, {"error": "not_found"})
            return
        if not self._csrf_ok(session):
            self._send_json(403, {"error": "csrf_failed"})
            return
        if length > 1_000_000:
            self._send_json(413, {"error": "payload_too_large"})
            return
        raw = self.rfile.read(length).decode("utf-8", "replace")
        try:
            body = json.loads(raw or "{}")
            if not isinstance(body, dict):
                raise ValueError("json object required")
        except Exception:
            self._send_json(400, {"error": "invalid_json"})
            return
        try:
            code, payload = handle_post(self.db_path, path, body, self.config, session)
        except sqlite3.Error as exc:
            code, payload = 503, {"error": f"db: {exc}"}
        except Exception as exc:
            code, payload = 500, {"error": f"{type(exc).__name__}: {exc}"}
        self._send_json(code, payload)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="/opt/alderson/monitor/config.json")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8098)
    args = parser.parse_args()
    cfg = load_config(args.config)
    auth_cfg = load_auth(cfg.get("dashboard_auth_env", AUTH_ENV_PATH))
    Handler.db_path = cfg["db_path"]
    Handler.config = cfg
    Handler.config["db_path"] = cfg["db_path"]
    Handler.auth_user = auth_cfg.get("DASHBOARD_USER", "admin")
    Handler.password_hash = auth_cfg.get("DASHBOARD_PASSWORD_HASH", "")
    Handler.auth_secret = auth_cfg.get("DASHBOARD_SESSION_SECRET", "")
    try:
        Handler.session_ttl = int(auth_cfg.get("DASHBOARD_SESSION_TTL", "43200"))
    except ValueError:
        Handler.session_ttl = 43200
    Handler.index_path = cfg.get("dashboard_index", INDEX_PATH)
    Handler.login_path = cfg.get("dashboard_login", LOGIN_PATH)
    if not Handler.auth_secret or not Handler.password_hash:
        print("dashboard auth config missing (dashboard-auth.env)", flush=True)
        return 1
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.daemon_threads = True
    print(f"alderson dashboard listening on {args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
