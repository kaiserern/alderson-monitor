#!/usr/bin/env python3
"""Alderson watchdog: monitors the monitor and sends Telegram alerts on drift."""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time

from common import hostname, load_config
from dashboard import build_coverage, db_connect
from db import set_meta
from telegram_sender import load_telegram_credentials, send_telegram_message


def _load_state(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_state(path: str, data: dict) -> None:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))
        os.chmod(tmp, 0o640)
        os.replace(tmp, path)
    except Exception as exc:
        print(f"state write error: {type(exc).__name__}: {exc}", flush=True)


def collect_checks(cfg: dict, previous_state: dict) -> dict:
    now = time.time()
    wcfg = cfg.get("watchdog") or {}
    checks: list[str] = []
    details: dict = {}
    db_path = cfg["db_path"]
    conn = db_connect(db_path)
    try:
        meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta")}
        src = conn.execute(
            "SELECT COUNT(*) total, COALESCE(SUM(connected),0) connected FROM sources"
        ).fetchone()
        queues = {
            "raw": int(meta.get("queue_raw") or 0),
            "scored": int(meta.get("queue_scored") or 0),
            "results": int(meta.get("queue_results") or 0),
        }
    finally:
        conn.close()

    heartbeat = float(meta.get("heartbeat") or 0)
    hb_age = now - heartbeat if heartbeat else None
    hb_limit = float(wcfg.get("heartbeat_max_age_sec") or 30)
    if not heartbeat:
        checks.append("collector belum pernah heartbeat")
    elif hb_age is not None and hb_age > hb_limit:
        checks.append(f"collector lag {hb_age:.0f}s (limit {hb_limit:.0f}s)")
    details["collector_heartbeat_age_sec"] = round(hb_age, 1) if hb_age is not None else None

    connected = int(src["connected"] or 0)
    total = int(src["total"] or 0)
    details["sources_connected"] = connected
    details["sources_total"] = total
    if total == 0:
        checks.append("tidak ada source terdaftar")
    elif connected < total:
        checks.append(f"source turun: {connected}/{total} connected")
    prev_connected = previous_state.get("sources_connected")
    if prev_connected is not None and connected < int(prev_connected):
        checks.append(f"jumlah connected source turun dari {prev_connected} ke {connected}")

    raw_max = int(wcfg.get("queue_raw_max") or 1000)
    scored_max = int(wcfg.get("queue_scored_max") or 1000)
    results_max = int(wcfg.get("queue_results_max") or 500)
    if queues["raw"] > raw_max:
        checks.append(f"queue raw numpuk: {queues['raw']} > {raw_max}")
    if queues["scored"] > scored_max:
        checks.append(f"queue scored numpuk: {queues['scored']} > {scored_max}")
    if queues["results"] > results_max:
        checks.append(f"queue results numpuk: {queues['results']} > {results_max}")
    details["queues"] = queues

    sidecar_ok = str(meta.get("sidecar_ok") or "0") == "1"
    sidecar_errors = int(meta.get("sidecar_errors") or 0)
    prev_errors = previous_state.get("sidecar_errors")
    error_delta = max(0, sidecar_errors - int(prev_errors)) if prev_errors is not None else 0
    sidecar_delta_limit = int(wcfg.get("sidecar_errors_delta") or 5)
    if not sidecar_ok:
        checks.append("sidecar/model offline")
    if error_delta >= sidecar_delta_limit:
        checks.append(f"sidecar/model error naik +{error_delta} (total {sidecar_errors})")
    sidecar_last_error = str(meta.get("sidecar_last_error") or "")
    if sidecar_last_error and not sidecar_ok:
        checks.append(f"sidecar error: {sidecar_last_error[:160]}")
    details["sidecar_ok"] = sidecar_ok
    details["sidecar_errors"] = sidecar_errors

    coverage = build_coverage(db_path)
    cov_gaps = [g for g in (coverage.get("gaps") or []) if g != "watchdog heartbeat stale / belum pernah jalan"]
    for gap in cov_gaps:
        if gap not in checks:
            checks.append(gap)
    audit = coverage.get("auditd") or {}
    if int(audit.get("lost") or 0) > 0:
        checks.append(f"auditd lost={audit.get('lost')}")
    details["coverage_gaps"] = cov_gaps
    details["auditd"] = {
        "active": bool(audit.get("active")),
        "lost": int(audit.get("lost") or 0),
        "backlog": int(audit.get("backlog") or 0),
    }
    details["layers_ok"] = sum(1 for l in (coverage.get("layers") or []) if l.get("ok"))
    details["layers_total"] = len(coverage.get("layers") or [])
    try:
        backup = json.loads(meta.get("last_backup") or "{}")
    except Exception:
        backup = {}
    backup_ts = float(backup.get("ts") or 0)
    backup_max_age = float(wcfg.get("backup_max_age_sec") or 129600)
    if not backup or not backup.get("ok"):
        checks.append("backup SQLite belum ada / terakhir gagal")
    elif now - backup_ts > backup_max_age:
        checks.append(f"backup SQLite basi {round((now - backup_ts) / 3600, 1)}j (limit {round(backup_max_age / 3600, 1)}j)")
    details["backup_ts"] = backup_ts
    details["backup_ok"] = bool(backup.get("ok"))
    return {
        "now": now,
        "ok": not checks,
        "checks": checks,
        "details": details,
        "coverage": coverage,
        "meta": meta,
        "sources_connected": connected,
        "sources_total": total,
        "sidecar_errors": sidecar_errors,
    }


def format_message(host: str, checks: list[str], details: dict, now: float) -> str:
    lines = [
        "[ALDERSON WATCHDOG]",
        f"host: {host}",
        f"waktu: {time.strftime('%Y-%m-%d %H:%M:%S %Z', time.localtime(now))}",
        "",
        "Status: DEGRADED / GAP",
        "",
        "Temuan:",
    ]
    for item in checks[:20]:
        lines.append(f"- {item}")
    lines += [
        "",
        "Ringkasan:",
        f"- source connected: {details.get('sources_connected')}/{details.get('sources_total')}",
        f"- queue raw/scored/results: {details.get('queues', {}).get('raw')}/{details.get('queues', {}).get('scored')}/{details.get('queues', {}).get('results')}",
        f"- sidecar ok: {details.get('sidecar_ok')} · errors: {details.get('sidecar_errors')}",
        f"- coverage layer ok: {details.get('layers_ok')}/{details.get('layers_total')}",
        "",
        "Ini alert otomatis dari dead-man switch Alderson. Periksa dashboard dan service terkait.",
    ]
    return "\n".join(lines)[:3900]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="/opt/alderson/monitor/config.json")
    parser.add_argument("--dry-run", action="store_true", help="write state but do not send Telegram")
    parser.add_argument("--force-alert", action="store_true")
    args = parser.parse_args()
    cfg = load_config(args.config)
    wcfg = cfg.get("watchdog") or {}
    state_path = wcfg.get("state_path") or "/var/lib/alderson/watchdog-state.json"
    state = _load_state(state_path)
    result = collect_checks(cfg, state)
    now = result["now"]
    checks = result["checks"]
    details = result["details"]
    healthy = bool(result["ok"])
    wcfg = cfg.get("watchdog") or {}
    cooldown = float(wcfg.get("cooldown_sec") or 1800)

    prev_healthy = state.get("healthy")
    last_alert_ts = float(state.get("last_alert_ts") or 0)
    prev_checks = set(state.get("last_checks") or [])
    new_checks = [c for c in checks if c not in prev_checks]
    should_alert = False
    if not healthy:
        if prev_healthy is None or prev_healthy is True or new_checks:
            should_alert = True
        elif now - last_alert_ts >= cooldown:
            should_alert = True
        if args.force_alert:
            should_alert = True
    elif prev_healthy is False:
        should_alert = True

    alerted = False
    alert_error = ""
    if should_alert and not args.dry_run:
        token, chat_id = load_telegram_credentials(cfg)
        if healthy:
            text = (
                "[ALDERSON WATCHDOG]\n"
                f"host: {hostname()}\n"
                f"waktu: {time.strftime('%Y-%m-%d %H:%M:%S %Z', time.localtime(now))}\n\n"
                "Status: PULIH\nSemua pengecekan watchdog kembali normal. Tidak ada gap aktif."
            )
        else:
            text = format_message(hostname(), checks, details, now)
        sent = send_telegram_message(token, chat_id, text)
        alerted = bool(sent.get("ok"))
        alert_error = "" if alerted else str(sent.get("error") or "send failed")
        print(json.dumps({"telegram": sent}, ensure_ascii=False)[:500], flush=True)
    elif should_alert and args.dry_run:
        print(json.dumps({"dry_run_alert": True, "healthy": healthy, "checks": checks}, ensure_ascii=False), flush=True)

    summary = {
        "last_run": now,
        "healthy": healthy,
        "gaps": checks,
        "details": details,
        "hostname": hostname(),
        "alerted": alerted,
        "alert_error": alert_error,
    }
    conn = sqlite3.connect(cfg["db_path"], timeout=15)
    conn.execute("PRAGMA busy_timeout=15000")
    try:
        set_meta(conn, "watchdog_summary", json.dumps(summary, ensure_ascii=False, separators=(",", ":")))
        conn.commit()
    finally:
        conn.close()

    state.update({
        "healthy": healthy,
        "last_run": now,
        "last_checks": checks,
        "sources_connected": result["sources_connected"],
        "sources_total": result["sources_total"],
        "sidecar_errors": result["sidecar_errors"],
        "last_alert_ts": now if (alerted and not healthy) else state.get("last_alert_ts", 0),
    })
    _save_state(state_path, state)
    print(json.dumps({
        "ok": healthy,
        "gaps": checks,
        "sources": f"{result['sources_connected']}/{result['sources_total']}",
        "layers": f"{details.get('layers_ok')}/{details.get('layers_total')}",
        "alerted": alerted,
    }, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
