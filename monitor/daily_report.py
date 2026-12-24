#!/usr/bin/env python3
"""Daily SOC digest: 24h summary sent to Telegram and stored locally."""
from __future__ import annotations

import argparse
import collections
import json
import os
import sqlite3
import sys
import time

from common import hostname, load_config
from dashboard import build_coverage, db_connect, _json_meta
from soc import describe_alert
from telegram_sender import load_telegram_credentials, send_telegram_message


def _load_meta(conn) -> dict:
    return {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM meta")}


def build_report(cfg: dict) -> tuple[str, dict]:
    now = time.time()
    since = now - 86400
    db_path = cfg["db_path"]
    conn = db_connect(db_path)
    try:
        meta = _load_meta(conn)
        src = conn.execute(
            "SELECT COUNT(*) total, COALESCE(SUM(connected),0) connected FROM sources"
        ).fetchone()
        alert_rows = conn.execute(
            "SELECT id, ts, tier, category, source, surface, entity_id, template_key, syntax_evidence, "
            "event_score, entity_score, raw, status, case_id, case_status, ack_at, ack_by, resolved_at, "
            "snooze_until, notes, context FROM alerts WHERE ts >= ? ORDER BY ts DESC LIMIT 2000",
            (since,),
        ).fetchall()
        open_cases = [
            dict(r)
            for r in conn.execute(
                "SELECT id, opened_ts, updated_ts, title, entity_id, severity, status, alert_count "
                "FROM cases WHERE status IN ('open','ack','snoozed') ORDER BY updated_ts DESC LIMIT 8"
            )
        ]
        solved = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE resolved_at >= ?", (since,)
        ).fetchone()[0]
        actions = [
            dict(r)
            for r in conn.execute(
                "SELECT ts, alert_id, action, target, actor, ttl_sec, status, detail "
                "FROM response_actions WHERE ts >= ? ORDER BY ts DESC LIMIT 8",
                (since,),
            )
        ]
        corr = conn.execute(
            "SELECT COUNT(*) FROM correlations WHERE ts >= ?", (since,)
        ).fetchone()[0]
        events_24h = conn.execute(
            "SELECT COALESCE(SUM(events),0) FROM stats WHERE minute >= ?", (int(since // 60),)
        ).fetchone()[0]
        alerts_total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    finally:
        conn.close()

    sev_counts: collections.Counter = collections.Counter()
    cat_counts: collections.Counter = collections.Counter()
    titles: collections.Counter = collections.Counter()
    for row in alert_rows:
        item = dict(row)
        soc = describe_alert(item)
        sev = str(soc.get("severity") or "UNKNOWN")
        sev_counts[sev] += 1
        cat_counts[str(item.get("category") or "?")] += 1
        titles[(sev, str(soc.get("title") or "alert"), str(item.get("entity_id") or "-"))] += 1

    coverage = build_coverage(db_path)
    watchdog = _json_meta(meta, "watchdog_summary")
    backup = _json_meta(meta, "last_backup")
    hb = float(meta.get("heartbeat") or 0)
    hb_age = round(now - hb, 1) if hb else None
    layers = coverage.get("layers") or []
    layers_ok = sum(1 for l in layers if l.get("ok"))

    lines = [
        "[ALDERSON DAILY REPORT]",
        f"host: {hostname()}",
        f"periode: 24 jam sampai {time.strftime('%Y-%m-%d %H:%M:%S %Z', time.localtime(now))}",
        "",
        "RINGKASAN",
        f"- events: {int(events_24h):,}".replace(",", "."),
        f"- alert baru: {len(alert_rows)} (total di DB {alerts_total})",
        f"- severity: " + ", ".join(f"{k} {v}" for k, v in sev_counts.most_common()) if sev_counts else "- severity: -",
        f"- open cases: {len(open_cases)} · resolved 24j: {int(solved or 0)} · korelasi: {int(corr or 0)}",
        f"- source connected: {int(src['connected'] or 0)}/{int(src['total'] or 0)} · backup: " + (
            f"ok {int((now - float(backup.get('ts') or 0)) // 3600)}j lalu" if backup.get("ok") else "belum ada/gagal"
        ),
        f"- coverage: {layers_ok}/{len(layers)} layer ok" + ("" if coverage.get("ok") else f" · {len(coverage.get('gaps') or [])} gap"),
        f"- watchdog: " + ("healthy" if watchdog.get("healthy") else "GAP") + (f" · {len(watchdog.get('gaps') or [])} temuan" if watchdog else " · belum pernah jalan"),
        f"- collector heartbeat: {hb_age}s lalu" if hb_age is not None else "- collector heartbeat: belum ada",
        "",
        "TOP SINYAL 24 JAM",
    ]
    if titles:
        for (sev, title, entity), count in titles.most_common(6):
            lines.append(f"- [{sev}] {title} · {entity} · x{count}")
    else:
        lines.append("- tidak ada alert pada periode ini")
    lines += ["", "OPEN CASES"]
    if open_cases:
        for case in open_cases[:6]:
            lines.append(
                f"- #{case['id']} [{case.get('severity') or '-'}] {case.get('title') or '-'} · "
                f"{case.get('entity_id') or '-'} · {case.get('status')} · {case.get('alert_count') or 0} alert"
            )
    else:
        lines.append("- tidak ada case terbuka")
    lines += ["", "AKSI RESPONSE 24 JAM"]
    if actions:
        for act in actions[:6]:
            lines.append(
                f"- {act.get('action')} {act.get('target') or ''} oleh {act.get('actor') or '-'} status={act.get('status') or '-'}"
            )
    else:
        lines.append("- tidak ada aksi response")
    if not coverage.get("ok") and coverage.get("gaps"):
        lines += ["", "GAP AKTIF"] + [f"- {g}" for g in (coverage.get("gaps") or [])[:8]]
    text = "\n".join(lines)[:3900]
    summary = {
        "ts": now,
        "alerts_24h": len(alert_rows),
        "severity": dict(sev_counts),
        "open_cases": len(open_cases),
        "resolved_24h": int(solved or 0),
        "coverage_ok": bool(coverage.get("ok")),
        "gaps": coverage.get("gaps") or [],
        "watchdog_healthy": bool(watchdog.get("healthy")),
    }
    return text, summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="/opt/alderson/monitor/config.json")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-send", action="store_true")
    args = parser.parse_args()
    cfg = load_config(args.config)
    text, summary = build_report(cfg)
    report_dir = "/var/lib/alderson/reports"
    os.makedirs(report_dir, exist_ok=True)
    path = os.path.join(report_dir, f"daily-{time.strftime('%Y%m%d', time.localtime())}.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text + "\n")
    try:
        os.chmod(path, 0o640)
    except OSError:
        pass
    sent = {"ok": False, "skipped": True}
    if not args.dry_run and not args.no_send:
        token, chat_id = load_telegram_credentials(cfg)
        sent = send_telegram_message(token, chat_id, text)
    summary["sent"] = bool(sent.get("ok"))
    summary["report_path"] = path
    conn = sqlite3.connect(cfg["db_path"], timeout=15)
    try:
        conn.execute(
            "INSERT INTO meta(key, value) VALUES('last_daily_report', ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (json.dumps(summary, ensure_ascii=False, separators=(",", ":")),),
        )
        conn.commit()
    finally:
        conn.close()
    if args.dry_run or args.no_send:
        print(text)
    print(json.dumps(summary, ensure_ascii=False), flush=True)
    return 0 if (args.dry_run or args.no_send or sent.get("ok")) else 1


if __name__ == "__main__":
    sys.exit(main())
