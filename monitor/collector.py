#!/usr/bin/env python3
"""Alderson VM sensor collector.

Reads journald, discovered host log files, Hermes logs and Docker container logs,
groups stack-trace-style service lines, scores every event through the local
Alderson sidecar, stores results in SQLite, and sends high-tier alerts to Telegram.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import http.client
import ipaddress
import json
import os
import re
import signal
import sys
import threading
import time
from pathlib import Path
from queue import Empty, Full, Queue
from urllib.parse import urlparse

from common import (
    SECURITY_CATEGORIES,
    SourceTracker,
    atomic_json_write,
    load_config,
    redact,
)
from db import get_meta, init_db, prune, set_meta
from ingest import FileTailer, Grouper, JournaldReader, StateStore
from scorer import Scorer
from telegram_sender import TelegramSender, format_alert, load_telegram_credentials, send_telegram_message
import cases
import correlation as correlation_engine
import ioc
from telegram_actions import TelegramActionListener

VERSION = "2.0"

TELEMETRY_CATEGORIES = {"runtime", "ids", "vulnerability", "integrity", "shirudo"}

AUDIT_ALERT_KEYS = {
    "identity",
    "privilege",
    "ssh_config",
    "ssh_keys",
    "persistence",
    "web_config",
    "alderson_config",
    "module_load",
    "ptrace",
    "bpf",
    "audit_rules",
}


def log(message: str) -> None:
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {message}", flush=True)


def health_loop(cfg: dict, state: dict, stop_event: threading.Event, logger=log) -> None:
    parsed = urlparse(cfg.get("sidecar_url", "http://127.0.0.1:8097"))
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 8097
    while not stop_event.is_set():
        ok = False
        data = None
        error = ""
        try:
            conn = http.client.HTTPConnection(host, port, timeout=3)
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            if resp.status == 200:
                data = json.loads(body.decode("utf-8", "replace"))
                ok = True
            else:
                error = f"HTTP {resp.status}"
        except Exception as exc:
            error = f"{type(exc).__name__}: {str(exc)[:160]}"
        with state["lock"]:
            state["ok"] = ok
            state["last_error"] = error
            state["consecutive_fail"] = 0 if ok else int(state.get("consecutive_fail", 0)) + 1
            if ok:
                state["last_ok"] = time.time()
                state["data"] = data or {}
            state["checked_at"] = time.time()
        stop_event.wait(5.0)


def run_test_telegram(cfg: dict) -> int:
    token, chat_id = load_telegram_credentials(cfg)
    text = (
        "[ALDERSON] VM SENSOR\n"
        f"test alert from {os.uname().nodename}\n"
        f"time: {time.strftime('%Y-%m-%d %H:%M:%S %Z')}\n"
        "collector alerts are live."
    )
    result = send_telegram_message(token, chat_id, text)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("ok") else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="/opt/alderson/monitor/config.json")
    parser.add_argument("--test-telegram", action="store_true")
    args = parser.parse_args()
    cfg = load_config(args.config)
    if args.test_telegram:
        return run_test_telegram(cfg)

    os.umask(0o027)
    stop_event = threading.Event()
    state = StateStore(cfg["state_path"])
    tracker = SourceTracker()
    db = init_db(cfg["db_path"])
    started_at = float(get_meta(db, "started_at", "0") or 0) or time.time()
    set_meta(db, "started_at", started_at)
    set_meta(db, "collector_version", VERSION)
    events_total = int(get_meta(db, "events_total", "0") or 0)
    lines_total = int(get_meta(db, "lines_total", "0") or 0)
    alerts_created = int(get_meta(db, "alerts_created", "0") or 0)
    alerts_sent = int(get_meta(db, "alerts_sent", "0") or 0)
    alerts_failed = int(get_meta(db, "alerts_failed", "0") or 0)
    alerts_suppressed = int(get_meta(db, "alerts_suppressed", "0") or 0)
    alert_state = {
        str(row[0]): float(row[1] or 0)
        for row in db.execute("SELECT dedupe_key, last_sent_ts FROM alert_state")
    }
    alert_window = collections.deque()
    ioc_store = ioc.IOCStore(cfg)

    raw_q: Queue = Queue(maxsize=5000)
    grouped_q: Queue = Queue(maxsize=5000)
    result_q: Queue = Queue(maxsize=2000)
    alert_q: Queue = Queue(maxsize=200)
    alert_result_q: Queue = Queue(maxsize=200)
    scorer_errors = {"count": 0, "last": "", "last_ts": 0.0}
    health = {"lock": threading.Lock(), "ok": False, "data": {}, "last_ok": 0, "consecutive_fail": 0, "last_error": "", "checked_at": 0}

    threads = [
        JournaldReader(cfg, raw_q, tracker, state, stop_event, logger=log),
        FileTailer(cfg, raw_q, tracker, state, stop_event, logger=log),
        Grouper(raw_q, grouped_q, stop_event),
        Scorer(cfg["sidecar_url"], grouped_q, result_q, stop_event, scorer_errors, logger=log),
        Scorer(cfg["sidecar_url"], grouped_q, result_q, stop_event, scorer_errors, logger=log),
        TelegramSender(cfg, alert_q, alert_result_q, stop_event, logger=log),
        TelegramActionListener(cfg, stop_event, logger=log),
        threading.Thread(target=ioc_store.refresh_loop, args=(stop_event, log), name="ioc-refresh", daemon=True),
        threading.Thread(target=health_loop, args=(cfg, health, stop_event, log), name="health", daemon=True),
    ]
    for thread in threads:
        thread.start()

    def handle_signal(signum, frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    pending_events: list[tuple] = []
    pending_stats: dict[tuple, list[int]] = collections.defaultdict(lambda: [0, 0])
    pending_templates: dict[tuple, int] = collections.defaultdict(int)
    configured_tiers = set(cfg.get("alert_tiers", ["incident_page", "auto_block"]))
    security_only = bool(cfg.get("alert_security_only", True))
    cooldown = float(cfg.get("cooldown_sec", 600))
    max_per_min = int(cfg.get("max_alerts_per_min", 8))
    allow_cfg = cfg.get("alert_allowlist") or {}
    allow_syntax = [str(x) for x in (allow_cfg.get("syntax_evidence") or []) if str(x)]
    allow_regex = []
    for pattern in allow_cfg.get("raw_regex") or []:
        try:
            allow_regex.append(re.compile(str(pattern)))
        except re.error as exc:
            log(f"alert_allowlist regex invalid: {exc}")
    last_flush = time.time()
    last_sources = 0.0
    last_meta = 0.0
    last_prune = 0.0
    last_state_save = 0.0

    def flush(now: float) -> None:
        if pending_events:
            db.executemany(
                "INSERT INTO events(ts, ingested_at, source, surface, category, entity_id, tier, "
                "event_score, entity_score, syntax_hit, syntax_evidence, template_key, raw, lines, alert_eligible) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                pending_events,
            )
            pending_events.clear()
        if pending_stats:
            rows = []
            for (minute, source, surface, category, tier), (cnt, line_cnt) in pending_stats.items():
                rows.append((minute, source, surface, category, tier, cnt, line_cnt))
            db.executemany(
                "INSERT INTO stats(minute, source, surface, category, tier, events, lines) VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(minute, source, surface, category, tier) DO UPDATE SET "
                "events=events+excluded.events, lines=lines+excluded.lines",
                rows,
            )
            pending_stats.clear()
        if pending_templates:
            rows = [(h, s, c, t, k, n) for (h, s, c, t, k), n in pending_templates.items()]
            db.executemany(
                "INSERT INTO templates(hour, surface, category, tier, template_key, events) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(hour, surface, category, tier, template_key) DO UPDATE SET "
                "events=events+excluded.events",
                rows,
            )
            pending_templates.clear()
        with health["lock"]:
            sidecar_ok = 1 if health.get("ok") else 0
            health_data = dict(health.get("data") or {})
            health_error = str(health.get("last_error") or "")
        set_meta(db, "sidecar_ok", sidecar_ok)
        set_meta(db, "sidecar_last_error", health_error)
        if health_data:
            summary = {
                k: health_data.get(k)
                for k in (
                    "status",
                    "backend",
                    "total_events_scored",
                    "active_tenants",
                    "active_entities",
                    "avg_events_per_sec",
                    "p50_latency_ms",
                    "p99_latency_ms",
                    "tier_counts",
                )
                if k in health_data
            }
            set_meta(db, "sidecar_health", json.dumps(summary, separators=(",", ":")))
        set_meta(db, "heartbeat", now)
        set_meta(db, "events_total", events_total)
        set_meta(db, "lines_total", lines_total)
        set_meta(db, "alerts_created", alerts_created)
        set_meta(db, "alerts_sent", alerts_sent)
        set_meta(db, "alerts_failed", alerts_failed)
        set_meta(db, "alerts_suppressed", alerts_suppressed)
        set_meta(db, "sidecar_errors", scorer_errors["count"])
        set_meta(db, "sidecar_last_error", scorer_errors["last"] or health_error)
        set_meta(db, "queue_raw", raw_q.qsize())
        set_meta(db, "queue_scored", grouped_q.qsize())
        set_meta(db, "queue_results", result_q.qsize())
        try:
            set_meta(db, "ioc_counts", json.dumps(ioc_store.counts(), separators=(",", ":")))
        except Exception:
            pass
        db.commit()

    def dispatch_alert(
        *,
        now: float,
        ts: float,
        tier: str,
        category: str,
        source: str,
        surface: str,
        entity_id: str,
        template_key: str,
        syntax_evidence: str,
        event_score,
        entity_score,
        raw_safe: str,
        context: str = "",
        dedupe_entity: str | None = None,
        cooldown_override: float | None = None,
    ):
        """Create/dedupe an alert, attach it to a case, and enqueue Telegram delivery."""
        nonlocal alerts_created, alerts_suppressed, alerts_failed
        for prefix in allow_syntax:
            if syntax_evidence == prefix or syntax_evidence.startswith(prefix):
                alerts_suppressed += 1
                return None
        for rx in allow_regex:
            if rx.search(raw_safe):
                alerts_suppressed += 1
                return None
        dedupe_base = dedupe_entity or entity_id
        dedupe = hashlib.sha1(
            "|".join((tier, category, surface, dedupe_base, syntax_evidence[:80])).encode("utf-8")
        ).hexdigest()
        try:
            if cases.is_alert_suppressed(db, dedupe, now):
                alerts_suppressed += 1
                return None
        except Exception:
            pass
        last_ts = alert_state.get(dedupe, 0.0)
        while alert_window and now - alert_window[0] > 60:
            alert_window.popleft()
        effective_cooldown = cooldown if cooldown_override is None else float(cooldown_override)
        if now - last_ts < effective_cooldown:
            alerts_suppressed += 1
            return None
        if len(alert_window) >= max_per_min:
            alerts_suppressed += 1
            return None
        cur = db.execute(
            "INSERT INTO alerts(ts, tier, category, source, surface, entity_id, template_key, "
            "syntax_evidence, event_score, entity_score, raw, dedupe_key, status, updated_at, context) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                now, tier, category, source, surface, entity_id, template_key,
                syntax_evidence, event_score, entity_score, raw_safe, dedupe, "pending", now,
                context or None,
            ),
        )
        alert_id = cur.lastrowid
        db.execute(
            "INSERT INTO alert_state(dedupe_key, last_sent_ts, last_tier) VALUES(?,?,?) "
            "ON CONFLICT(dedupe_key) DO UPDATE SET last_sent_ts=excluded.last_sent_ts, last_tier=excluded.last_tier",
            (dedupe, now, tier),
        )
        alert_state[dedupe] = now
        alert_window.append(now)
        alerts_created += 1
        try:
            cases.create_or_attach_case(db, alert_id)
        except Exception as exc:
            log(f"case attach error: {type(exc).__name__}: {exc}")
        payload = {
            "alert_id": alert_id,
            "tier": tier,
            "category": category,
            "surface": surface,
            "entity_id": entity_id,
            "template_key": template_key,
            "syntax_evidence": syntax_evidence,
            "event_score": event_score,
            "entity_score": entity_score,
            "source": source,
            "raw": raw_safe,
            "ts": ts,
        }
        try:
            alert_q.put(payload, timeout=1)
        except Full:
            alerts_failed += 1
            db.execute(
                "UPDATE alerts SET status='failed', error='alert queue full', updated_at=? WHERE id=?",
                (now, alert_id),
            )
        db.commit()
        return alert_id

    try:
        while not stop_event.is_set():
            drained = 0
            while drained < 120:
                try:
                    item = result_q.get(timeout=0.2)
                except Empty:
                    break
                drained += 1
                ev = item["event"]
                dec = item["decision"]
                now = time.time()
                ts = float(ev.get("ts") or now)
                source = str(ev.get("source") or "unknown")
                category = str(ev.get("category") or "service")
                surface = str(dec.get("surface") or ev.get("surface") or "host_ebpf")
                entity_id = str(dec.get("entity_id") or ev.get("entity_id") or "anon")
                tier = str(dec.get("tier") or "watch")
                event_score = dec.get("event_score")
                entity_score = dec.get("entity_score")
                try:
                    event_score = float(event_score) if event_score is not None else None
                    entity_score = float(entity_score) if entity_score is not None else None
                except Exception:
                    event_score = entity_score = None
                syntax_hit = 1 if dec.get("syntax_hit") else 0
                syntax_evidence = str(dec.get("syntax_evidence") or "")[:200]
                template_key = str(dec.get("template_key") or "")[:200]
                line_count = max(1, int(ev.get("line_count", 1)))
                raw_safe = redact(str(ev.get("raw") or ""), maxlen=1200)
                audit_key = ""
                if category == "audit":
                    surface = "host_audit"
                    if "type=CONFIG_CHANGE" in raw_safe:
                        # Any audit rule add/remove is a tamper signal (one
                        # alert key, deduped, so bulk rule reloads page once).
                        audit_key = "audit_rules"
                    else:
                        match = re.search(r'\bkey="([^"]+)"', raw_safe) or re.search(
                            r"(?:^|\s)key=([A-Za-z0-9_.:-]+)", raw_safe
                        )
                        audit_key = match.group(1) if match else ""
                    if audit_key in AUDIT_ALERT_KEYS:
                        tier = "incident_page"
                        syntax_hit = 1
                        syntax_evidence = f"audit:{audit_key}"[:200]
                        template_key = template_key or f"audit:{audit_key}"
                elif category in TELEMETRY_CATEGORIES:
                    surface = {
                        "runtime": "host_runtime",
                        "ids": "network_ids",
                        "vulnerability": "vuln_scan",
                        "integrity": "file_integrity",
                        "shirudo": "kernel_lsm",
                    }.get(category, surface)
                    text = raw_safe
                    for prefix in ("RUNTIME_EVENT ", "IDS_EVENT ", "VULN_EVENT ", "AIDE_EVENT ", "SHIRUDO_EVENT "):
                        if text.startswith(prefix):
                            text = text[len(prefix) :]
                            break
                    try:
                        tdata = json.loads(text)
                    except Exception:
                        tdata = {}
                    if category == "runtime":
                        detail = str(tdata.get("rule") or tdata.get("kind") or tdata.get("comm") or "proc")[:80]
                        syntax_evidence = f"runtime:{detail}"[:200]
                    elif category == "ids":
                        detail = str(tdata.get("sid") or tdata.get("signature") or "alert")[:100]
                        syntax_evidence = f"ids:{detail}"[:200]
                    elif category == "vulnerability":
                        detail = str(tdata.get("cve") or tdata.get("id") or "finding")[:100]
                        syntax_evidence = f"vulnerability:{detail}"[:200]
                    elif category == "shirudo":
                        detail = str(tdata.get("detail") or tdata.get("kind") or "status")[:100]
                        syntax_evidence = f"shirudo:{detail}"[:200]
                    else:
                        detail = str(tdata.get("change") or "changed")[:100]
                        syntax_evidence = f"integrity:{detail}"[:200]
                    tier = "incident_page"
                    syntax_hit = 1
                    template_key = template_key or f"{category}:{detail}"
                eligible = 1 if (
                    tier in configured_tiers
                    and (not security_only or category in SECURITY_CATEGORIES or syntax_hit or tier == "auto_block")
                ) else 0
                # Model incident_page is intentionally sensitive during early
                # per-entity warmup. Alert only on corroborated detections. Clear
                # syntax hits always pass; tier-only alerts need a globally
                # routable actor, and incident_page needs both scores >= 2.0.
                strong = bool(syntax_hit)
                if eligible and not strong:
                    if tier not in ("auto_block", "incident_page"):
                        eligible = 0
                    elif tier == "incident_page" and (
                        (event_score is None or event_score < 2.0)
                        or (entity_score is None or entity_score < 2.0)
                    ):
                        eligible = 0
                    if eligible:
                        try:
                            addr = ipaddress.ip_address(entity_id)
                            if not addr.is_global:
                                eligible = 0
                        except ValueError:
                            eligible = 0
                minute = int(ts // 60)
                hour = int(ts // 3600)
                pending_events.append(
                    (
                        ts, now, source, surface, category, entity_id, tier,
                        event_score, entity_score, syntax_hit, syntax_evidence,
                        template_key, raw_safe, line_count, eligible,
                    )
                )
                stat_key = (minute, source, surface, category, tier)
                pending_stats[stat_key][0] += 1
                pending_stats[stat_key][1] += line_count
                pending_templates[(hour, surface, category, tier, template_key)] += 1
                tracker.touch(source, events=1, ts=ts)
                events_total += 1
                lines_total += line_count

                if eligible:
                    dedupe_entity = f"audit:{audit_key}" if audit_key in AUDIT_ALERT_KEYS else entity_id
                    dispatch_alert(
                        now=now,
                        ts=ts,
                        tier=tier,
                        category=category,
                        source=source,
                        surface=surface,
                        entity_id=entity_id,
                        template_key=template_key,
                        syntax_evidence=syntax_evidence,
                        event_score=event_score,
                        entity_score=entity_score,
                        raw_safe=raw_safe,
                        dedupe_entity=dedupe_entity,
                    )

                if category not in ("correlation", "ioc"):
                    need_corr = False
                    if category == "auth" and "Accepted " in raw_safe:
                        need_corr = True
                    elif category == "runtime":
                        need_corr = True
                    elif category == "http":
                        parsed_http = correlation_engine._parse_http(raw_safe)
                        if parsed_http and (
                            200 <= parsed_http[1] < 400
                            or correlation_engine.SUSPICIOUS_PATH_RE.search(parsed_http[0])
                        ):
                            need_corr = True
                    if need_corr:
                        try:
                            candidates = correlation_engine.detect(
                                db,
                                {
                                    "raw": raw_safe,
                                    "category": category,
                                    "entity_id": entity_id,
                                    "ts": ts,
                                    "source": source,
                                    "surface": surface,
                                    "tier": tier,
                                    "syntax_evidence": syntax_evidence,
                                },
                            )
                        except Exception as exc:
                            candidates = []
                            log(f"correlation error: {type(exc).__name__}: {exc}")
                        for cand in candidates:
                            corr_alert_id = dispatch_alert(
                                now=now,
                                ts=float(cand.get("ts") or ts),
                                tier="incident_page",
                                category="correlation",
                                source="correlation",
                                surface="correlation",
                                entity_id=str(cand.get("entity_id") or entity_id),
                                template_key=f"corr:{cand.get('rule')}",
                                syntax_evidence=str(cand.get("syntax_evidence") or f"corr:{cand.get('rule')}"),
                                event_score=event_score,
                                entity_score=entity_score,
                                raw_safe=redact(str(cand.get("raw") or ""), maxlen=1200),
                                context=cases.context_json({"rule": cand.get("rule"), "evidence": cand.get("evidence") or []}),
                                cooldown_override=float(cfg.get("correlation_cooldown_sec", 1800)),
                            )
                            if corr_alert_id:
                                db.execute(
                                    "INSERT INTO correlations(ts, rule, entity_id, alert_id, summary, evidence) VALUES(?,?,?,?,?,?)",
                                    (
                                        float(cand.get("ts") or ts),
                                        str(cand.get("rule") or ""),
                                        str(cand.get("entity_id") or entity_id),
                                        corr_alert_id,
                                        str(cand.get("summary") or ""),
                                        cases.context_json(cand.get("evidence") or []),
                                    ),
                                )

                    if ioc_store.enabled and category in SECURITY_CATEGORIES and raw_safe:
                        try:
                            ioc_hits = ioc_store.match(raw_safe)
                        except Exception:
                            ioc_hits = []
                        if ioc_hits:
                            hit = ioc_hits[0]
                            indicator = str(hit.get("value") or "")
                            ioc_entity = indicator if hit.get("type") == "ip" else entity_id
                            ioc_payload = {
                                "indicator": indicator,
                                "indicator_type": hit.get("type"),
                                "feed": "threat-intel",
                                "event": {"title": f"{category} event", "status": raw_safe[:180]},
                            }
                            dispatch_alert(
                                now=now,
                                ts=ts,
                                tier="incident_page",
                                category="ioc",
                                source="ioc",
                                surface="threat_intel",
                                entity_id=ioc_entity,
                                template_key=f"ioc:{hit.get('type')}",
                                syntax_evidence=f"ioc:{hit.get('type')}:{indicator}"[:200],
                                event_score=event_score,
                                entity_score=entity_score,
                                raw_safe=redact("IOC_EVENT " + json.dumps(ioc_payload, ensure_ascii=False), maxlen=1200),
                                context=cases.context_json({"hits": ioc_hits}),
                                cooldown_override=float(cfg.get("ioc_cooldown_sec", 3600)),
                            )

            while True:
                try:
                    item = alert_result_q.get_nowait()
                except Empty:
                    break
                now = time.time()
                if item.get("ok"):
                    alerts_sent += 1
                    db.execute(
                        "UPDATE alerts SET status='sent', telegram_message_id=?, error=NULL, updated_at=? WHERE id=?",
                        (item.get("message_id"), now, item["alert_id"]),
                    )
                else:
                    alerts_failed += 1
                    db.execute(
                        "UPDATE alerts SET status='failed', error=?, updated_at=? WHERE id=?",
                        (str(item.get("error") or "send failed")[:240], now, item["alert_id"]),
                    )

            now = time.time()
            if now - last_flush >= 0.75:
                flush(now)
                last_flush = now
            if now - last_sources >= 2.0:
                rows = [
                    (
                        row["source"], row["kind"], row["path"], row["connected"], row["lines"],
                        row["events"], row["errors"], row["last_ts"], row["last_error"], row["updated_at"],
                    )
                    for row in tracker.snapshot()
                ]
                if rows:
                    db.executemany(
                        "INSERT INTO sources(source, kind, path, connected, lines, events, errors, last_ts, last_error, updated_at) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(source) DO UPDATE SET "
                        "kind=excluded.kind, path=excluded.path, connected=excluded.connected, lines=excluded.lines, "
                        "events=excluded.events, errors=excluded.errors, last_ts=excluded.last_ts, "
                        "last_error=excluded.last_error, updated_at=excluded.updated_at",
                        rows,
                    )
                    names = [row[0] for row in rows]
                    marks = ",".join("?" for _ in names)
                    db.execute(
                        f"DELETE FROM sources WHERE kind='app' AND source NOT IN ({marks})",
                        names,
                    )
                    db.commit()
                last_sources = now
            if now - last_state_save >= 5.0:
                atomic_json_write(cfg["state_path"], state.snapshot())
                last_state_save = now
            if now - last_prune >= 60.0:
                prune(db, int(cfg.get("event_retention_rows", 20000)))
                db.commit()
                last_prune = now
    finally:
        stop_event.set()
        try:
            flush(time.time())
        except Exception as exc:
            log(f"final flush error: {exc}")
        try:
            atomic_json_write(cfg["state_path"], state.snapshot())
        except Exception:
            pass
        for thread in threads:
            thread.join(timeout=2.0)
        db.close()
        log("collector stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
