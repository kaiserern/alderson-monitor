"""Alert lifecycle, cases, notes, and suppression semantics for Alderson."""
from __future__ import annotations

import json
import sqlite3
import time

from soc import describe_alert


def _row(conn: sqlite3.Connection, alert_id: int):
    cur = conn.cursor()
    cur.row_factory = sqlite3.Row
    row = cur.execute("SELECT * FROM alerts WHERE id=?", (int(alert_id),)).fetchone()
    return row


def create_or_attach_case(conn: sqlite3.Connection, alert_id: int) -> int:
    """Attach an alert to an open/active case for the same entity, or open one."""
    alert = _row(conn, alert_id)
    if alert is None:
        return 0
    if alert["case_id"]:
        return int(alert["case_id"])
    now = time.time()
    entity = str(alert["entity_id"] or "unknown")
    cur = conn.cursor()
    cur.row_factory = sqlite3.Row
    current = cur.execute(
        "SELECT id, status FROM cases WHERE entity_id=? AND status IN ('open','ack','snoozed') "
        "ORDER BY updated_ts DESC LIMIT 1",
        (entity,),
    ).fetchone()
    payload = {
        "id": alert["id"],
        "ts": alert["ts"],
        "tier": alert["tier"],
        "category": alert["category"],
        "source": alert["source"],
        "surface": alert["surface"],
        "entity_id": alert["entity_id"],
        "template_key": alert["template_key"],
        "syntax_evidence": alert["syntax_evidence"],
        "event_score": alert["event_score"],
        "entity_score": alert["entity_score"],
        "raw": alert["raw"],
    }
    soc = describe_alert(payload)
    if current is None:
        cur = conn.execute(
            "INSERT INTO cases(opened_ts, updated_ts, title, entity_id, severity, status, summary, alert_count) "
            "VALUES(?,?,?,?,?,?,?,0)",
            (
                now,
                now,
                soc.get("title") or "Security case",
                entity,
                soc.get("severity") or "MEDIUM",
                "open",
                soc.get("summary") or "",
            ),
        )
        case_id = int(cur.lastrowid)
    else:
        case_id = int(current["id"])
    conn.execute(
        "INSERT OR IGNORE INTO case_alerts(case_id, alert_id) VALUES(?,?)",
        (case_id, alert_id),
    )
    conn.execute(
        "UPDATE alerts SET case_id=?, case_status=CASE WHEN case_status='' OR case_status IS NULL THEN 'open' ELSE case_status END WHERE id=?",
        (case_id, alert_id),
    )
    conn.execute(
        "UPDATE cases SET alert_count=(SELECT COUNT(*) FROM case_alerts WHERE case_id=?), updated_ts=? WHERE id=?",
        (case_id, now, case_id),
    )
    return case_id


def add_case_note(
    conn: sqlite3.Connection,
    case_id: int,
    author: str,
    note: str,
    kind: str = "note",
) -> int:
    now = time.time()
    cur = conn.execute(
        "INSERT INTO case_notes(case_id, ts, author, note, kind) VALUES(?,?,?,?,?)",
        (int(case_id), now, str(author or "operator")[:80], str(note or "").strip()[:2000], kind),
    )
    conn.execute("UPDATE cases SET updated_ts=? WHERE id=?", (now, int(case_id)))
    return int(cur.lastrowid)


def _case_status_for(action: str) -> str:
    return {
        "ack": "ack",
        "snooze": "snoozed",
        "false_positive": "false_positive",
        "fp": "false_positive",
        "resolve": "resolved",
        "closed": "resolved",
        "reopen": "open",
    }.get(action, "open")


def apply_alert_action(
    conn: sqlite3.Connection,
    alert_id: int,
    action: str,
    actor: str = "operator",
    *,
    note: str = "",
    snooze_sec: int = 3600,
) -> dict:
    """Apply a lifecycle action to an alert and its case. Does not commit."""
    action = (action or "").strip().lower()
    if action not in {"ack", "snooze", "false_positive", "fp", "resolve", "reopen", "block"}:
        return {"ok": False, "error": "invalid_action"}
    alert = _row(conn, alert_id)
    if alert is None:
        return {"ok": False, "error": "alert_not_found"}
    case_id = create_or_attach_case(conn, alert_id)
    now = time.time()
    target = _case_status_for(action)
    if action == "block":
        # Blocking is recorded by playbook.py; keep the case open for follow-up.
        add_case_note(conn, case_id, actor, note or "Response action: block IP", "action")
        conn.execute("UPDATE cases SET updated_ts=? WHERE id=?", (now, case_id))
        return {"ok": True, "alert_id": int(alert_id), "case_id": case_id, "status": alert["case_status"]}
    if action == "reopen":
        conn.execute(
            "UPDATE alerts SET case_status='open', resolved_at=NULL, ack_at=NULL, ack_by=NULL, snooze_until=NULL, updated_at=? WHERE id=?",
            (now, alert_id),
        )
        conn.execute(
            "UPDATE cases SET status='open', closed_ts=NULL, ack_at=NULL, ack_by=NULL, snooze_until=NULL, updated_ts=? WHERE id=?",
            (now, case_id),
        )
    elif action == "snooze":
        until = now + max(60, int(snooze_sec))
        conn.execute(
            "UPDATE alerts SET case_status='snoozed', snooze_until=?, updated_at=? WHERE id=?",
            (until, now, alert_id),
        )
        conn.execute(
            "UPDATE cases SET status='snoozed', snooze_until=?, updated_ts=? WHERE id=?",
            (until, now, case_id),
        )
    elif action in ("false_positive", "fp", "resolve"):
        conn.execute(
            "UPDATE alerts SET case_status=?, resolved_at=?, updated_at=? WHERE id=?",
            (target, now, now, alert_id),
        )
        conn.execute(
            "UPDATE cases SET status=?, closed_ts=?, updated_ts=? WHERE id=?",
            (target, now, now, case_id),
        )
    elif action == "ack":
        conn.execute(
            "UPDATE alerts SET case_status='ack', ack_at=?, ack_by=?, resolved_at=NULL, updated_at=? WHERE id=?",
            (now, str(actor or "operator")[:80], now, alert_id),
        )
        conn.execute(
            "UPDATE cases SET status='ack', ack_at=?, ack_by=?, closed_ts=NULL, updated_ts=? WHERE id=?",
            (now, str(actor or "operator")[:80], now, case_id),
        )
    if note:
        add_case_note(conn, case_id, actor, note, "action")
    else:
        add_case_note(conn, case_id, actor, f"Alert #{alert_id}: {action}", "action")
    status = conn.execute("SELECT case_status FROM alerts WHERE id=?", (alert_id,)).fetchone()[0]
    return {"ok": True, "alert_id": int(alert_id), "case_id": case_id, "status": status}


def is_alert_suppressed(conn: sqlite3.Connection, dedupe_key: str, now: float | None = None) -> bool:
    """Honour ack, snooze, and false-positive state for the same dedupe key."""
    now = time.time() if now is None else float(now)
    cur = conn.cursor()
    cur.row_factory = sqlite3.Row
    row = cur.execute(
        "SELECT case_status, snooze_until FROM alerts WHERE dedupe_key=? ORDER BY id DESC LIMIT 1",
        (dedupe_key,),
    ).fetchone()
    if row is None:
        return False
    status = str(row["case_status"] or "open")
    if status in ("ack", "false_positive"):
        return True
    if status == "snoozed":
        until = float(row["snooze_until"] or 0)
        if until > now:
            return True
    return False


def context_json(value) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))[:4000]
    except Exception:
        return ""
