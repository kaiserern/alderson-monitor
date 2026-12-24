"""SQLite schema and small helpers for the Alderson VM sensor."""
from __future__ import annotations

import os
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    ingested_at REAL NOT NULL,
    source TEXT NOT NULL,
    surface TEXT NOT NULL,
    category TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    tier TEXT NOT NULL,
    event_score REAL,
    entity_score REAL,
    syntax_hit INTEGER NOT NULL DEFAULT 0,
    syntax_evidence TEXT,
    template_key TEXT,
    raw TEXT,
    lines INTEGER NOT NULL DEFAULT 1,
    alert_eligible INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_id ON events(id DESC);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_tier ON events(tier);
CREATE INDEX IF NOT EXISTS idx_events_entity ON events(entity_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_category_ts ON events(category, ts);

CREATE TABLE IF NOT EXISTS stats (
    minute INTEGER NOT NULL,
    source TEXT NOT NULL,
    surface TEXT NOT NULL,
    category TEXT NOT NULL,
    tier TEXT NOT NULL,
    events INTEGER NOT NULL DEFAULT 0,
    lines INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (minute, source, surface, category, tier)
);

CREATE TABLE IF NOT EXISTS templates (
    hour INTEGER NOT NULL,
    surface TEXT NOT NULL,
    category TEXT NOT NULL,
    tier TEXT NOT NULL,
    template_key TEXT NOT NULL,
    events INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (hour, surface, category, tier, template_key)
);

CREATE TABLE IF NOT EXISTS sources (
    source TEXT PRIMARY KEY,
    kind TEXT,
    path TEXT,
    connected INTEGER NOT NULL DEFAULT 0,
    lines INTEGER NOT NULL DEFAULT 0,
    events INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0,
    last_ts REAL,
    last_error TEXT,
    updated_at REAL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    tier TEXT NOT NULL,
    category TEXT,
    source TEXT,
    surface TEXT,
    entity_id TEXT,
    template_key TEXT,
    syntax_evidence TEXT,
    event_score REAL,
    entity_score REAL,
    raw TEXT,
    dedupe_key TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    telegram_message_id INTEGER,
    error TEXT,
    updated_at REAL,
    case_id INTEGER,
    case_status TEXT NOT NULL DEFAULT 'open',
    ack_at REAL,
    ack_by TEXT,
    resolved_at REAL,
    snooze_until REAL,
    notes TEXT,
    context TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_id ON alerts(id DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_dedupe ON alerts(dedupe_key, id DESC);

CREATE TABLE IF NOT EXISTS alert_state (
    dedupe_key TEXT PRIMARY KEY,
    last_sent_ts REAL NOT NULL,
    last_tier TEXT
);

CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    opened_ts REAL NOT NULL,
    updated_ts REAL NOT NULL,
    closed_ts REAL,
    title TEXT,
    entity_id TEXT,
    severity TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    summary TEXT,
    ack_by TEXT,
    ack_at REAL,
    snooze_until REAL,
    alert_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_cases_updated ON cases(updated_ts DESC);
CREATE INDEX IF NOT EXISTS idx_cases_entity ON cases(entity_id, updated_ts DESC);

CREATE TABLE IF NOT EXISTS case_alerts (
    case_id INTEGER NOT NULL,
    alert_id INTEGER NOT NULL,
    PRIMARY KEY (case_id, alert_id)
);

CREATE TABLE IF NOT EXISTS case_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    ts REAL NOT NULL,
    author TEXT,
    note TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'note'
);
CREATE INDEX IF NOT EXISTS idx_case_notes_case ON case_notes(case_id, ts DESC);

CREATE TABLE IF NOT EXISTS response_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    alert_id INTEGER,
    action TEXT NOT NULL,
    target TEXT,
    actor TEXT,
    ttl_sec INTEGER,
    status TEXT,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_response_actions_ts ON response_actions(ts DESC);

CREATE TABLE IF NOT EXISTS correlations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    rule TEXT NOT NULL,
    entity_id TEXT,
    alert_id INTEGER,
    summary TEXT,
    evidence TEXT
);
CREATE INDEX IF NOT EXISTS idx_correlations_entity ON correlations(entity_id, ts DESC);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
"""

ALERT_MIGRATIONS = {
    "case_id": "INTEGER",
    "case_status": "TEXT NOT NULL DEFAULT 'open'",
    "ack_at": "REAL",
    "ack_by": "TEXT",
    "resolved_at": "REAL",
    "snooze_until": "REAL",
    "notes": "TEXT",
    "context": "TEXT",
}


def _ensure_columns(conn: sqlite3.Connection, table: str, columns: dict[str, str]) -> None:
    existing = {str(row[1]) for row in conn.execute(f"PRAGMA table_info({table})")}
    for name, ddl in columns.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")


def init_db(path: str) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path, timeout=15)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=15000")
    conn.executescript(SCHEMA)
    _ensure_columns(conn, "alerts", ALERT_MIGRATIONS)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_case ON alerts(case_id)")
    conn.execute("UPDATE sources SET connected=0")
    conn.commit()
    for suffix in ("", "-wal", "-shm"):
        p = path + suffix
        try:
            os.chmod(p, 0o660)
        except OSError:
            pass
    return conn


def get_meta(conn: sqlite3.Connection, key: str, default=None):
    row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row[0] if row else default


def set_meta(conn: sqlite3.Connection, key: str, value) -> None:
    conn.execute(
        "INSERT INTO meta(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, str(value)),
    )


def prune(conn: sqlite3.Connection, retention_rows: int = 20000) -> None:
    now = time.time()
    # Correlation and runtime/IDS events are kept in the same bounded stream.
    conn.execute(
        "DELETE FROM events WHERE id <= (SELECT COALESCE(MAX(id), 0) FROM events) - ?",
        (int(retention_rows),),
    )
    conn.execute("DELETE FROM stats WHERE minute < ?", (int(now // 60) - 43200,))
    conn.execute("DELETE FROM templates WHERE hour < ?", (int(now // 3600) - 336,))
    conn.execute("DELETE FROM alerts WHERE ts < ?", (now - 30 * 86400,))
    conn.execute("DELETE FROM alert_state WHERE last_sent_ts < ?", (now - 7 * 86400,))
    conn.execute("DELETE FROM response_actions WHERE ts < ?", (now - 180 * 86400,))
    conn.execute("DELETE FROM correlations WHERE ts < ?", (now - 30 * 86400,))
    old_cases = "SELECT id FROM cases WHERE updated_ts < ?"
    conn.execute(
        f"DELETE FROM case_notes WHERE case_id IN ({old_cases})", (now - 180 * 86400,)
    )
    conn.execute(
        f"DELETE FROM case_alerts WHERE case_id IN ({old_cases})", (now - 180 * 86400,)
    )
    conn.execute("DELETE FROM cases WHERE updated_ts < ?", (now - 180 * 86400,))
