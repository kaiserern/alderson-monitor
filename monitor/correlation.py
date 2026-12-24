"""Multi-stage correlation rules for Alderson.

The scorer detects individual suspicious events. These rules look for a
sequence across events: failed probing followed by success, brute-force then
successful login, or a new persistence change followed by process execution
from a suspicious path.
"""
from __future__ import annotations

import json
import re
import time

HTTP_STATUS_RE = re.compile(r'"[A-Z]+\s+([^"\s]+)\s+HTTP/[0-9.]+"\s+(\d{3})')
AUTH_FAIL_RE = re.compile(
    r"Failed password for (?:invalid user )?\S+ from ([0-9a-fA-F:.]+)|"
    r"Invalid user \S+ from ([0-9a-fA-F:.]+)",
    re.I,
)
AUTH_OK_RE = re.compile(r"Accepted (?:password|publickey) for \S+ from ([0-9a-fA-F:.]+)", re.I)
SUSPICIOUS_PATH_RE = re.compile(
    r"(?i)(?:\.env|\.git|wp-config|phpmyadmin|/admin|/eval|\.php\b|"
    r"etc/passwd|proc/self|base64|cmd=|exec=|shell|union|select|script|"
    r"\.\./|%2e%2e|/cgi-bin/|/boaform/|/vendor/|/actuator|/solr|/druid)"
)


def _parse_http(raw: str) -> tuple[str, int] | None:
    match = HTTP_STATUS_RE.search(raw or "")
    if not match:
        return None
    return match.group(1), int(match.group(2))


def _parse_runtime(raw: str) -> dict:
    text = str(raw or "")
    if text.startswith("RUNTIME_EVENT "):
        text = text[len("RUNTIME_EVENT ") :]
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _prior_events(conn, entity_id: str, category: str, since: float, until: float, limit: int = 120):
    try:
        return conn.execute(
            "SELECT id, ts, raw, syntax_evidence, event_score FROM events "
            "WHERE entity_id=? AND category=? AND ts>=? AND ts<=? "
            "ORDER BY id DESC LIMIT ?",
            (entity_id, category, since, until, limit),
        ).fetchall()
    except Exception:
        return []


def _emit(
    rule: str,
    entity_id: str,
    severity: str,
    title: str,
    summary: str,
    evidence: list[str],
    ts: float,
) -> dict:
    raw_lines = [f"CORRELATION {rule}"] + [f"- {line}" for line in evidence]
    return {
        "rule": rule,
        "syntax_evidence": f"corr:{rule}",
        "title": title,
        "severity": severity,
        "entity_id": entity_id,
        "category": "correlation",
        "surface": "correlation",
        "source": "correlation",
        "tier": "incident_page",
        "raw": "\n".join(raw_lines)[:1600],
        "summary": summary,
        "evidence": evidence,
        "ts": ts,
    }


def detect(conn, ev: dict) -> list[dict]:
    """Return correlation candidates for the current event (not yet stored)."""
    raw = str(ev.get("raw") or "")
    category = str(ev.get("category") or "")
    entity = str(ev.get("entity_id") or "")
    try:
        ts = float(ev.get("ts") or time.time())
    except Exception:
        ts = time.time()
    out: list[dict] = []

    if category == "http":
        parsed = _parse_http(raw)
        if parsed:
            path, status = parsed
            if 200 <= status < 400 and SUSPICIOUS_PATH_RE.search(path):
                prior = _prior_events(conn, entity, "http", ts - 1800, ts + 2, 120)
                probes = []
                for row in prior:
                    prev = _parse_http(row[2] or "")
                    if prev and 400 <= prev[1] < 500 and SUSPICIOUS_PATH_RE.search(prev[0]):
                        probes.append((row[0], prev[0], prev[1]))
                if probes:
                    out.append(
                        _emit(
                            "exploit_followthrough",
                            entity,
                            "CRITICAL",
                            "Korelasi: probe 4xx diikuti request 2xx",
                            f"Pelaku {entity} sebelumnya menghasilkan {len(probes)} probe 4xx lalu mendapat HTTP {status} pada {path}.",
                            [f"sekarang: GET {path} -> HTTP {status}"] + [f"sebelumnya: #{p[0]} {p[1]} -> HTTP {p[2]}" for p in probes[:4]],
                            ts,
                        )
                    )
            elif 400 <= status < 500:
                # Only evaluate scan bursts on suspicious paths to bound query volume.
                if SUSPICIOUS_PATH_RE.search(path):
                    prior = _prior_events(conn, entity, "http", ts - 600, ts + 2, 80)
                    count = 0
                    for row in prior:
                        prev = _parse_http(row[2] or "")
                        if prev and 400 <= prev[1] < 500:
                            count += 1
                    if count + 1 >= 30:
                        out.append(
                            _emit(
                                "scan_burst",
                                entity,
                                "HIGH",
                                "Korelasi: burst scan 4xx",
                                f"{entity} menghasilkan {count + 1} respons 4xx dalam 10 menit, mayoritas ke path sensitif.",
                                [f"sekarang: {path} -> HTTP {status}", f"total 4xx 10 menit: {count + 1}"],
                                ts,
                            )
                        )

    if category == "auth":
        ok = AUTH_OK_RE.search(raw)
        if ok:
            ip = ok.group(1)
            prior = _prior_events(conn, ip, "auth", ts - 900, ts + 2, 60)
            fails = [row for row in prior if AUTH_FAIL_RE.search(row[2] or "")]
            if len(fails) >= 3:
                out.append(
                    _emit(
                        "auth_bruteforce_success",
                        ip,
                        "CRITICAL",
                        "Korelasi: brute-force SSH lalu login berhasil",
                        f"{ip} gagal login {len(fails)} kali dalam 15 menit lalu berhasil login.",
                        [f"sekarang: {raw[:180]}"] + [f"sebelumnya: #{f[0]} {str(f[2])[:140]}" for f in fails[:3]],
                        ts,
                    )
                )

    if category == "runtime":
        runtime = _parse_runtime(raw)
        cmdline = str(runtime.get("cmdline") or runtime.get("comm") or "")
        suspicious_exec = bool(
            re.search(r"(?i)(/tmp/|/dev/shm/|/var/tmp/|curl\s|wget\s|base64|chmod\s+\+x|bash\s+-c)", cmdline)
        )
        if suspicious_exec and entity:
            try:
                row = conn.execute(
                    "SELECT id, ts, raw FROM events WHERE category='audit' AND "
                    "(syntax_evidence='audit:persistence' OR raw LIKE '%key=\"persistence\"%' OR raw LIKE '% key=persistence %') "
                    "AND ts>=? AND ts<=? ORDER BY id DESC LIMIT 1",
                    (ts - 900, ts + 2),
                ).fetchone()
            except Exception:
                row = None
            if row:
                out.append(
                    _emit(
                        "persistence_followup",
                        entity,
                        "CRITICAL",
                        "Korelasi: perubahan persistence lalu eksekusi proses",
                        f"Proses mencurigakan dijalankan tidak lama setelah perubahan cron/systemd/ld.so.",
                        [f"sekarang: {cmdline[:180]}", f"sebelumnya: audit #{row[0]} {str(row[2])[:180]}"],
                        ts,
                    )
                )
    return out
