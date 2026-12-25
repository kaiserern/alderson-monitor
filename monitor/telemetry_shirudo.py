#!/usr/bin/env python3
"""shirudo LSM status monitor -> /var/log/soc-telemetry/shirudo.log.

Reads `shirudo status --json` and emits SHIRUDO_EVENT lines only on change:
verdict transitions, condition changes, tamper/integrity counter increases,
and loaded upatch set changes. Change-only keeps alert volume bounded.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

DEFAULT_BIN = "/usr/local/bin/shirudo"
DEFAULT_LOG = "/var/log/soc-telemetry/shirudo.log"
DEFAULT_STATE = "/var/lib/alderson/shirudo-state.json"
MAX_EVENTS = 12


def load_state(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_state(path: str, data: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))
    os.chmod(tmp, 0o640)
    os.replace(tmp, path)


def write_event(log_path: str, event: dict) -> None:
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write("SHIRUDO_EVENT " + json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")


def _counters(value) -> dict:
    """Flatten a tamper/integrity attempts value into {name: int}."""
    if not isinstance(value, dict):
        return {}
    out = {}
    for key, val in value.items():
        if isinstance(val, bool):
            continue
        if isinstance(val, (int, float)):
            out[str(key)] = int(val)
        elif isinstance(val, dict):
            for sub, count in val.items():
                if isinstance(count, (int, float)) and not isinstance(count, bool):
                    out[f"{key}.{sub}"] = int(count)
    return out


def _upatch_names(value) -> list[str]:
    names = []
    for item in value or []:
        if isinstance(item, dict):
            name = item.get("name") or item.get("upatch") or item.get("id")
        else:
            name = item
        if name:
            names.append(str(name))
    return sorted(set(names))


def probe(binary: str, timeout: int) -> dict:
    """Return the parsed status JSON, or {'status': 'unavailable', ...}."""
    try:
        proc = subprocess.run(
            [binary, "status", "--json"], capture_output=True, text=True, timeout=timeout
        )
    except Exception as exc:
        return {"status": "unavailable", "reason": f"{type(exc).__name__}: {exc}"[:200]}
    out = (proc.stdout or "").strip()
    if not out:
        detail = (proc.stderr or "").strip()[-200:] or f"rc={proc.returncode}"
        return {"status": "unavailable", "reason": detail}
    try:
        data = json.loads(out)
    except Exception as exc:
        return {"status": "unparseable", "reason": f"bad json: {exc}"[:200]}
    if not isinstance(data, dict):
        return {"status": "unparseable", "reason": "status json is not an object"}
    return data


def snapshot(data: dict) -> dict:
    verdict = str(data.get("status") or "unknown")
    conditions = {}
    for cond in data.get("conditions") or []:
        if isinstance(cond, dict) and cond.get("type"):
            conditions[str(cond["type"])] = str(cond.get("status") or "UNKNOWN")
    return {
        "ts": time.time(),
        "host": str(data.get("host") or ""),
        "verdict": verdict,
        "reason": str(data.get("reason") or "")[:300],
        "lsm_attached": bool(data.get("lsm_attached")),
        "conditions": conditions,
        "tamper": _counters(data.get("tamper_attempts")),
        "integrity": _counters(data.get("integrity_attempts")),
        "upatches": _upatch_names(data.get("upatches_loaded")),
    }


def diff_events(prev: dict | None, cur: dict) -> list[dict]:
    events: list[dict] = []
    base = {
        "ts": cur["ts"],
        "verdict": cur["verdict"],
        "host": cur["host"],
        "lsm_attached": cur["lsm_attached"],
    }
    if prev is None:
        # First run: only surface a non-ok state so the dashboard shows it.
        if cur["verdict"] != "ok":
            events.append({**base, "kind": "verdict", "detail": cur["verdict"], "prev": None,
                           "reason": cur["reason"]})
        return events
    if cur["verdict"] != prev.get("verdict"):
        events.append({**base, "kind": "verdict", "detail": cur["verdict"],
                       "prev": prev.get("verdict"), "reason": cur["reason"]})
    prev_cond = prev.get("conditions") or {}
    for ctype, cstatus in cur["conditions"].items():
        if cstatus != prev_cond.get(ctype):
            events.append({**base, "kind": "condition", "detail": f"{ctype}:{cstatus}",
                           "prev": prev_cond.get(ctype)})
    for field, kind in (("tamper", "tamper"), ("integrity", "integrity")):
        prev_counters = prev.get(field) or {}
        for name, value in cur[field].items():
            old = int(prev_counters.get(name) or 0)
            if value > old:
                events.append({**base, "kind": kind, "detail": f"{kind}:{name}",
                               "delta": value - old, "count": value})
    prev_upatches = prev.get("upatches") or []
    if cur["upatches"] != prev_upatches:
        events.append({**base, "kind": "upatch", "detail": ",".join(cur["upatches"]) or "none",
                       "prev": ",".join(prev_upatches) or "none"})
    return events[:MAX_EVENTS]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", default=DEFAULT_BIN)
    parser.add_argument("--log", default=DEFAULT_LOG)
    parser.add_argument("--state", default=DEFAULT_STATE)
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--once", action="store_true", help="run a single check (default)")
    args = parser.parse_args()
    os.makedirs(os.path.dirname(args.log), exist_ok=True)
    prev = load_state(args.state)
    prev = prev if prev else None
    data = probe(args.bin, args.timeout)
    cur = snapshot(data)
    if cur["verdict"] == "unavailable" and prev and prev.get("verdict") == "unavailable":
        events: list[dict] = []
    else:
        events = diff_events(prev, cur)
    for event in events:
        write_event(args.log, event)
    try:
        os.chmod(args.log, 0o640)
    except OSError:
        pass
    save_state(args.state, cur)
    print(json.dumps({
        "ok": cur["verdict"] not in ("unavailable", "unparseable"),
        "verdict": cur["verdict"],
        "lsm_attached": cur["lsm_attached"],
        "conditions": cur["conditions"],
        "upatches": cur["upatches"],
        "emitted": len(events),
        "events": [f"{e['kind']}:{e['detail']}" for e in events],
    }, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
