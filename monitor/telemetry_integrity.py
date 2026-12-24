#!/usr/bin/env python3
"""AIDE integrity monitor -> /var/log/soc-telemetry/integrity.log.

Initializes the baseline on first run, then checks and emits AIDE_EVENT lines
for added/removed/changed files.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time

DEFAULT_CONF = "/opt/alderson/monitor/aide-alderson.conf"
DEFAULT_DB = "/var/lib/alderson/aide.db"
DEFAULT_LOG = "/var/log/soc-telemetry/integrity.log"
CHANGE_RE = re.compile(r"^([fdlcbps])([+\-*A-Za-z0-9 _]{4,}):\s+(.+)$")


def write_event(log_path: str, event: dict) -> None:
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write("AIDE_EVENT " + json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")


def run(cmd: list[str], timeout: int = 240) -> tuple[int, str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def init_db(conf: str, db_path: str) -> tuple[bool, str]:
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    rc, out = run(["aide", "--config", conf, "--init"])
    new_db = db_path + ".new"
    if rc not in (0, 1, 2, 4) or not (os.path.exists(new_db) or os.path.exists(db_path)):
        return False, f"aide init rc={rc}: {out[-400:]}"
    try:
        target = new_db if os.path.exists(new_db) else db_path
        os.chmod(target, 0o600)
        if target == new_db:
            os.replace(new_db, db_path)
    except OSError as exc:
        return False, f"aide db install failed: {exc}"
    return True, ""


def parse_changes(text: str) -> list[dict]:
    section = ""
    changes: list[dict] = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.startswith("Added entries:"):
            section = "added"
            continue
        if line.startswith("Removed entries:"):
            section = "removed"
            continue
        if line.startswith("Changed entries:"):
            section = "changed"
            continue
        if line and not line.startswith((" ", "\t", "-", "=", "Summary", "Total", "Number", "AIDE", "End")):
            match = CHANGE_RE.match(line)
            if match and section:
                changes.append({"change": section, "entry": match.group(3).strip()})
        elif line.startswith((" ", "\t")):
            match = CHANGE_RE.match(line.strip())
            if match and section:
                changes.append({"change": section, "entry": match.group(3).strip()})
    return changes


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default=DEFAULT_CONF)
    parser.add_argument("--db", default=DEFAULT_DB)
    parser.add_argument("--log", default=DEFAULT_LOG)
    parser.add_argument("--reinit", action="store_true")
    args = parser.parse_args()
    os.makedirs(os.path.dirname(args.log), exist_ok=True)
    if args.reinit and os.path.exists(args.db):
        os.remove(args.db)
    if not os.path.exists(args.db):
        ok, err = init_db(args.config, args.db)
        print(json.dumps({"initialized": ok, "error": err}, ensure_ascii=False), flush=True)
        return 0 if ok else 1
    rc, out = run(["aide", "--config", args.config, "--check"])
    if rc >= 8:
        write_event(args.log, {"ts": time.time(), "change": "error", "entry": out[-500:]})
        print(json.dumps({"ok": False, "rc": rc, "error": out[-500:]}, ensure_ascii=False), flush=True)
        return 1
    changes = parse_changes(out)
    for change in changes[:50]:
        event = {"ts": time.time(), **change}
        event["path"] = change.get("entry") or ""
        event["summary"] = f"{change.get('change')} {change.get('entry')}"
        write_event(args.log, event)
    print(json.dumps({"ok": True, "changes": len(changes), "preview": changes[:5]}, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
