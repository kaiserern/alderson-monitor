#!/usr/bin/env python3
"""Lightweight runtime process monitor -> /var/log/soc-telemetry/runtime.log.

Watches /proc for newly spawned processes and emits RUNTIME_EVENT lines only for
high-signal execution patterns (temp path execution, piped shell, reverse shell,
miner names, etc.). One line per suspicious process keeps alert volume bounded.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time

SUSPICIOUS_RULES = [
    ("exec_from_temp", re.compile(r"^(?:/tmp/|/dev/shm/|/var/tmp/)")),
    (
        "download_pipe_shell",
        re.compile(
            r"(?i)(?:curl|wget)\s+[^|]*\|\s*(?:sh|bash|dash|python\d?|perl|ruby|php)"
        ),
    ),
    ("encoded_shell", re.compile(r"(?i)base64\s+(?:-d|--decode)\s*\|.*(?:sh|bash|python)")),
    ("dev_tcp_shell", re.compile(r"/dev/tcp/")),
    ("reverse_shell", re.compile(r"(?i)(?:nc|ncat|netcat|socat)\s+.*(?:-e\s|exec:)|bash\s+-i\s+>&")),
    ("miner_binary", re.compile(r"(?i)\b(?:xmrig|minerd|kdevtmpfsi|kinsing|stratum\+tcp)\b")),
    ("suspicious_chmod", re.compile(r"(?i)chmod\s+\+x\s+(?:/tmp/|/dev/shm/|/var/tmp/)")),
]

BENIGN_BASENAMES = {"python3", "python", "bash", "sh", "dash"}


def _read(path: str, limit: int = 4096) -> str:
    try:
        with open(path, "rb") as fh:
            return fh.read(limit).decode("utf-8", "replace").replace("\x00", " ").strip()
    except OSError:
        return ""


def _cmdline(pid: str) -> str:
    raw = _read(f"/proc/{pid}/cmdline")
    return " ".join(raw.split())[:600]


def _stat(pid: str) -> tuple[str, str, str]:
    raw = _read(f"/proc/{pid}/stat", 2048)
    if not raw:
        return "", "", ""
    try:
        rparen = raw.rindex(")")
        comm = raw[raw.index("(") + 1 : rparen]
        fields = raw[rparen + 2 :].split()
        ppid = fields[1] if len(fields) > 1 else ""
        starttime = fields[19] if len(fields) > 19 else ""
        return comm, ppid, starttime
    except Exception:
        return "", "", ""


def inspect_process(pid: str) -> dict | None:
    comm, ppid, starttime = _stat(pid)
    if not comm:
        return None
    exe = ""
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        pass
    cmdline = _cmdline(pid)
    uid = 0
    user = ""
    try:
        uid = os.stat(f"/proc/{pid}").st_uid
        try:
            import pwd
            user = pwd.getpwuid(uid).pw_name
        except Exception:
            user = str(uid)
    except OSError:
        pass
    text = f"{comm} {exe} {cmdline}"
    for rule, pattern in SUSPICIOUS_RULES:
        if pattern.search(text):
            parent_comm = ""
            parent_cmd = ""
            if ppid and ppid.isdigit():
                pcomm, _, _ = _stat(ppid)
                parent_comm = pcomm
                parent_cmd = _cmdline(ppid)[:300]
            return {
                "ts": time.time(),
                "rule": rule,
                "pid": int(pid),
                "ppid": int(ppid) if ppid.isdigit() else 0,
                "starttime": starttime,
                "comm": comm,
                "exe": exe,
                "uid": uid,
                "user": user,
                "cmdline": cmdline,
                "parent_comm": parent_comm,
                "parent_cmdline": parent_cmd,
            }
    return None


def scan_once(seen: set[str], log_path: str) -> int:
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return 0
    emitted = 0
    alive = set()
    for pid in pids:
        comm, _, starttime = _stat(pid)
        if not comm:
            continue
        key = f"{pid}:{starttime}"
        alive.add(key)
        if key in seen:
            continue
        seen.add(key)
        event = inspect_process(pid)
        if not event:
            continue
        try:
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write("RUNTIME_EVENT " + json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
            emitted += 1
        except OSError as exc:
            print(f"runtime log write error: {exc}", flush=True)
    # Bound seen set so old PIDs don't accumulate forever.
    if len(seen) > 20000:
        seen.intersection_update(alive)
    return emitted


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", default="/var/log/soc-telemetry/runtime.log")
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    os.makedirs(os.path.dirname(args.log), exist_ok=True)
    try:
        os.chmod(args.log, 0o640)
    except OSError:
        pass
    seen: set[str] = set()
    for pid in os.listdir("/proc"):
        if pid.isdigit():
            _, _, starttime = _stat(pid)
            if starttime:
                seen.add(f"{pid}:{starttime}")
    if args.once:
        print(json.dumps({"emitted": scan_once(seen, args.log)}, ensure_ascii=False))
        return 0
    while True:
        try:
            scan_once(seen, args.log)
        except Exception as exc:
            print(f"runtime monitor error: {type(exc).__name__}: {exc}", flush=True)
        time.sleep(max(0.5, args.interval))


if __name__ == "__main__":
    sys.exit(main())
