#!/usr/bin/env python3
"""Weekly Trivy vulnerability scan -> /var/log/soc-telemetry/vuln.log.

Emits VULN_EVENT only for newly-seen vulnerabilities (tracked in a state file),
so a stubborn CVE doesn't re-alert every run.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

DEFAULT_LOG = "/var/log/soc-telemetry/vuln.log"
DEFAULT_STATE = "/var/lib/alderson/vuln-state.json"
DEFAULT_TARGET = "/opt/alderson/monitor"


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
        fh.write("VULN_EVENT " + json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", default=DEFAULT_TARGET)
    parser.add_argument("--log", default=DEFAULT_LOG)
    parser.add_argument("--state", default=DEFAULT_STATE)
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args()
    os.makedirs(os.path.dirname(args.log), exist_ok=True)
    state = load_state(args.state)
    seen = set(state.get("seen") or [])
    try:
        proc = subprocess.run(
            ["trivy", "fs", "--scanners", "vuln", "--format", "json", "--quiet", "--no-progress", args.target],
            capture_output=True,
            text=True,
            timeout=args.timeout,
        )
    except Exception as exc:
        write_event(args.log, {"ts": time.time(), "rule": "scan_error", "target": args.target, "detail": f"{type(exc).__name__}: {exc}"[:300]})
        print(json.dumps({"ok": False, "error": str(exc)[:300]}, ensure_ascii=False), flush=True)
        return 1
    if proc.returncode != 0:
        detail = ((proc.stderr or proc.stdout or "")[-300:]).strip()
        write_event(args.log, {"ts": time.time(), "rule": "scan_error", "target": args.target, "detail": detail})
        print(json.dumps({"ok": False, "rc": proc.returncode, "error": detail}, ensure_ascii=False), flush=True)
        return 1
    try:
        report = json.loads(proc.stdout or "{}")
    except Exception as exc:
        write_event(args.log, {"ts": time.time(), "rule": "scan_error", "target": args.target, "detail": f"bad json: {exc}"[:300]})
        print(json.dumps({"ok": False, "error": "bad json"}, ensure_ascii=False), flush=True)
        return 1
    findings = []
    for result in report.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            vid = str(vuln.get("VulnerabilityID") or "")
            pkg = str(vuln.get("PkgName") or "")
            key = f"{vid}|{pkg}"
            if not vid or key in seen:
                continue
            seen.add(key)
            findings.append({
                "ts": time.time(),
                "rule": "new_vulnerability",
                "vuln_id": vid,
                "id": vid,
                "cve": vid,
                "pkg": pkg,
                "package": pkg,
                "installed": str(vuln.get("InstalledVersion") or ""),
                "fixed": str(vuln.get("FixedVersion") or ""),
                "severity": str(vuln.get("Severity") or "UNKNOWN"),
                "title": str(vuln.get("Title") or "")[:160],
                "target": args.target,
            })
    for finding in findings[:50]:
        write_event(args.log, finding)
    state["seen"] = sorted(seen)[-5000:]
    state["last_run"] = time.time()
    state["open"] = len(seen)
    save_state(args.state, state)
    print(json.dumps({"ok": True, "new": len(findings), "known": len(seen)}, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
