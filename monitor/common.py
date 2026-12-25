"""Shared helpers for the Alderson VM sensor."""
from __future__ import annotations

import json
import os
import re
import socket
import threading
import time
from pathlib import Path

SECURITY_CATEGORIES = {
    "http", "auth", "firewall", "kernel", "audit", "fail2ban",
    "runtime", "ids", "vulnerability", "integrity", "shirudo", "correlation", "ioc",
}
GROUPABLE_CATEGORIES = {"service", "app", "hermes", "docker", "audit"}

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HTTP_RE = re.compile(
    r'"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE) [^"]* HTTP/\d(?:\.\d)?"'
    r"|\b(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) /\S* HTTP/\d(?:\.\d)\b"
)
SYSLOG_PREFIX_RE = re.compile(r"^\S+\s+\S+\s+([^:\s]+?)(?:\[(\d+)\])?:\s?(.*)$")
USER_RE = re.compile(r"(?:for(?: invalid user)?|user|USER)\s*[=:]?\s*([A-Za-z0-9_.-]{2,32})")


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_env_file(path: str) -> dict:
    values: dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return values


def text_value(value) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        try:
            return bytes(int(x) for x in value).decode("utf-8", "replace")
        except Exception:
            return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def clean_text(value: str, maxlen: int = 2000) -> str:
    value = text_value(value).replace("\x00", " ").rstrip("\r\n")
    return value[:maxlen]


def redact(text: str, maxlen: int = 1200) -> str:
    value = clean_text(text, maxlen=maxlen * 2)
    value = re.sub(
        r"(?i)(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s\"']+",
        r"\1<redacted>",
        value,
    )
    value = re.sub(
        r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+", r"\1 <redacted>", value
    )
    value = re.sub(
        r"(?i)((?:[A-Z0-9_]*?(?:TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|ACCESS[_-]?KEY))"
        r"\s*[:=]\s*)([\"']?)[^\s,;,\"']+",
        r"\1\2<redacted>",
        value,
    )
    value = re.sub(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b", "<jwt>", value)
    value = re.sub(
        r"(?i)([?&](?:token|key|api_key|secret|password|access_token)=)[^&\s]+",
        r"\1<redacted>",
        value,
    )
    return value[:maxlen]


def _valid_ip(candidate: str) -> bool:
    try:
        return all(0 <= int(part) <= 255 for part in candidate.split("."))
    except Exception:
        return False


def extract_ip(text: str) -> str:
    for match in IPV4_RE.finditer(text or ""):
        candidate = match.group(0)
        if _valid_ip(candidate) and candidate not in ("0.0.0.0", "255.255.255.255"):
            return candidate
    return ""


def short_name(path: str) -> str:
    return Path(path).name


def classify(
    raw: str,
    source: str,
    *,
    kind: str = "",
    unit: str = "",
    ident: str = "",
    container: str = "",
) -> dict:
    """Return category, surface and entity_id for an event."""
    low = (raw or "").lower()
    src = source or ""
    path = src.lower()

    is_nginx = ("nginx" in src and "error" in src) or "nginx" in src and "access" in src
    is_http = bool(HTTP_RE.search(raw or "")) or is_nginx
    is_auth = bool(
        re.search(
            r"(?:sshd?\[|sshd?:|sudo:|su:|pam_unix|login:|failed password|invalid user|"
            r"authentication failure|session opened for user|accepted (?:publickey|password))",
            low,
        )
    )
    is_firewall = "ufw" in path or "[ufw" in low or "ufw:" in low
    is_fail2ban = "fail2ban" in path or "fail2ban" in low
    is_kernel = "kern" in path or ident in ("kernel", "audit") or "kernel:" in low
    is_audit = (
        src.startswith("file:audit")
        or "audit/audit.log" in path
        or ((raw or "").startswith("type=") and "audit(" in low)
    )
    is_runtime = "soc-telemetry/runtime" in path or low.startswith("runtime_event")
    is_ids = "soc-telemetry/ids" in path or "soc-telemetry/suricata" in path
    is_vuln = "soc-telemetry/vuln" in path or "soc-telemetry/trivy" in path
    is_integrity = "soc-telemetry/integrity" in path or "soc-telemetry/aide" in path
    is_shirudo = "soc-telemetry/shirudo" in path or low.startswith("shirudo_event ")

    telemetry = {}
    if is_runtime or is_ids or is_vuln or is_integrity or is_shirudo:
        text = raw or ""
        for prefix in ("RUNTIME_EVENT ", "IDS_EVENT ", "VULN_EVENT ", "AIDE_EVENT ", "SHIRUDO_EVENT "):
            if text.startswith(prefix):
                text = text[len(prefix) :]
                break
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                telemetry = parsed
        except Exception:
            telemetry = {}

    if kind == "docker":
        category = "docker"
        surface = "host_ebpf"
        if container and any(x in container.lower() for x in ("edge", "nginx", "proxy")) and is_http:
            category, surface = "http", "http_waf"
    elif is_runtime:
        category, surface = "runtime", "host_runtime"
    elif is_ids:
        category, surface = "ids", "network_ids"
    elif is_vuln:
        category, surface = "vulnerability", "vuln_scan"
    elif is_integrity:
        category, surface = "integrity", "file_integrity"
    elif is_shirudo:
        category, surface = "shirudo", "kernel_lsm"
    elif is_audit:
        category, surface = "audit", "host_audit"
    elif is_http:
        category, surface = "http", "http_waf"
    elif is_auth:
        category, surface = "auth", "host_ebpf"
    elif is_firewall:
        category, surface = "firewall", "host_ebpf"
    elif is_fail2ban:
        category, surface = "fail2ban", "host_ebpf"
    elif is_kernel:
        category, surface = "kernel", "host_ebpf"
    elif src.startswith("hermes:"):
        category, surface = "hermes", "host_ebpf"
    else:
        category, surface = "service", "host_ebpf"

    ip = ""
    if category == "firewall" or "SRC=" in raw:
        match = re.search(r"SRC=([0-9a-fA-F:.]+)", raw)
        if match and _valid_ip(match.group(1)):
            ip = match.group(1)
    if not ip:
        ip = extract_ip(raw)

    if category == "http":
        entity = ip or "web"
    elif category == "auth":
        user = ""
        match = USER_RE.search(raw or "")
        if match:
            user = match.group(1).rstrip(":,")
        if user.lower() in ("invalid", "the", "this", "from", "root"):
            if user.lower() != "root":
                user = ""
        entity = ip or (f"user:{user}" if user else "") or f"svc:{ident or 'auth'}"
    elif category == "firewall":
        entity = ip or "ufw"
    elif category == "fail2ban":
        entity = ip or "fail2ban"
    elif category == "audit":
        serial = ""
        match = re.search(r"msg=audit\(([^)]+)\)", raw or "")
        if match:
            serial = match.group(1).split(":")[-1]
        entity = f"audit:{serial}" if serial else "audit:event"
    elif category == "runtime":
        comp = str(telemetry.get("comm") or telemetry.get("pid") or "proc")
        entity = f"runtime:{comp}"
    elif category == "ids":
        src = str(telemetry.get("src_ip") or telemetry.get("dest_ip") or telemetry.get("dst_ip") or "")
        entity = src if _valid_ip(src) else f"ids:{telemetry.get('sid') or telemetry.get('signature') or 'alert'}"
    elif category == "vulnerability":
        entity = str(telemetry.get("target") or "vuln") + ":" + str(telemetry.get("cve") or telemetry.get("id") or "finding")
    elif category == "integrity":
        entity = f"file:{telemetry.get('path') or telemetry.get('entry') or 'changed'}"
    elif category == "shirudo":
        entity = f"shirudo:{telemetry.get('host') or 'host'}"
    elif category == "kernel":
        entity = ip or "kernel"
    elif category == "docker":
        entity = f"docker:{container or 'unknown'}"
    elif category == "hermes":
        entity = f"svc:{src}"
    else:
        entity = f"svc:{ident or unit or short_name(path) or 'service'}"

    return {"category": category, "surface": surface, "entity_id": entity}


def tail_lines(path: str, count: int, max_bytes: int = 65536) -> list[str]:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            start = max(0, size - max_bytes)
            fh.seek(start)
            data = fh.read()
    except OSError:
        return []
    lines = data.decode("utf-8", "replace").splitlines()
    return lines[-count:] if count > 0 else []


class SourceTracker:
    """Thread-safe per-source health and counters."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: dict[str, dict] = {}

    def touch(
        self,
        source: str,
        *,
        kind: str = "",
        path: str = "",
        connected: int | None = None,
        lines: int = 0,
        events: int = 0,
        ts: float | None = None,
        error: str | None = None,
    ) -> None:
        now = time.time()
        with self._lock:
            row = self._data.get(source)
            if row is None:
                row = {
                    "source": source,
                    "kind": kind,
                    "path": path,
                    "connected": 1,
                    "lines": 0,
                    "events": 0,
                    "errors": 0,
                    "last_ts": 0.0,
                    "last_error": None,
                    "updated_at": now,
                }
                self._data[source] = row
            if kind and not row["kind"]:
                row["kind"] = kind
            if path and not row["path"]:
                row["path"] = path
            if connected is not None:
                row["connected"] = 1 if connected else 0
            row["lines"] += max(0, lines)
            row["events"] += max(0, events)
            if ts:
                row["last_ts"] = max(row["last_ts"], float(ts))
            if error:
                row["errors"] += 1
                row["last_error"] = error[:240]
            elif connected:
                row["last_error"] = None
            row["updated_at"] = now

    def set_error(self, source: str, message: str, *, kind: str = "", path: str = "") -> None:
        self.touch(source, kind=kind, path=path, connected=False, error=message)

    def remove(self, source: str) -> None:
        with self._lock:
            self._data.pop(source, None)

    def snapshot(self) -> list[dict]:
        with self._lock:
            return [dict(row) for row in self._data.values()]


def atomic_json_write(path: str, payload: dict) -> None:
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, separators=(",", ":"))
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def hostname() -> str:
    try:
        return socket.gethostname()
    except Exception:
        return "vm"
