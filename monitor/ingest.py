"""Host log ingestion: journald + files + Docker json logs."""
from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import subprocess
import threading
import time
from pathlib import Path

from common import (
    GROUPABLE_CATEGORIES,
    SYSLOG_PREFIX_RE,
    SourceTracker,
    classify,
    clean_text,
    text_value,
)


class StateStore:
    def __init__(self, path: str) -> None:
        self.path = path
        self.lock = threading.Lock()
        self.data = {"journal_cursor": "", "offsets": {}}
        try:
            with open(path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                self.data.update(loaded)
        except Exception:
            pass

    def get_cursor(self) -> str:
        with self.lock:
            return str(self.data.get("journal_cursor") or "")

    def set_cursor(self, cursor: str) -> None:
        if not cursor:
            return
        with self.lock:
            self.data["journal_cursor"] = cursor

    def get_offset(self, source: str) -> dict:
        with self.lock:
            value = self.data.get("offsets", {}).get(source)
            return dict(value) if isinstance(value, dict) else {}

    def set_offset(self, source: str, inode: int, offset: int) -> None:
        with self.lock:
            self.data.setdefault("offsets", {})[source] = {
                "inode": int(inode),
                "offset": int(offset),
            }

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "journal_cursor": self.data.get("journal_cursor", ""),
                "offsets": dict(self.data.get("offsets", {})),
            }


class JournaldReader(threading.Thread):
    def __init__(self, cfg, raw_q, tracker: SourceTracker, state: StateStore, stop_event, logger=print):
        super().__init__(name="journald-reader", daemon=True)
        self.cfg = cfg
        self.raw_q = raw_q
        self.tracker = tracker
        self.state = state
        self.stop_event = stop_event
        self.log = logger
        self.proc = None

    def _command(self, cursor: str) -> list[str]:
        fields = (
            "MESSAGE,__REALTIME_TIMESTAMP,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,"
            "_COMM,_PID,__CURSOR"
        )
        cmd = ["journalctl", "-f", "-o", "json", "--no-pager", f"--output-fields={fields}"]
        if cursor:
            cmd += ["--after-cursor", cursor]
        else:
            cmd += ["-n", str(int(self.cfg.get("backfill", {}).get("journald", 30)))]
        return cmd

    def run(self) -> None:
        excluded = set(self.cfg.get("exclude_units", []))
        while not self.stop_event.is_set():
            cursor = self.state.get_cursor()
            proc = None
            try:
                proc = subprocess.Popen(
                    self._command(cursor),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                )
                self.proc = proc
                self.tracker.touch("journald", kind="journald", path="journald", connected=True)
                assert proc.stdout is not None
                for line in proc.stdout:
                    if self.stop_event.is_set():
                        break
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except Exception:
                        continue
                    cursor_value = obj.get("__CURSOR") or ""
                    if cursor_value:
                        self.state.set_cursor(cursor_value)
                    unit = str(obj.get("_SYSTEMD_UNIT") or obj.get("UNIT") or "")
                    ident = str(obj.get("SYSLOG_IDENTIFIER") or obj.get("_COMM") or unit or "journald")
                    if unit in excluded or ident in ("alderson-serve", "alderson-collector"):
                        continue
                    msg = clean_text(text_value(obj.get("MESSAGE")), 2000)
                    if not msg or msg == "-- No entries --":
                        continue
                    pid = str(obj.get("_PID") or "")
                    raw = f"{ident}[{pid}]: {msg}" if pid else f"{ident}: {msg}"
                    try:
                        ts = float(int(obj.get("__REALTIME_TIMESTAMP", "0")) / 1_000_000)
                    except Exception:
                        ts = time.time()
                    cls = classify(raw, "journald", kind="journald", unit=unit, ident=ident)
                    event = {
                        "source": "journald",
                        "raw": raw,
                        "ts": ts or time.time(),
                        "kind": "journald",
                        **cls,
                    }
                    try:
                        self.raw_q.put(event, timeout=1)
                    except Exception:
                        self.tracker.touch("journald", connected=True, error="raw queue full")
                        continue
                    self.tracker.touch(
                        "journald",
                        kind="journald",
                        path="journald",
                        connected=True,
                        lines=max(1, msg.count("\n") + 1),
                        ts=ts,
                    )
            except Exception as exc:
                self.tracker.set_error("journald", f"{type(exc).__name__}: {exc}"[:240], kind="journald", path="journald")
                self.log(f"journald reader error: {type(exc).__name__}: {exc}")
            finally:
                if proc is not None:
                    try:
                        if proc.poll() is None:
                            proc.terminate()
                            try:
                                proc.wait(timeout=2)
                            except Exception:
                                proc.kill()
                    except Exception:
                        pass
                    stderr = ""
                    try:
                        if proc.stderr is not None:
                            stderr = proc.stderr.read()[:240]
                    except Exception:
                        pass
                    self.proc = None
                    if self.stop_event.is_set():
                        break
                    if stderr:
                        self.log(f"journalctl exited: {stderr}")
                    if cursor and proc.returncode not in (0, -15):
                        # A cursor invalidated by journal rotation must not wedge the reader.
                        self.state.set_cursor("")
            if not self.stop_event.is_set():
                self.stop_event.wait(2.0)


def parse_docker_log(line: str):
    try:
        obj = json.loads(line)
    except Exception:
        return clean_text(line), ""
    raw = clean_text(text_value(obj.get("log")), 2000)
    return raw, str(obj.get("time") or "")


def should_skip_docker_line(container: str, line: str) -> bool:
    """Drop repetitive OpenSearch Java stack frames from the Wazuh indexer stream.

    Keep exception headers and WARN/ERROR summaries; stack frames only add
    hundreds of near-duplicate scoring calls during SearchBackpressure bursts.
    Docker JSON log entries wrap the message, so inspect the parsed line too.
    """
    if container != "single-node-wazuh.indexer":
        return False
    raw, _ = parse_docker_log(line)
    candidate = raw or line
    return bool(re.match(r"^\s+at org\.opensearch\.", candidate))


def docker_container_name(cid: str) -> str:
    cfg = Path("/var/lib/docker/containers") / cid / "config.v2.json"
    try:
        with open(cfg, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        name = str(data.get("Name") or "").lstrip("/")
        if name:
            return name
    except Exception:
        pass
    return f"container-{cid[:12]}"


def source_for_log_path(path: str) -> str:
    p = Path(path)
    name = p.name
    s = str(p)
    if s == "/var/log/nginx/access.log":
        return "nginx:access"
    if s == "/var/log/nginx/error.log":
        return "nginx:error"
    if s.startswith("/var/log/nginx/"):
        return f"nginx:{p.stem}"
    if s.startswith("/var/log/grafana/"):
        return f"grafana:{p.stem}"
    stem_map = {"ufw.log": "ufw", "auth.log": "auth", "fail2ban.log": "fail2ban", "kern.log": "kern"}
    if name in stem_map:
        return f"file:{stem_map[name]}"
    if s.startswith("/var/log/"):
        return f"file:{s[len('/var/log/'):]}"
    # Active application logs live under project directories; keep the parent
    # in the source name so two apps do not collide on "server.log".
    parent = p.parent.name or "app"
    return f"app:{parent}/{p.name}"


class FileTailer(threading.Thread):
    def __init__(self, cfg, raw_q, tracker: SourceTracker, state: StateStore, stop_event, logger=print):
        super().__init__(name="file-tailer", daemon=True)
        self.cfg = cfg
        self.raw_q = raw_q
        self.tracker = tracker
        self.state = state
        self.stop_event = stop_event
        self.log = logger
        self.descriptors: dict[str, dict] = {}
        self.last_discover = 0.0

    def _add_descriptor(self, desc: dict) -> None:
        source = desc["source"]
        if source in self.descriptors:
            return
        try:
            st = os.stat(desc["path"])
        except OSError:
            return
        saved = self.state.get_offset(source)
        backfill_key = desc.get("backfill_key", "file")
        backfill = int(self.cfg.get("backfill", {}).get(backfill_key, 4))
        desc.update({"inode": st.st_ino, "offset": st.st_size, "partial": b""})
        if saved and int(saved.get("inode", -1)) == int(st.st_ino) and int(saved.get("offset", 0)) <= st.st_size:
            desc["offset"] = int(saved.get("offset", 0))
            desc["inode"] = int(saved.get("inode", st.st_ino))
            self.descriptors[source] = desc
            self.tracker.touch(source, kind=desc["kind"], path=desc["path"], connected=True)
            return
        self.descriptors[source] = desc
        # Initial backfill is read before the cursor is fixed at EOF.
        from common import tail_lines

        lines = tail_lines(desc["path"], backfill) if backfill > 0 else []
        for line in lines:
            self._emit_text_line(desc, line, ts=time.time())
        self.state.set_offset(source, st.st_ino, st.st_size)
        self.tracker.touch(source, kind=desc["kind"], path=desc["path"], connected=True)

    def _active_log_paths(self) -> set[str]:
        """Find log files currently held open by any process.

        This catches new services without hardcoding every path. System logs,
        Docker JSON logs and Alderson's own files are handled elsewhere.
        """
        skip_substrings = self.cfg.get(
            "active_log_skip_substrings",
            [
                "/.hermes/cache/",
                "/browser-harness/",
                "/browser_harness/",
                "/t3/userdata/server-browser",
                "/openbot/.config/",
                "/.npm/_logs/",
                "/leveldb",
                "/Session Storage/",
                "/Local Storage/",
                "/shared_proto_db/",
                "/IndexedDB/",
                "/Service Worker/",
                "/Sync Data/",
                "/.config/",
                "/.cache/",
                "/var/log/alderson",
                "/opt/alderson/",
                "/callfare-remotion/node_modules/",
            ],
        )
        skip_paths = set(
            self.cfg.get(
                "active_log_skip_paths",
                ["/var/log/syslog", "/var/log/messages", "/var/log/daemon.log"],
            )
        )
        found: set[str] = set()
        try:
            pids = [p for p in os.listdir("/proc") if p.isdigit()]
        except OSError:
            return found
        for pid in pids:
            fd_dir = f"/proc/{pid}/fd"
            try:
                fds = os.listdir(fd_dir)
            except (PermissionError, FileNotFoundError, ProcessLookupError, OSError):
                continue
            for fd in fds:
                try:
                    target = os.readlink(f"{fd_dir}/{fd}")
                except OSError:
                    continue
                if not target.startswith("/") or target.endswith(" (deleted)"):
                    continue
                base = os.path.basename(target)
                if not (base.endswith(".log") or base in ("syslog", "messages")):
                    continue
                if re.fullmatch(r"\d+\.log", base):
                    continue
                if target in skip_paths:
                    continue
                if target.startswith("/var/lib/docker/") or "/var/log/journal" in target:
                    continue
                if any(marker in target for marker in skip_substrings):
                    continue
                if not os.path.isfile(target):
                    continue
                found.add(target)
        return found

    def _add_named(self, source: str, path: str, kind: str, backfill_key: str, **extra) -> None:
        if source in self.descriptors:
            if self.descriptors[source].get("path") == path:
                return
            digest = hashlib.sha1(path.encode("utf-8")).hexdigest()[:6]
            source = f"{source}#{digest}"
        self._add_descriptor(
            {"source": source, "path": path, "kind": kind, "backfill_key": backfill_key, **extra}
        )

    def discover(self) -> None:
        now = time.time()
        self.last_discover = now
        # Auto-discovered app logs are often per-session or crash files that
        # disappear; drop their descriptors and health rows instead of leaving
        # permanent false "disconnected" gaps in coverage.
        stale_app = [
            source for source, desc in list(self.descriptors.items())
            if desc.get("kind") == "app" and not os.path.isfile(desc.get("path") or "")
        ]
        for source in stale_app:
            self.descriptors.pop(source, None)
            self.tracker.remove(source)
        paths = set()
        for pattern in self.cfg.get("file_globs", []):
            for path in glob.glob(pattern):
                if not os.path.isfile(path):
                    continue
                if path.startswith("/var/log/alderson") or "/alderson/" in path:
                    continue
                paths.add(path)
        for path in sorted(paths):
            self._add_named(source_for_log_path(path), path, "file", "file")
        hermes_patterns = self.cfg.get("hermes_files", [])
        for pattern in hermes_patterns:
            for path in sorted(glob.glob(pattern)):
                if not os.path.isfile(path):
                    continue
                if "/.hermes/profiles/" in path:
                    rest = path.split("/.hermes/profiles/", 1)[1].split("/")
                    profile = rest[0] if rest else "profile"
                    source = f"hermes:profile:{profile}:{Path(path).stem}"
                else:
                    parts = Path(path).parts
                    who = "root" if path.startswith("/root/") else (parts[2] if len(parts) > 3 else "user")
                    source = f"hermes:{who}:{Path(path).stem}"
                self._add_named(source, path, "hermes", "hermes")
        if self.cfg.get("include_docker", True):
            for logpath in glob.glob("/var/lib/docker/containers/*/*-json.log"):
                cid = Path(logpath).parent.name
                name = docker_container_name(cid)
                source = f"docker:{name}"
                self._add_named(
                    source,
                    logpath,
                    "docker",
                    "docker",
                    container=name,
                )
        if self.cfg.get("discover_active_logs", True):
            known_paths = {d.get("path") for d in self.descriptors.values()}
            for path in sorted(self._active_log_paths()):
                if path in known_paths:
                    continue
                self._add_named(
                    source_for_log_path(path),
                    path,
                    "app" if not path.startswith("/var/log/") else "file",
                    "app" if not path.startswith("/var/log/") else "file",
                )

    def _emit_text_line(self, desc: dict, line: str, ts: float | None = None) -> None:
        raw = clean_text(line, 2000)
        if not raw:
            return
        now = ts or time.time()
        ident = ""
        pid = ""
        match = SYSLOG_PREFIX_RE.match(raw)
        if match:
            ident = match.group(1)
            pid = match.group(2) or ""
        cls = classify(
            raw,
            desc["source"],
            kind=desc["kind"],
            ident=ident,
            unit=ident,
            container=desc.get("container", ""),
        )
        event = {"source": desc["source"], "raw": raw, "ts": now, "kind": desc["kind"], **cls}
        try:
            self.raw_q.put(event, timeout=1)
        except Exception:
            self.tracker.touch(desc["source"], connected=True, error="raw queue full")
            return
        self.tracker.touch(
            desc["source"],
            kind=desc["kind"],
            path=desc["path"],
            connected=True,
            lines=1,
            ts=now,
        )

    def _emit_docker_line(self, desc: dict, line: str, ts: float | None = None) -> None:
        if should_skip_docker_line(str(desc.get("container") or ""), line):
            return
        raw, _ = parse_docker_log(line)
        if not raw:
            return
        now = ts or time.time()
        cls = classify(raw, desc["source"], kind="docker", container=desc.get("container", ""))
        event = {
            "source": desc["source"],
            "raw": raw,
            "ts": now,
            "kind": "docker",
            "container": desc.get("container", ""),
            **cls,
        }
        try:
            self.raw_q.put(event, timeout=1)
        except Exception:
            self.tracker.touch(desc["source"], connected=True, error="raw queue full")
            return
        self.tracker.touch(
            desc["source"], kind="docker", path=desc["path"], connected=True, lines=1, ts=now
        )

    def _poll_file(self, desc: dict) -> None:
        path = desc["path"]
        try:
            st = os.stat(path)
        except OSError as exc:
            self.tracker.set_error(desc["source"], f"stat: {exc}", kind=desc["kind"], path=path)
            return
        if st.st_ino != desc["inode"] or st.st_size < desc["offset"]:
            # Rotation/truncation: follow the new file from the start.
            desc["inode"] = st.st_ino
            desc["offset"] = 0
            desc["partial"] = b""
        if st.st_size <= desc["offset"]:
            self.tracker.touch(desc["source"], kind=desc["kind"], path=path, connected=True)
            return
        try:
            with open(path, "rb") as fh:
                fh.seek(desc["offset"])
                chunk = fh.read(min(st.st_size - desc["offset"], 262144))
        except OSError as exc:
            self.tracker.set_error(desc["source"], f"read: {exc}", kind=desc["kind"], path=path)
            return
        if not chunk:
            return
        desc["offset"] += len(chunk)
        buf = desc.get("partial", b"") + chunk
        pieces = buf.split(b"\n")
        desc["partial"] = pieces.pop() if pieces else b""
        if len(desc["partial"]) > 16384:
            pieces.append(desc["partial"])
            desc["partial"] = b""
        for raw_line in pieces:
            line = raw_line.decode("utf-8", "replace").rstrip("\r")
            if not line:
                continue
            if desc["kind"] == "docker":
                self._emit_docker_line(desc, line)
            else:
                self._emit_text_line(desc, line)
        self.state.set_offset(desc["source"], desc["inode"], desc["offset"])
        self.tracker.touch(desc["source"], kind=desc["kind"], path=path, connected=True)

    def run(self) -> None:
        self.discover()
        while not self.stop_event.is_set():
            try:
                if time.time() - self.last_discover >= 30:
                    self.discover()
                for desc in list(self.descriptors.values()):
                    if self.stop_event.is_set():
                        break
                    self._poll_file(desc)
            except Exception as exc:
                self.log(f"file tailer error: {type(exc).__name__}: {exc}")
            self.stop_event.wait(0.75)


class Grouper(threading.Thread):
    """Join stack-trace-style service lines into one scored event."""

    def __init__(self, raw_q, out_q, stop_event, flush_sec=0.35):
        super().__init__(name="event-grouper", daemon=True)
        self.raw_q = raw_q
        self.out_q = out_q
        self.stop_event = stop_event
        self.flush_sec = flush_sec
        self.buffers: dict[tuple, dict] = {}

    def _flush(self, key: tuple, force: bool = False) -> None:
        buf = self.buffers.get(key)
        if not buf:
            return
        if not force and time.time() - buf["first_seen"] < self.flush_sec:
            return
        self.buffers.pop(key, None)
        raw = "\n".join(buf["lines"])[:2000]
        event = dict(buf["event"])
        event["raw"] = raw
        event["ts"] = buf["event"].get("ts") or time.time()
        event["line_count"] = buf["line_count"]
        try:
            self.out_q.put(event, timeout=1)
        except Exception:
            pass

    def run(self) -> None:
        from queue import Empty

        while not self.stop_event.is_set():
            event = None
            try:
                event = self.raw_q.get(timeout=0.1)
            except Empty:
                pass
            if event is not None:
                if event["category"] in GROUPABLE_CATEGORIES:
                    key = (event["source"], event["entity_id"])
                    buf = self.buffers.get(key)
                    if buf is None:
                        buf = {
                            "first_seen": time.time(),
                            "lines": [],
                            "line_count": 0,
                            "event": event,
                        }
                        self.buffers[key] = buf
                    buf["lines"].append(event["raw"])
                    buf["line_count"] += int(event.get("line_count", 1))
                    if len(buf["lines"]) >= 20 or sum(len(x) for x in buf["lines"]) >= 1800:
                        self._flush(key, force=True)
                else:
                    try:
                        self.out_q.put(event, timeout=1)
                    except Exception:
                        pass
            now = time.time()
            for key in list(self.buffers):
                if now - self.buffers[key]["first_seen"] >= self.flush_sec:
                    self._flush(key, force=True)
        for key in list(self.buffers):
            self._flush(key, force=True)
