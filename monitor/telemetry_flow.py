#!/usr/bin/env python3
"""eBPF socket-flow monitor -> /var/log/soc-telemetry/ids.log.

Uses bpftrace tracepoint syscalls:sys_enter_connect for outbound IPv4 connects.
Only emits IDS_EVENT lines for high-risk destination ports, or non-standard
outbound connections from shell/interpreter network tools.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

BT_SCRIPT = r"""
tracepoint:syscalls:sys_enter_connect
{
  $sa = (struct sockaddr_in *)args->uservaddr;
  if (args->addrlen >= 8 && $sa->sin_family == 2 && ($sa->sin_addr.s_addr & 255) != 127) {
    printf("FLOW4 %d %s %u %u\n", pid, comm, $sa->sin_addr.s_addr, $sa->sin_port);
  }
}
"""

HIGH_RISK_PORTS = {
    21, 23, 135, 139, 445, 1433, 1521, 2049, 2323, 2375, 3389, 4444, 5555,
    5900, 6379, 6666, 6667, 6668, 6669, 9001, 9050, 1080, 1081, 11211, 1337,
    27017, 31337, 3306, 5432, 5800, 8888, 10000,
}
SUSPICIOUS_PROCS = {
    "sh", "bash", "dash", "zsh", "ksh", "nc", "ncat", "netcat", "socat",
    "perl", "ruby", "php", "lua", "telnet", "ftp",
}
STANDARD_PORTS = {22, 53, 80, 123, 443, 853, 993, 995, 5228, 8080, 8443}
PROC_RE = re.compile(r"^FLOW4\s+(\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s*$")


def write_event(log_path: str, event: dict) -> None:
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write("IDS_EVENT " + json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")


def process_flow(pid: int, comm: str, addr_u32: int, port_raw: int, log_path: str, self_pids: set[int]) -> dict | None:
    if pid in self_pids:
        return None
    try:
        packed = struct.pack("<I", int(addr_u32) & 0xFFFFFFFF)
        dest_ip = socket.inet_ntoa(packed)
        addr = ipaddress.ip_address(dest_ip)
        if not addr.is_global:
            return None
        dest_port = ((int(port_raw) & 0xFF) << 8) | ((int(port_raw) >> 8) & 0xFF)
    except Exception:
        return None
    if dest_port <= 0:
        return None
    cmdline = ""
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        cmdline = " ".join(raw.decode("utf-8", "replace").split())[:400]
    except OSError:
        pass
    proc_name = comm.rsplit("/", 1)[-1]
    high = dest_port in HIGH_RISK_PORTS
    suspicious_proc = proc_name in SUSPICIOUS_PROCS or proc_name.startswith(("python", "perl", "ruby", "php"))
    if not high and not (suspicious_proc and dest_port not in STANDARD_PORTS):
        return None
    rule = "high_risk_outbound_port" if high else "shell_outbound_nonstandard"
    event = {
        "ts": time.time(),
        "rule": rule,
        "id": f"ebpf-{rule}",
        "sid": f"ebpf-{rule}",
        "signature": ("Outbound ke port berisiko tinggi" if high else "Shell/internet tool konek ke port non-standar"),
        "severity": "HIGH",
        "proto": "tcp",
        "pid": pid,
        "process": proc_name,
        "comm": comm,
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "dst_ip": dest_ip,
        "dst_port": dest_port,
        "cmdline": cmdline,
    }
    write_event(log_path, event)
    return event


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", default="/var/log/soc-telemetry/ids.log")
    parser.add_argument("--bt-script", default="/run/alderson-flow.bt")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        test_log = args.log + ".selftest"
        os.makedirs(os.path.dirname(test_log), exist_ok=True)
        ip = int.from_bytes(socket.inet_aton("203.0.113.10"), "little") if False else int.from_bytes(socket.inet_aton("1.1.1.1"), "little")
        ev = process_flow(1, "nc", ip, ((4444 & 0xFF) << 8) | ((4444 >> 8) & 0xFF), test_log, set())
        print(json.dumps(ev, ensure_ascii=False) if ev else "none")
        return 0
    os.makedirs(os.path.dirname(args.log), exist_ok=True)
    Path(args.bt_script).write_text(BT_SCRIPT)
    try:
        os.chmod(args.log, 0o640)
    except OSError:
        pass
    stop = {"flag": False}

    def handle_signal(signum, frame):
        stop["flag"] = True

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)
    last_seen: dict[tuple, float] = {}
    self_pids = {os.getpid(), os.getppid()}
    while not stop["flag"]:
        proc = None
        try:
            proc = subprocess.Popen(
                ["bpftrace", args.bt_script],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            for line in proc.stdout:
                if stop["flag"]:
                    break
                match = PROC_RE.match(line.strip())
                if not match:
                    continue
                pid = int(match.group(1))
                comm = match.group(2)
                addr_u32 = int(match.group(3))
                port_raw = int(match.group(4))
                now = time.time()
                # Quick destination check for dedupe before reading /proc.
                try:
                    dest_ip = socket.inet_ntoa(struct.pack("<I", addr_u32 & 0xFFFFFFFF))
                    dest_port = ((port_raw & 0xFF) << 8) | ((port_raw >> 8) & 0xFF)
                except Exception:
                    continue
                key = (comm, dest_ip, dest_port)
                if now - last_seen.get(key, 0) < 300:
                    continue
                event = process_flow(pid, comm, addr_u32, port_raw, args.log, self_pids)
                if event:
                    last_seen[key] = now
                    print(json.dumps(event, ensure_ascii=False), flush=True)
        except FileNotFoundError:
            print("bpftrace not installed", flush=True)
            return 1
        except Exception as exc:
            print(f"flow monitor error: {type(exc).__name__}: {exc}", flush=True)
        finally:
            if proc is not None:
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
        if not stop["flag"]:
            time.sleep(2.0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
