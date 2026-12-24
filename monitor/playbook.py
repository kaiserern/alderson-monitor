"""Safe response playbook: temporary nftables blocks with TTL, whitelist, audit log."""
from __future__ import annotations

import ipaddress
import json
import sqlite3
import subprocess
import time

from cases import apply_alert_action

TABLE = "alderson"
FAMILY = "inet"
SET = "blocked"
CHAIN = "input"


def _response_cfg(cfg: dict | None) -> dict:
    cfg = cfg or {}
    resp = dict(cfg.get("response") or {})
    resp.setdefault("enabled", True)
    resp.setdefault("dry_run", False)
    resp.setdefault("default_ttl_sec", 300)
    resp.setdefault("max_ttl_sec", 3600)
    resp.setdefault("whitelist", [])
    return resp


def _run(args: list[str], timeout: int = 8) -> tuple[int, str, str]:
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    except Exception as exc:
        return 127, "", f"{type(exc).__name__}: {exc}"


def ensure_table() -> tuple[bool, str]:
    rc_table, _, _ = _run(["nft", "list", "table", FAMILY, TABLE])
    rc_set, _, _ = _run(["nft", "list", "set", FAMILY, TABLE, SET])
    rc_chain, chain_out, _ = _run(["nft", "list", "chain", FAMILY, TABLE, CHAIN])
    if rc_table == 0 and rc_set == 0 and rc_chain == 0 and f"@{SET}" in chain_out:
        return True, ""
    lines: list[str] = []
    if rc_table != 0:
        lines.append(f"add table {FAMILY} {TABLE}")
    if rc_set != 0:
        lines.append(
            f"add set {FAMILY} {TABLE} {SET} {{ type ipv4_addr; flags timeout; }}"
        )
    if rc_chain != 0:
        lines.append(
            f"add chain {FAMILY} {TABLE} {CHAIN} "
            "{ type filter hook input priority -10; policy accept; }"
        )
    if rc_chain != 0 or f"@{SET}" not in chain_out:
        lines.append(
            f"add rule {FAMILY} {TABLE} {CHAIN} ip saddr @{SET} drop"
        )
    script = "\n".join(lines) + "\n"
    try:
        p = subprocess.run(
            ["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=8
        )
        if p.returncode != 0:
            return False, f"nft setup failed: {(p.stderr or p.stdout).strip()[:200]}"
        return True, ""
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _own_ips() -> set[str]:
    rc, out, _ = _run(["ip", "-4", "-o", "addr", "show"])
    ips = set()
    if rc == 0:
        for line in out.splitlines():
            parts = line.split()
            if "inet" in parts:
                try:
                    ips.add(parts[parts.index("inet") + 1].split("/")[0])
                except Exception:
                    pass
    return ips


def _is_whitelisted(ip: str, cfg: dict | None = None) -> bool:
    resp = _response_cfg(cfg)
    entries = list(resp.get("whitelist") or []) + sorted(_own_ips())
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    for entry in entries:
        try:
            if "/" in str(entry):
                if addr in ipaddress.ip_network(str(entry), strict=False):
                    return True
            elif addr == ipaddress.ip_address(str(entry)):
                return True
        except ValueError:
            continue
    return False


def validate_target(ip: str, cfg: dict | None = None) -> tuple[bool, str]:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False, "bukan alamat IP yang valid"
    if addr.version != 4:
        return False, "hanya IPv4 yang didukung playbook ini"
    if not addr.is_global:
        return False, "hanya IP publik/global yang boleh diblokir"
    if _is_whitelisted(str(addr), cfg):
        return False, "IP ada di whitelist atau milik host ini"
    return True, ""


def _log_action(
    db_path: str | None,
    alert_id: int | None,
    action: str,
    target: str,
    actor: str,
    ttl_sec: int,
    status: str,
    detail: str = "",
) -> None:
    if not db_path:
        return
    conn = None
    try:
        conn = sqlite3.connect(db_path, timeout=12)
        conn.execute("PRAGMA busy_timeout=12000")
        conn.execute(
            "INSERT INTO response_actions(ts, alert_id, action, target, actor, ttl_sec, status, detail) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (time.time(), alert_id, action, target, str(actor or "operator")[:80], int(ttl_sec or 0), status, detail[:500]),
        )
        conn.commit()
    except Exception:
        pass
    finally:
        if conn is not None:
            conn.close()


def block_ip(
    target: str,
    cfg: dict | None = None,
    *,
    ttl_sec: int | None = None,
    alert_id: int | None = None,
    actor: str = "operator",
    reason: str = "",
    dry_run: bool | None = None,
    db_path: str | None = None,
) -> dict:
    resp = _response_cfg(cfg)
    db_path = db_path or (cfg or {}).get("db_path")
    target = str(target or "").strip()
    ttl = int(ttl_sec or resp.get("default_ttl_sec") or 300)
    ttl = max(30, min(ttl, int(resp.get("max_ttl_sec") or 3600)))
    if not resp.get("enabled", True):
        _log_action(db_path, alert_id, "block", target, actor, ttl, "disabled", reason)
        return {"ok": False, "error": "response_disabled"}
    ok, why = validate_target(target, cfg)
    if not ok:
        _log_action(db_path, alert_id, "block", target, actor, ttl, "rejected", why)
        return {"ok": False, "error": why}
    effective_dry = bool(resp.get("dry_run")) if dry_run is None else bool(dry_run)
    if effective_dry:
        _log_action(db_path, alert_id, "block", target, actor, ttl, "dry_run", reason)
        return {"ok": True, "status": "dry_run", "target": target, "ttl_sec": ttl}
    setup_ok, setup_err = ensure_table()
    if not setup_ok:
        _log_action(db_path, alert_id, "block", target, actor, ttl, "failed", setup_err)
        return {"ok": False, "error": setup_err}
    rc, out, err = _run(
        ["nft", "add", "element", FAMILY, TABLE, SET, "{", target, "timeout", f"{ttl}s", "}"]
    )
    if rc != 0:
        detail = (err or out)[:300]
        _log_action(db_path, alert_id, "block", target, actor, ttl, "failed", detail)
        return {"ok": False, "error": detail}
    _log_action(db_path, alert_id, "block", target, actor, ttl, "active", reason)
    if db_path and alert_id:
        conn = None
        try:
            conn = sqlite3.connect(db_path, timeout=12)
            conn.execute("PRAGMA busy_timeout=12000")
            apply_alert_action(
                conn,
                int(alert_id),
                "block",
                actor,
                note=f"IP {target} diblokir sementara {ttl}s via nftables. {reason}".strip(),
            )
            conn.commit()
        except Exception:
            pass
        finally:
            if conn is not None:
                conn.close()
    return {"ok": True, "status": "blocked", "target": target, "ttl_sec": ttl}


def unblock_ip(
    target: str,
    cfg: dict | None = None,
    *,
    actor: str = "operator",
    alert_id: int | None = None,
    db_path: str | None = None,
) -> dict:
    target = str(target or "").strip()
    try:
        ipaddress.ip_address(target)
    except ValueError:
        return {"ok": False, "error": "invalid_ip"}
    db_path = db_path or (cfg or {}).get("db_path")
    rc, out, err = _run(["nft", "delete", "element", FAMILY, TABLE, SET, "{", target, "}"])
    if rc != 0 and "No such file" not in (err or "") and "No such" not in (err or ""):
        _log_action(db_path, alert_id, "unblock", target, actor, 0, "failed", err[:300])
        return {"ok": False, "error": (err or out)[:300]}
    _log_action(db_path, alert_id, "unblock", target, actor, 0, "removed")
    return {"ok": True, "status": "unblocked", "target": target}


def list_blocks(cfg: dict | None = None) -> list[dict]:
    rc, out, err = _run(["nft", "-j", "list", "set", FAMILY, TABLE, SET])
    if rc != 0:
        return []
    blocks: list[dict] = []
    try:
        data = json.loads(out)
        for item in data.get("nftables", []):
            if "set" not in item:
                continue
            for elem in item["set"].get("elem") or []:
                if isinstance(elem, str):
                    blocks.append({"ip": elem, "expires": ""})
                elif isinstance(elem, dict):
                    key = elem.get("elem") or elem.get("key")
                    if isinstance(key, dict):
                        key = key.get("val")
                    if key:
                        blocks.append(
                            {
                                "ip": str(key),
                                "expires": str(elem.get("expires") or ""),
                            }
                        )
        if blocks:
            return blocks
    except Exception:
        pass
    import re

    for m in re.finditer(r"(\d{1,3}(?:\.\d{1,3}){3})\s+expires\s+([^\s,]+)", out):
        blocks.append({"ip": m.group(1), "expires": m.group(2)})
    return blocks


def playbook_status(cfg: dict | None = None) -> dict:
    resp = _response_cfg(cfg)
    rc, _, _ = _run(["nft", "list", "set", FAMILY, TABLE, SET])
    return {
        "enabled": bool(resp.get("enabled", True)),
        "dry_run": bool(resp.get("dry_run", False)),
        "backend": "nftables",
        "table": f"{FAMILY} {TABLE}",
        "set": SET,
        "ready": rc == 0,
        "active_blocks": list_blocks(cfg),
        "max_ttl_sec": int(resp.get("max_ttl_sec") or 3600),
        "default_ttl_sec": int(resp.get("default_ttl_sec") or 300),
        "whitelist": list(resp.get("whitelist") or []),
    }
