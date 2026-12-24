"""Threat-intel IOC enrichment for Alderson (local cache + periodic text feeds)."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
import time
import urllib.request

IPV4_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}\b")


def _default_state() -> dict:
    return {"ips": [], "domains": [], "hashes": [], "updated_at": 0, "sources": {}}


class IOCStore:
    def __init__(self, cfg: dict | None = None):
        self.cfg = dict((cfg or {}).get("ioc") or {})
        self.path = self.cfg.get("file", "/opt/alderson/monitor/ioc.json")
        self.feeds = list(self.cfg.get("feeds") or [])
        self.refresh_sec = int(self.cfg.get("refresh_sec") or 21600)
        self.timeout = int(self.cfg.get("timeout_sec") or 8)
        self.enabled = bool(self.cfg.get("enabled", True))
        self._lock = threading.Lock()
        self.data = _default_state()
        self.ips: set[str] = set()
        self.domains: set[str] = set()
        self.hashes: set[str] = set()
        self.networks = []
        self.load()

    def load(self) -> None:
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                base = _default_state()
                base.update(loaded)
                self.data = base
        except Exception:
            pass
        self._reindex()

    def _reindex(self) -> None:
        ips = {str(x).strip() for x in (self.data.get("ips") or []) if str(x).strip()}
        domains = {str(x).strip().lower().rstrip(".") for x in (self.data.get("domains") or []) if str(x).strip()}
        hashes = {str(x).strip().lower() for x in (self.data.get("hashes") or []) if str(x).strip()}
        networks = []
        plain_ips = set()
        for value in ips:
            try:
                if "/" in value:
                    net = ipaddress.ip_network(value, strict=False)
                    if net.prefixlen >= 8:
                        networks.append(net)
                else:
                    ipaddress.ip_address(value)
                    plain_ips.add(value)
            except ValueError:
                continue
        with self._lock:
            self.ips, self.domains, self.hashes, self.networks = plain_ips, domains, hashes, networks

    def counts(self) -> dict:
        with self._lock:
            return {
                "ips": len(self.ips),
                "domains": len(self.domains),
                "hashes": len(self.hashes),
                "updated_at": float(self.data.get("updated_at") or 0),
                "sources": dict(self.data.get("sources") or {}),
                "enabled": self.enabled,
            }

    def _parse_text(self, text: str) -> tuple[set[str], set[str], set[str]]:
        ips: set[str] = set()
        domains: set[str] = set()
        hashes: set[str] = set()
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            token = line.split()[0].strip().strip(",")
            if not token:
                continue
            if IPV4_RE.fullmatch(token) or "/" in token:
                try:
                    ipaddress.ip_network(token, strict=False)
                    ips.add(token)
                    continue
                except ValueError:
                    pass
            if HASH_RE.fullmatch(token):
                hashes.add(token.lower())
                continue
            if DOMAIN_RE.fullmatch(token):
                domains.add(token.lower().rstrip("."))
        return ips, domains, hashes

    def refresh(self, force: bool = False, logger=print) -> dict:
        now = time.time()
        if not self.enabled or not self.feeds:
            return self.counts()
        if not force and now - float(self.data.get("updated_at") or 0) < self.refresh_sec:
            return self.counts()
        all_ips: set[str] = set(self.data.get("ips") or [])
        all_domains: set[str] = set(self.data.get("domains") or [])
        all_hashes: set[str] = set(self.data.get("hashes") or [])
        sources = dict(self.data.get("sources") or {})
        changed = False
        for feed in self.feeds:
            url = feed.get("url") if isinstance(feed, dict) else str(feed)
            name = str(feed.get("name") if isinstance(feed, dict) else url)[:80]
            if not url:
                continue
            try:
                req = urllib.request.Request(
                    str(url),
                    headers={"User-Agent": "alderson-soc/2.0 (+local sensor)"},
                )
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    text = resp.read(8_000_000).decode("utf-8", "replace")
                ips, domains, hashes = self._parse_text(text)
                # Keep only what the feed currently reports so dead C2s age out.
                old = set(sources.get(name, {}).get("ips", []))
                all_ips = (all_ips - old) | ips
                all_domains |= domains
                all_hashes |= hashes
                sources[name] = {
                    "updated_at": now,
                    "ips": sorted(ips),
                    "domains": len(domains),
                    "hashes": len(hashes),
                }
                changed = True
            except Exception as exc:
                sources[name] = {
                    "updated_at": sources.get(name, {}).get("updated_at", 0),
                    "error": f"{type(exc).__name__}: {str(exc)[:120]}",
                }
        if changed:
            payload = {
                "ips": sorted(all_ips),
                "domains": sorted(all_domains),
                "hashes": sorted(all_hashes),
                "updated_at": now,
                "sources": sources,
            }
            tmp = f"{self.path}.tmp.{os.getpid()}"
            try:
                os.makedirs(os.path.dirname(self.path), exist_ok=True)
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(payload, fh, ensure_ascii=False, separators=(",", ":"))
                os.replace(tmp, self.path)
                try:
                    os.chmod(self.path, 0o640)
                except OSError:
                    pass
            except Exception as exc:
                logger(f"ioc cache write failed: {type(exc).__name__}: {exc}")
            with self._lock:
                self.data = payload
            self._reindex()
        return self.counts()

    def refresh_loop(self, stop_event: threading.Event, logger=print) -> None:
        while not stop_event.is_set():
            try:
                counts = self.refresh(force=False, logger=logger)
                if self.feeds:
                    logger(
                        f"ioc store: {counts['ips']} ips, {counts['domains']} domains, "
                        f"{counts['hashes']} hashes"
                    )
            except Exception as exc:
                logger(f"ioc refresh error: {type(exc).__name__}: {exc}")
            stop_event.wait(max(300, self.refresh_sec))

    def match(self, text: str) -> list[dict]:
        value = str(text or "")
        if not value or not self.enabled:
            return []
        hits: list[dict] = []
        with self._lock:
            ips, domains, hashes, networks = set(self.ips), set(self.domains), set(self.hashes), list(self.networks)
        for candidate in IPV4_RE.findall(value):
            try:
                addr = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if candidate in ips:
                hits.append({"type": "ip", "value": candidate})
                continue
            for net in networks:
                if addr in net:
                    hits.append({"type": "ip", "value": candidate})
                    break
        low = value.lower()
        for domain in domains:
            if domain and domain in low:
                hits.append({"type": "domain", "value": domain})
                if len(hits) >= 8:
                    break
        for digest in hashes:
            if digest and digest in low:
                hits.append({"type": "hash", "value": digest})
        # Deduplicate while preserving type/value.
        seen = set()
        unique = []
        for hit in hits:
            key = (hit["type"], hit["value"])
            if key not in seen:
                seen.add(key)
                unique.append(hit)
        return unique[:8]
