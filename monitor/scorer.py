"""HTTP scorer worker for the Alderson sidecar."""
from __future__ import annotations

import http.client
import json
import threading
import time
from queue import Empty
from urllib.parse import urlparse


class Scorer(threading.Thread):
    def __init__(self, sidecar_url: str, in_q, out_q, stop_event, errors: dict, logger=print):
        super().__init__(name="alderson-scorer", daemon=True)
        parsed = urlparse(sidecar_url)
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 8097
        self.in_q = in_q
        self.out_q = out_q
        self.stop_event = stop_event
        self.errors = errors
        self.log = logger
        self.conn = None

    def _close(self):
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = None

    def _post(self, payload: dict) -> dict:
        if self.conn is None:
            self.conn = http.client.HTTPConnection(self.host, self.port, timeout=6)
        body = json.dumps(payload).encode("utf-8")
        self.conn.request(
            "POST",
            "/v1/score",
            body=body,
            headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
        )
        resp = self.conn.getresponse()
        data = resp.read()
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status}: {data[:180]!r}")
        return json.loads(data.decode("utf-8"))

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                event = self.in_q.get(timeout=0.4)
            except Empty:
                continue
            payload = {
                "raw": str(event.get("raw", ""))[:2000],
                "entity_id": event.get("entity_id") or "anon",
                "tenant_id": "vm",
                "surface": event.get("surface") or "auto",
                "ts": event.get("ts") or time.time(),
            }
            try:
                decision = self._post(payload)
                if not isinstance(decision, dict) or "tier" not in decision:
                    raise RuntimeError("unexpected sidecar response")
                if self.errors.get("last"):
                    # Sidecar answered again: the last error is history, not current state.
                    self.errors["last"] = ""
                self.out_q.put(
                    {
                        "event": event,
                        "decision": decision,
                        "ingested_at": time.time(),
                    },
                    timeout=2,
                )
            except Exception as exc:
                self._close()
                self.errors["count"] = self.errors.get("count", 0) + 1
                self.errors["last"] = f"{type(exc).__name__}: {str(exc)[:200]}"
                self.errors["last_ts"] = time.time()
                if self.errors["count"] <= 5 or self.errors["count"] % 50 == 0:
                    self.log(f"scorer error #{self.errors['count']}: {self.errors['last']}")
                self.stop_event.wait(0.15)
        self._close()
