"""Telegram inline-button listener for Alderson alert lifecycle actions."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import urllib.parse
import urllib.request

import cases
import playbook
from common import load_config
from db import get_meta, set_meta
from telegram_sender import load_telegram_credentials


def _api(token: str, method: str, params: dict | None = None, timeout: int = 30) -> dict:
    url = f"https://api.telegram.org/bot{token}/{method}"
    data = urllib.parse.urlencode(params or {}).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:160]}"}


def _status_markup(text: str) -> dict:
    return {"inline_keyboard": [[{"text": text[:60], "callback_data": "noop"}]]}


def _status_label(action: str) -> str:
    return {
        "ack": "ACK",
        "snooze": "SNOOZED 1h",
        "fp": "FALSE POSITIVE",
        "block": "BLOCKED 5m",
    }.get(action, action.upper())


def handle_callback(conn: sqlite3.Connection, cfg: dict, data: str, actor: str) -> dict:
    parts = str(data or "").split(":", 1)
    if len(parts) != 2:
        return {"ok": False, "message": "callback tidak dikenali"}
    action, raw_id = parts
    action = action.strip().lower()
    if action == "noop":
        return {"ok": True, "message": "Sudah tercatat."}
    try:
        alert_id = int(raw_id)
    except ValueError:
        return {"ok": False, "message": "alert id tidak valid"}
    row = conn.execute(
        "SELECT entity_id, case_status FROM alerts WHERE id=?", (alert_id,)
    ).fetchone()
    if row is None:
        return {"ok": False, "message": "alert tidak ditemukan"}
    entity = str(row[0] or "")
    if action == "ack":
        res = cases.apply_alert_action(conn, alert_id, "ack", actor)
        conn.commit()
        if res.get("ok"):
            return {"ok": True, "message": "ACK tercatat.", "markup": _status_markup("ACK oleh " + actor)}
    elif action == "snooze":
        res = cases.apply_alert_action(conn, alert_id, "snooze", actor, snooze_sec=3600)
        conn.commit()
        if res.get("ok"):
            return {"ok": True, "message": "Snooze 1 jam.", "markup": _status_markup("SNOOZED 1j")}
    elif action in ("fp", "false_positive"):
        res = cases.apply_alert_action(conn, alert_id, "false_positive", actor)
        conn.commit()
        if res.get("ok"):
            return {"ok": True, "message": "Ditandai false positive.", "markup": _status_markup("FALSE POSITIVE")}
    elif action == "block":
        if not entity:
            return {"ok": False, "message": "Alert tidak punya IP target."}
        result = playbook.block_ip(
            entity,
            cfg,
            ttl_sec=300,
            alert_id=alert_id,
            actor=actor,
            reason="satu klik dari tombol Telegram",
            db_path=cfg.get("db_path"),
        )
        if result.get("ok"):
            conn.commit()
            suffix = " (dry-run)" if result.get("status") == "dry_run" else ""
            return {"ok": True, "message": f"IP {entity} diblokir 5 menit{suffix}.", "markup": _status_markup("BLOCKED 5m · " + entity)}
        conn.execute("PRAGMA busy_timeout=12000")
        try:
            cases.apply_alert_action(conn, alert_id, "block", actor, note=f"Block gagal untuk {entity}: {result.get('error')}")
            conn.commit()
        except Exception:
            pass
        return {"ok": False, "message": f"Blokir gagal: {result.get('error') or 'unknown'}"}
    else:
        return {"ok": False, "message": "aksi tidak dikenal"}
    return {"ok": False, "message": res.get("error") or "aksi gagal"}


class TelegramActionListener(threading.Thread):
    def __init__(self, cfg: dict, stop_event: threading.Event, logger=print):
        super().__init__(name="telegram-actions", daemon=True)
        self.cfg = cfg
        self.stop_event = stop_event
        self.log = logger
        self.token, self.chat_id = load_telegram_credentials(cfg)
        allowed = cfg.get("telegram_allowed_users") or []
        self.allowed = {str(x) for x in allowed} | {str(self.chat_id)}
        self.offset = 0
        self._init_offset()

    def _conn(self):
        conn = sqlite3.connect(self.cfg["db_path"], timeout=12)
        conn.execute("PRAGMA busy_timeout=12000")
        return conn

    def _init_offset(self):
        if not self.token:
            return
        try:
            conn = self._conn()
            saved = get_meta(conn, "telegram_update_offset", "")
            conn.close()
            if saved:
                self.offset = int(saved)
                return
        except Exception:
            pass
        # Do not replay ancient bot history; start after the latest update.
        res = _api(self.token, "getUpdates", {"offset": -1, "timeout": 0}, timeout=8)
        if res.get("ok") and res.get("result"):
            last = max(int(u.get("update_id", 0)) for u in res["result"])
            self.offset = last + 1
            try:
                conn = self._conn()
                set_meta(conn, "telegram_update_offset", self.offset)
                conn.commit()
                conn.close()
            except Exception:
                pass

    def _save_offset(self, offset: int) -> None:
        self.offset = offset
        try:
            conn = self._conn()
            set_meta(conn, "telegram_update_offset", offset)
            conn.commit()
            conn.close()
        except Exception:
            pass

    def run(self) -> None:
        if not self.token:
            self.log("telegram action listener disabled: missing token")
            return
        while not self.stop_event.is_set():
            params = {
                "offset": self.offset,
                "timeout": 25,
                "allowed_updates": json.dumps(["callback_query"]),
            }
            res = _api(self.token, "getUpdates", params, timeout=35)
            if not res.get("ok"):
                self.stop_event.wait(5)
                continue
            for update in res.get("result") or []:
                update_id = int(update.get("update_id", 0))
                if update_id >= self.offset:
                    self._save_offset(update_id + 1)
                cb = update.get("callback_query")
                if not cb:
                    continue
                self._handle_callback_query(cb)

    def _handle_callback_query(self, cb: dict) -> None:
        cb_id = cb.get("id")
        data = str(cb.get("data") or "")
        message = cb.get("message") or {}
        chat = message.get("chat") or {}
        sender = cb.get("from") or {}
        chat_id = str(chat.get("id") or "")
        sender_id = str(sender.get("id") or "")
        if chat_id not in self.allowed and sender_id not in self.allowed:
            _api(self.token, "answerCallbackQuery", {"callback_query_id": cb_id, "text": "Tidak diizinkan."}, timeout=8)
            return
        actor = "telegram:" + (sender.get("username") or sender_id or "operator")
        try:
            conn = self._conn()
            result = handle_callback(conn, self.cfg, data, actor)
            conn.close()
        except Exception as exc:
            result = {"ok": False, "message": f"Error: {type(exc).__name__}"}
        _api(
            self.token,
            "answerCallbackQuery",
            {"callback_query_id": cb_id, "text": str(result.get("message") or "ok")[:180]},
            timeout=8,
        )
        if result.get("ok") and result.get("markup") and message.get("message_id"):
            _api(
                self.token,
                "editMessageReplyMarkup",
                {
                    "chat_id": chat_id,
                    "message_id": message.get("message_id"),
                    "reply_markup": json.dumps(result["markup"], ensure_ascii=False),
                },
                timeout=10,
            )


if __name__ == "__main__":
    print("TelegramActionListener runs as a collector thread; import and start it there.")
