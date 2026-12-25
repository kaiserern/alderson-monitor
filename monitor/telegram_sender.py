"""Telegram alert sender. Reads the bot token from the Hermes env file without logging it."""
from __future__ import annotations

import html
import ipaddress
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from common import load_env_file
from soc import describe_alert


def load_telegram_credentials(cfg: dict):
    env = load_env_file(cfg.get("telegram_env", "/root/.hermes/.env"))
    token = env.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat = str(cfg.get("telegram_chat") or env.get("TELEGRAM_HOME_CHANNEL") or "").strip()
    if chat.startswith("telegram:"):
        chat = chat.split(":", 1)[1]
    return token, chat


def _esc(value) -> str:
    return html.escape(str(value or ""), quote=False)


def _clip(value, limit: int) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _fact(label: str, value) -> str:
    value = str(value or "-")
    if len(value) <= 64:
        return f"<b>{_esc(label)}</b> · <code>{_esc(value)}</code>"
    return f"<b>{_esc(label)}</b> · {_esc(_clip(value, 160))}"


def format_alert(payload: dict) -> str:
    """Return a compact Telegram HTML alert (parse_mode=HTML)."""
    soc = describe_alert(payload)
    lines = [f"<b>[{_esc(soc['severity'])}] {_esc(soc['title'])}</b>"]
    if soc.get("syntax"):
        lines.append(f"<i>{_esc(soc['syntax'])}</i>")
    lines += [
        "",
        _fact("Pelaku", soc["actor"]),
        _fact("Aset", soc["service"]),
        _fact("Target", _clip(soc["target"], 140)),
        _fact("Waktu", soc["time_wib"]),
        _fact("Host", soc["host"]),
        "",
        "<b>Status</b>",
        _esc(soc["status"]),
        "",
        "<b>Dampak</b>",
        _esc(soc["impact"]),
        "",
        "<b>Tindakan</b>",
        _esc(soc["action"]),
        "",
    ]
    if soc.get("is_audit"):
        lines.append(f"<b>Skor</b> · aturan auditd · keyakinan {_esc(soc['confidence'])}")
    else:
        event_score = soc.get("event_score")
        entity_score = soc.get("entity_score")
        lines.append(
            f"<b>Skor</b> · event {_esc('-' if event_score is None else event_score)}"
            f" · entity {_esc('-' if entity_score is None else entity_score)}"
            f" · keyakinan {_esc(soc['confidence'])}"
        )
    source = payload.get("source", "-")
    surface = payload.get("surface", "-")
    lines.append(f"<b>Sumber</b> · {_esc(source)} · {_esc(surface)}")
    body = "\n".join(lines)
    raw = _esc(_clip(soc.get("raw"), 650))
    reserve = 120
    allowed = max(80, 3900 - len(body) - reserve)
    raw = raw[:allowed]
    if len(body) + len(raw) + reserve > 3900:
        body = body[: 3900 - len(raw) - reserve]
    return body + "\n\n<blockquote expandable>Raw log:\n" + raw + "</blockquote>"


def format_alert_plain(payload: dict) -> str:
    """Plain-text fallback if Telegram rejects HTML parsing."""
    soc = describe_alert(payload)
    lines = [
        f"[{soc['severity']}] {soc['title']}",
        f"Pelaku: {soc['actor']}",
        f"Aset: {soc['service']}",
        f"Target: {soc['target']}",
        f"Waktu: {soc['time_wib']}",
        f"Host: {soc['host']}",
        "",
        f"Status: {soc['status']}",
        f"Dampak: {soc['impact']}",
        f"Tindakan: {soc['action']}",
        f"Keyakinan: {soc['confidence']}",
        f"Sumber: {payload.get('source', '-')} / {payload.get('surface', '-')}",
    ]
    return "\n".join(lines)[:3900]


_MD_MAP = {"|": "/", "`": "'", "<": "(", ">": ")", "*": "", "~": "", "#": ""}


def _md(value, limit: int = 300) -> str:
    text = " ".join(str(value if value is not None else "-").split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    for bad, good in _MD_MAP.items():
        text = text.replace(bad, good)
    return text or "-"


def format_alert_rich(payload: dict) -> str:
    """Bot API 10.1 Rich Message markdown (tables, headings, collapsible raw log).

    Shirudo LSM alerts are rendered as their own separated section (heading plus
    state table) so they do not blend into the generic Alderson alert layout.
    """
    soc = describe_alert(payload)
    category = str(payload.get("category") or soc.get("category") or "")
    syntax = str(soc.get("syntax") or "")
    is_shirudo = category == "shirudo" or syntax.startswith("shirudo:")
    lines: list[str] = []
    lines += ["## Shirudo LSM", ""] if is_shirudo else ["## Alert Alderson", ""]
    lines.append(f"### [{_md(soc['severity'], 20)}] {_md(soc['title'], 140)}")
    lines.append("")
    rows: list[tuple[str, str]] = []
    if is_shirudo:
        state: dict = {}
        raw_text = str(payload.get("raw") or "")
        if raw_text.startswith("SHIRUDO_EVENT "):
            raw_text = raw_text[len("SHIRUDO_EVENT ") :]
        try:
            parsed = json.loads(raw_text)
            if isinstance(parsed, dict):
                state = parsed
        except Exception:
            state = {}
        rows += [
            ("Verdict", state.get("verdict") or "-"),
            ("LSM attached", "ya" if state.get("lsm_attached") else "tidak"),
            ("Event", state.get("kind") or "-"),
            ("Delta", state.get("delta") if state.get("delta") is not None else "-"),
            ("Host", state.get("host") or soc["host"]),
        ]
    rows += [
        ("Pelaku", soc["actor"]),
        ("Aset", soc["service"]),
        ("Target", soc["target"]),
        ("Waktu", soc["time_wib"]),
        ("Tier", soc["tier"]),
        ("Sumber", f"{payload.get('source') or '-'} · {payload.get('surface') or '-'}"),
    ]
    lines.append("| Field | Nilai |")
    lines.append("|---|---|")
    for label, value in rows:
        lines.append(f"| {label} | {_md(value, 160)} |")
    lines += [
        "",
        "**Status**",
        "",
        _md(soc["status"], 300),
        "",
        "**Dampak**",
        "",
        _md(soc["impact"], 300),
        "",
        "**Tindakan**",
        "",
        _md(soc["action"], 300),
        "",
    ]
    if soc.get("is_audit"):
        lines.append(f"**Skor** · aturan auditd · keyakinan {_md(soc['confidence'], 40)}")
    else:
        event_score = "-" if soc.get("event_score") is None else soc["event_score"]
        entity_score = "-" if soc.get("entity_score") is None else soc["entity_score"]
        lines.append(
            f"**Skor** · event {_md(event_score, 20)} · entity {_md(entity_score, 20)}"
            f" · keyakinan {_md(soc['confidence'], 40)}"
        )
    lines += ["", "<details>", "<summary>Raw log</summary>", "", "```", _md(soc.get("raw") or "-", 650), "```", "", "</details>"]
    return "\n".join(lines)[:30000]


def send_telegram_rich(
    token: str,
    chat_id: str,
    markdown: str,
    timeout: int = 12,
    reply_markup: dict | None = None,
) -> dict:
    """Send a Bot API 10.1 rich message (native tables, details, inline keyboard)."""
    if not token or not chat_id:
        return {"ok": False, "error": "telegram token or chat id missing"}
    payload = {"chat_id": chat_id, "rich_message": {"markdown": markdown}}
    if reply_markup:
        payload["reply_markup"] = reply_markup
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendRichMessage",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            parsed = json.loads(body)
            if parsed.get("ok"):
                return {"ok": True, "message_id": (parsed.get("result") or {}).get("message_id")}
            return {"ok": False, "error": f"telegram returned ok=false (HTTP {resp.status})"}
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", "replace")[:240]
        except Exception:
            body = ""
        return {"ok": False, "error": f"HTTP {exc.code}: {body}"}
    except urllib.error.URLError as exc:
        return {"ok": False, "error": f"URLError: {exc.reason}"}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}"}


def alert_keyboard(payload: dict) -> dict:
    alert_id = payload.get("alert_id")
    if alert_id is None:
        return {}
    aid = int(alert_id)
    rows = [
        [
            {"text": "Ack", "callback_data": f"ack:{aid}"},
            {"text": "Snooze 1j", "callback_data": f"snooze:{aid}"},
        ],
        [
            {"text": "False positive", "callback_data": f"fp:{aid}"},
        ],
    ]
    actor = str(payload.get("entity_id") or "")
    try:
        if ipaddress.ip_address(actor).is_global:
            rows[1].append({"text": "Block IP 5m", "callback_data": f"block:{aid}"})
    except ValueError:
        pass
    return {"inline_keyboard": rows}


def send_telegram_message(
    token: str,
    chat_id: str,
    text: str,
    timeout: int = 12,
    parse_mode: str = "",
    reply_markup: dict | None = None,
) -> dict:
    if not token or not chat_id:
        return {"ok": False, "error": "telegram token or chat id missing"}
    data = {"chat_id": chat_id, "text": text, "disable_web_page_preview": "true"}
    if parse_mode:
        data["parse_mode"] = parse_mode
    if reply_markup:
        data["reply_markup"] = json.dumps(reply_markup, ensure_ascii=False)
    encoded = urllib.parse.urlencode(data).encode("utf-8")
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    req = urllib.request.Request(url, data=encoded, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            parsed = json.loads(body)
            if parsed.get("ok"):
                return {"ok": True, "message_id": parsed.get("result", {}).get("message_id")}
            return {"ok": False, "error": f"telegram returned ok=false (HTTP {resp.status})"}
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", "replace")[:240]
        except Exception:
            body = ""
        return {"ok": False, "error": f"HTTP {exc.code}: {body}"}
    except urllib.error.URLError as exc:
        return {"ok": False, "error": f"URLError: {exc.reason}"}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}"}


class TelegramSender(threading.Thread):
    def __init__(self, cfg, alert_q, result_q, stop_event, logger=print):
        super().__init__(name="telegram-sender", daemon=True)
        self.cfg = cfg
        self.alert_q = alert_q
        self.result_q = result_q
        self.stop_event = stop_event
        self.log = logger
        self.token, self.chat_id = load_telegram_credentials(cfg)

    def run(self) -> None:
        if not self.token or not self.chat_id:
            self.log("telegram sender disabled: missing credentials")
        from queue import Empty

        while not self.stop_event.is_set():
            try:
                payload = self.alert_q.get(timeout=0.5)
            except Empty:
                continue
            alert_id = payload.get("alert_id")
            if not self.token or not self.chat_id:
                self._report(alert_id, False, None, "telegram credentials missing")
                continue
            markup = alert_keyboard(payload)
            result = send_telegram_rich(
                self.token, self.chat_id, format_alert_rich(payload), reply_markup=markup or None
            )
            if not result.get("ok"):
                self.log(
                    f"telegram rich rejected ({_clip(result.get('error'), 120)}), retrying as HTML"
                )
                result = send_telegram_message(
                    self.token,
                    self.chat_id,
                    format_alert(payload),
                    parse_mode="HTML",
                    reply_markup=markup or None,
                )
            if not result.get("ok") and "HTTP 400" in str(result.get("error") or ""):
                self.log("telegram HTML rejected, retrying as plain text")
                result = send_telegram_message(
                    self.token,
                    self.chat_id,
                    format_alert_plain(payload),
                    reply_markup=markup or None,
                )
            self._report(
                alert_id,
                bool(result.get("ok")),
                result.get("message_id"),
                result.get("error"),
            )

    def _report(self, alert_id, ok: bool, message_id, error) -> None:
        if alert_id is None:
            return
        try:
            self.result_q.put(
                {
                    "alert_id": int(alert_id),
                    "ok": bool(ok),
                    "message_id": message_id,
                    "error": error,
                },
                timeout=2,
            )
        except Exception:
            pass
