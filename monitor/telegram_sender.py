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
    tier_name = {"watch": "Pantau", "verify": "Perlu verifikasi", "incident_page": "Insiden", "auto_block": "Blokir otomatis"}.get(str(soc["tier"]), soc["tier"])
    lines = [f"<b>[{_esc(soc['severity'])}] {_esc(soc['title'])}</b>"]
    lines += [
        "",
        _fact("Sumber aktivitas", soc["actor"]),
        _fact("Komponen pencatat", soc["service"]),
        _fact("Yang dituju/terdampak", _clip(soc["target"], 140)),
        _fact("Waktu", soc["time_wib"]),
        _fact("Tingkat respons", tier_name),
        "",
        "<b>Penjelasan singkat</b>",
    ]
    lines.extend("• " + _esc(item) for item in _plain_context(soc, payload))
    lines += [
        "",
        "<b>Yang teramati</b>",
        _esc(_clip(soc.get("what") or soc["status"], 420)),
        "",
        "<b>Dampak yang mungkin</b>",
        _esc(soc["impact"]),
        "",
        "<b>Langkah yang disarankan</b>",
        _esc(soc["action"]),
        "",
    ]
    if soc.get("is_ioc"):
        lines += ["<i>Cocok dengan daftar IoC bukan bukti server berhasil ditembus.</i>", ""]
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
    tier_name = {"watch": "Pantau", "verify": "Perlu verifikasi", "incident_page": "Insiden", "auto_block": "Blokir otomatis"}.get(str(soc["tier"]), soc["tier"])
    lines = [
        f"[{soc['severity']}] {soc['title']}",
        f"Sumber aktivitas: {soc['actor']}",
        f"Komponen pencatat: {soc['service']}",
        f"Yang dituju/terdampak: {soc['target']}",
        f"Waktu: {soc['time_wib']}",
        f"Tingkat respons: {tier_name}",
        "",
        "Penjelasan singkat:",
        *[f"- {item}" for item in _plain_context(soc, payload)],
        f"Yang teramati: {soc.get('what') or soc['status']}",
        f"Dampak yang mungkin: {soc['impact']}",
        f"Langkah yang disarankan: {soc['action']}",
        "Catatan: kecocokan/pola deteksi bukan otomatis bukti serangan berhasil.",
        f"Sumber teknis: {payload.get('source', '-')} / {payload.get('surface', '-')}",
    ]
    return "\n".join(lines)[:3900]


PLAIN_TERMS = {
    "ioc": "IoC = indikator kompromi: IP/domain/URL/hash yang tercatat dalam daftar ancaman; kecocokan bukan bukti server berhasil ditembus.",
    "threat_intel": "Threat-intel = daftar indikator ancaman dari sumber riset keamanan.",
    "ids": "IDS = sensor yang mencocokkan traffic jaringan dengan pola serangan yang dikenal.",
    "auditd": "auditd = pencatat aktivitas Linux, termasuk perubahan file dan perintah yang dijalankan.",
    "lsm": "LSM = lapisan pengaman di kernel Linux yang dapat menolak aksi berisiko.",
    "ebpf": "eBPF = program kecil di kernel untuk memantau atau membatasi aktivitas sistem.",
    "upatch": "Upatch = patch kernel bertanda tangan digital yang Shirudo verifikasi sebelum dimuat.",
    "loopback": "127.0.0.1 adalah alamat server itu sendiri; request dengan sumber ini berasal dari proses lokal, bukan langsung dari internet.",
    "integrity": "Integritas file = pemeriksaan apakah file penting berubah dari baseline yang diharapkan.",
    "score": "Skor event/entity adalah nilai internal model Alderson, bukan persentase atau probabilitas kejadian benar.",
}

ATTACK_EXPLANATIONS = {
    "sqli": "SQL injection: input web mencoba menyisipkan perintah database untuk membaca/mengubah data.",
    "xss": "XSS: input mencoba menyisipkan script yang dapat berjalan di browser pengguna.",
    "cmdi": "Command injection: input mencoba membuat server menjalankan perintah sistem operasi.",
    "lfi": "Path traversal/LFI: request mencoba membuat server membuka file internal atau keluar dari folder situs.",
    "ssti_jndi": "SSTI/JNDI: input mencoba mengeksploitasi template/lookup agar server menjalankan aksi atau kode.",
    "xxe": "XXE: XML yang dibuat khusus mencoba membuat server membaca file lokal atau mengakses alamat internal.",
    "ssrf": "SSRF: request mencoba memakai server untuk mengakses alamat internal/metadata cloud.",
}


def _plain_context(soc: dict, payload: dict) -> list[str]:
    """Return only relevant plain-language explanations for this alert."""
    tier = str(soc.get("tier") or "")
    category = str(soc.get("category") or "")
    syntax = str(soc.get("syntax") or "")
    prefix = syntax.split(":", 1)[0] if syntax else ""
    explanations = []
    tier_text = {
        "watch": "Watch: dicatat untuk dipantau; belum berarti insiden terkonfirmasi.",
        "verify": "Verify: perlu diperiksa operator.",
        "incident_page": "Incident page: Alderson menaikkan ini sebagai alert insiden karena aturan deteksi cocok; ini bukan bukti otomatis bahwa serangan berhasil.",
        "auto_block": "Auto-block: alert masuk jalur blokir otomatis; cek Status dan log untuk memastikan tindakan blokir benar-benar terjadi.",
    }.get(tier)
    if tier_text:
        explanations.append(tier_text)
    if prefix in ATTACK_EXPLANATIONS:
        explanations.append(ATTACK_EXPLANATIONS[prefix])
    elif category in {"runtime", "ids", "vulnerability", "integrity", "auth", "firewall", "fail2ban", "kernel"}:
        explanations.append({
            "runtime": "Runtime: pemantau melihat proses yang berjalan di server dan menandai proses tidak biasa.",
            "ids": PLAIN_TERMS["ids"],
            "vulnerability": "Kerentanan: software terpasang mungkin memiliki celah keamanan; periksa nomor CVE, versi terdampak, dan apakah layanan terekspos.",
            "integrity": PLAIN_TERMS["integrity"],
            "auth": "Autentikasi: aktivitas login/password/kunci akses.",
            "firewall": "Firewall: aturan jaringan server yang mengizinkan atau menolak koneksi.",
            "fail2ban": "fail2ban: tool yang mem-ban IP setelah pola login gagal berulang.",
            "kernel": "Kernel: inti sistem operasi yang mengatur proses, file, perangkat, dan jaringan.",
        }[category])
    if category == "ioc":
        explanations.extend([PLAIN_TERMS["ioc"], PLAIN_TERMS["threat_intel"]])
        if str(soc.get("actor") or "").startswith("127."):
            explanations.append(PLAIN_TERMS["loopback"])
    if category == "shirudo":
        explanations.extend([PLAIN_TERMS["lsm"], PLAIN_TERMS["ebpf"]])
        if "upatch" in str(soc.get("raw") or "").lower():
            explanations.append(PLAIN_TERMS["upatch"])
    if category == "audit" or prefix == "audit":
        explanations.append(PLAIN_TERMS["auditd"])
        key = syntax.split(":", 1)[1] if ":" in syntax else ""
        if key in {"ptrace", "bpf", "module_load", "persistence", "ssh_keys", "root_exec", "privilege", "identity", "audit_rules"}:
            explanations.append({
                "ptrace": "Ptrace: cara satu proses membaca/mengendalikan proses lain; debugger dapat memakainya secara sah.",
                "bpf": "BPF: program yang dimuat ke kernel; bisa untuk monitoring sah atau aktivitas tak diinginkan.",
                "module_load": "Kernel module: driver/kode tambahan yang dimuat langsung ke kernel.",
                "persistence": "Persistence: mekanisme agar program tetap berjalan setelah reboot, misalnya cron atau systemd.",
                "ssh_keys": "authorized_keys: daftar kunci publik yang diizinkan login SSH ke akun tersebut.",
                "root_exec": "Root: akun dengan hak tertinggi pada server.",
                "privilege": "Sudoers: aturan siapa yang boleh menjalankan perintah sebagai root.",
                "identity": "passwd/group/shadow: file lokal yang menyimpan akun, grup, dan data autentikasi Linux.",
                "audit_rules": "Aturan audit: menentukan aktivitas apa yang dicatat; perubahan tak sah bisa mengurangi jejak pemeriksaan.",
            }[key])
    if category in {"http", "firewall", "auth"} and str(soc.get("actor") or "").startswith("127."):
        explanations.append(PLAIN_TERMS["loopback"])
    if soc.get("event_score") is not None or soc.get("entity_score") is not None:
        explanations.append(PLAIN_TERMS["score"])
    return list(dict.fromkeys(explanations))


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
    tier_name = {"watch": "Pantau", "verify": "Perlu verifikasi", "incident_page": "Insiden", "auto_block": "Blokir otomatis"}.get(str(soc["tier"]), soc["tier"])
    rows += [
        ("Sumber aktivitas", soc["actor"]),
        ("Komponen pencatat", soc["service"]),
        ("Yang dituju/terdampak", soc["target"]),
        ("Waktu", soc["time_wib"]),
        ("Tingkat respons", tier_name),
    ]
    lines.append("| Bagian | Detail |")
    lines.append("|---|---|")
    for label, value in rows:
        lines.append(f"| {label} | {_md(value, 180)} |")
    lines += ["", "**Penjelasan singkat**", ""]
    lines.extend(f"- {_md(item, 260)}" for item in _plain_context(soc, payload))
    lines += ["", "**Yang teramati**", "", _md(soc.get("what") or soc.get("status") or "-", 420), ""]
    lines += ["**Dampak yang mungkin**", "", _md(soc["impact"], 380), ""]
    lines += ["**Langkah yang disarankan**", "", _md(soc["action"], 380), ""]
    if soc.get("event_score") is not None or soc.get("entity_score") is not None:
        event_score = "-" if soc.get("event_score") is None else soc["event_score"]
        entity_score = "-" if soc.get("entity_score") is None else soc["entity_score"]
        lines += ["**Skor model (bukan persen/probabilitas)**", "", f"event {_md(event_score, 20)} · entity {_md(entity_score, 20)}. Skor membantu Alderson menaikkan alert; lihat bukti di atas untuk memastikan dampak nyata.", ""]
    lines += ["<details>", "<summary>Raw log (detail teknis)</summary>", "", "```", _md(soc.get("raw") or "-", 650), "```", "", "</details>"]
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
