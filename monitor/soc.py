"""SOC-style alert descriptions for Alderson decisions.

The local Alderson model supplies the tier and scores; this module turns the
raw log line and decision into a clear, actionable incident summary that is
shared by Telegram alerts and the dashboard.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import time
from datetime import datetime, timedelta, timezone

from common import redact

WIB = timezone(timedelta(hours=7))

AUDIT_TITLES = {
    "identity": "Perubahan file identitas (passwd/group/shadow)",
    "privilege": "Perubahan konfigurasi sudoers",
    "ssh_config": "Perubahan konfigurasi SSH",
    "ssh_keys": "Perubahan SSH authorized_keys",
    "persistence": "Perubahan jalur persistence (cron/systemd/ld.so)",
    "web_config": "Perubahan konfigurasi web server",
    "alderson_config": "Perubahan konfigurasi Alderson",
    "module_load": "Kernel module load/unload",
    "ptrace": "Aktivitas ptrace",
    "bpf": "Aktivitas program BPF",
    "privilege_change": "Perubahan UID/GID proses",
    "root_exec": "Eksekusi command sebagai root",
    "audit_rules": "Aturan auditd diubah",
}

AUDIT_IMPACT = {
    "identity": "File identitas/autentikasi berubah; bisa berarti penambahan akun atau perubahan password/privilege.",
    "privilege": "Aturan sudo berubah; bisa berarti eskalasi hak akses baru.",
    "ssh_config": "Konfigurasi SSH berubah; bisa membuka akses atau melemahkan autentikasi.",
    "ssh_keys": "Authorized_keys berubah; bisa berarti penanaman kunci akses persisten.",
    "persistence": "Jalur persistence berubah; cron/systemd/loader bisa dipakai menjalankan ulang akses setelah reboot.",
    "web_config": "Konfigurasi web server berubah; bisa mengubah routing, upload, atau eksekusi.",
    "alderson_config": "Konfigurasi monitoring Alderson berubah; verifikasi perubahan yang diotorisasi.",
    "module_load": "Kernel module dimuat/dilepas; aktivitas ini bisa menandakan rootkit atau driver tak sah.",
    "ptrace": "Proses lain di-ptrace; bisa dipakai membaca memori/credential atau memodifikasi proses.",
    "bpf": "Program BPF dimuat; perlu dipastikan bukan tool observability yang disetujui.",
    "privilege_change": "Proses mengubah UID/GID; verifikasi apakah bagian dari sudo/setuid yang sah.",
    "root_exec": "Command dijalankan sebagai root oleh sesi non-root; cocokkan dengan perubahan yang disengaja.",
    "audit_rules": "Aturan audit host ditambah/dihapus; penyerang dengan akses root bisa mematikan visibilitas syscall/FIM.",
}

AUDIT_ACTION = {
    "identity": "Bandingkan /etc/passwd, /etc/shadow, /etc/group dengan baseline; hapus akun/perubahan tak sah, reset kredensial, cek login terkait.",
    "privilege": "Review /etc/sudoers dan /etc/sudoers.d/; revert aturan tak sah dan cek sesi sudo terakhir.",
    "ssh_config": "Review /etc/ssh/sshd_config, reload hanya setelah validasi, dan cek akses masuk terbaru.",
    "ssh_keys": "Review isi authorized_keys; hapus kunci tak dikenal dan rotasi akses SSH.",
    "persistence": "Periksa file cron/systemd/ld.so yang berubah; revert bila tak sah dan cek proses yang dijalankan.",
    "web_config": "Review diff konfigurasi nginx, validasi dengan nginx -t, lalu reload bila perubahan sah.",
    "alderson_config": "Pastikan perubahan dilakukan oleh operator; bila tidak, restore konfigurasi dan restart service.",
    "module_load": "Jalankan lsmod dan audit modul baru; isolasi host bila modul tidak dikenal.",
    "ptrace": "Identifikasi proses pemanggil dan target; hentikan bila tidak sah dan cek kredensial di memori.",
    "bpf": "Identifikasi program BPF dan pemuatnya; hentikan bila bukan tool yang disetujui.",
    "privilege_change": "Cek proses dan induknya; validasi apakah setuid/setgid berasal dari sudo atau aplikasi sah.",
    "root_exec": "Cocokkan command dengan perubahan yang disengaja; cek riwayat sudo dan revert bila tidak sah.",
    "audit_rules": "Pastikan perubahan dilakukan operator; bila tidak, restore /etc/audit/rules.d/10-alderson.rules dan jalankan augenrules --load.",
}

SYNTAX_TITLES = {
    "sqli:union_select": "SQL Injection (UNION SELECT)",
    "sqli:stacked_query": "SQL Injection (stacked query)",
    "sqli:blind_or_meta_func": "SQL Injection (blind/meta function)",
    "sqli:boolean_tautology": "SQL Injection (boolean tautology)",
    "sqli:comment_obfuscation": "SQL Injection (comment obfuscation)",
    "sqli:select_from": "SQL Injection (SELECT FROM)",
    "xss:script_tag": "Cross-Site Scripting (script tag)",
    "xss:event_handler": "Cross-Site Scripting (event handler)",
    "xss:active_tag_sink": "Cross-Site Scripting (active HTML sink)",
    "xss:js_uri_exec": "Cross-Site Scripting (javascript URI)",
    "xss:data_uri_html": "Cross-Site Scripting (data URI HTML)",
    "xss:js_exec_sink": "Cross-Site Scripting (JS execution sink)",
    "xss:ssi_directive": "Server-Side Include injection",
    "cmdi:shell_chain": "Command Injection (shell chain)",
    "cmdi:os_sink_or_php": "Command Injection (OS sink/PHP)",
    "lfi:sensitive_file_or_wrapper": "Path Traversal / LFI (sensitive file)",
    "lfi:overlong_utf8_traversal": "Path Traversal (overlong UTF-8)",
    "lfi:root_escape_traversal": "Path Traversal (webroot escape)",
    "lfi:normalized_sensitive_target": "Path Traversal (normalized sensitive target)",
    "lfi:param_traversal": "Path Traversal (parameter)",
    "ssti_jndi:template_or_lookup": "SSTI / JNDI injection",
    "xxe:external_entity": "XML External Entity (XXE)",
    "ssrf:metadata_or_internal_url": "Server-Side Request Forgery (internal/metadata)",
}

SYNTAX_PREFIX_TITLES = {
    "sqli": "SQL Injection",
    "xss": "Cross-Site Scripting",
    "cmdi": "Command Injection",
    "lfi": "Path Traversal / LFI",
    "ssti_jndi": "SSTI / JNDI injection",
    "xxe": "XML External Entity (XXE)",
    "ssrf": "Server-Side Request Forgery",
}

CORR_TITLES = {
    "exploit_followthrough": "Korelasi: probe 4xx diikuti request 2xx",
    "scan_burst": "Korelasi: burst scan 4xx",
    "auth_bruteforce_success": "Korelasi: brute-force SSH lalu login berhasil",
    "persistence_followup": "Korelasi: perubahan persistence lalu eksekusi proses",
}

CORR_IMPACT = {
    "exploit_followthrough": "Ada indikasi probe yang berlanjut ke respons sukses; bisa berarti eksploitasi berhasil atau endpoint memang ada. Perlu verifikasi log aplikasi/database.",
    "scan_burst": "Pola scan agresif ke banyak path sensitif; pelaku sedang memetakan permukaan serangan.",
    "auth_bruteforce_success": "Kredensial SSH bisa sudah ditebak; akses masuk berhasil dari IP yang sebelumnya gagal berulang kali.",
    "persistence_followup": "Perubahan persistence diikuti eksekusi proses; indikasi kuat aktivitas penyerang yang bertahan.",
}

CORR_ACTION = {
    "exploit_followthrough": "Periksa request 2xx di log aplikasi, status data/DB, dan sesi terkait. Blokir IP dan pertimbangkan rotasi kredensial.",
    "scan_burst": "Blokir IP sementara, verifikasi tidak ada request lanjutan yang sukses, dan review rule WAF.",
    "auth_bruteforce_success": "Anggap akun/kredensial terkompromi: blokir IP, nonaktifkan/rotasi kunci atau password, audit sesi SSH dan perubahan setelah login.",
    "persistence_followup": "Isolasi host jika perlu, hentikan proses, review file cron/systemd/ld.so yang berubah, dan bersihkan persistence.",
}

TIER_PLAIN = {
    "watch": "hanya dicatat, belum dianggap serius",
    "verify": "perlu dicek manual",
    "incident_page": "dianggap insiden serius dan langsung muncul di halaman insiden",
    "auto_block": "dianggap berbahaya dan layak langsung diblokir",
}

AUDIT_PLAIN = {
    "identity": "File akun dan password sistem (passwd/shadow/group) berubah.",
    "privilege": "Aturan sudo (siapa yang boleh jadi root) berubah.",
    "ssh_config": "Konfigurasi server SSH berubah.",
    "ssh_keys": "Daftar kunci SSH yang boleh login (authorized_keys) berubah.",
    "persistence": "File yang dipakai agar program jalan lagi setelah reboot (cron/systemd/ld.so) berubah atau dibuka.",
    "web_config": "Konfigurasi web server berubah.",
    "alderson_config": "Konfigurasi tool monitoring Alderson berubah.",
    "module_load": "Kernel module (driver) dimuat atau dilepas.",
    "ptrace": "Satu proses mengendalikan proses lain lewat ptrace.",
    "bpf": "Ada program BPF yang dimuat ke atau dilepas dari kernel.",
    "privilege_change": "Sebuah proses berpindah UID/GID (hak akses).",
    "root_exec": "Ada perintah yang dijalankan dengan hak root.",
    "audit_rules": "Aturan auditd ditambah atau dihapus (menentukan apa yang tercatat).",
}

ATTACK_PLAIN = {
    "sqli": "Upaya menyisipkan perintah SQL lewat input web supaya database membaca atau mengubah data yang seharusnya tidak bisa diakses.",
    "xss": "Upaya menyisipkan script ke halaman web supaya dijalankan browser pengguna lain.",
    "cmdi": "Upaya memaksa server menjalankan perintah sistem operasi lewat input yang tidak divalidasi (potensi ambil alih server).",
    "lfi": "Upaya membuat web server membuka file di luar folder situs, misalnya lewat '..' di URL atau path file sistem.",
    "ssti_jndi": "Upaya menyisipkan ekspresi template atau lookup JNDI supaya server mengeksekusi kode.",
    "xxe": "Upaya menyisipkan entitas XML untuk memaksa parser membuka file lokal atau mengakses alamat internal.",
    "ssrf": "Upaya membuat server mengirim request ke alamat internal/metadata cloud yang seharusnya tidak terjangkau dari luar.",
}

CATEGORY_PLAIN = {
    "runtime": "Program di host menjalankan proses yang tidak biasa (misalnya shell, downloader, atau payload lanjutan).",
    "ids": "Traffic jaringan di host cocok dengan pola/signature serangan yang dikenal IDS.",
    "vulnerability": "Ada paket/software versi rentan (punya nomor CVE, yaitu catatan celah keamanan yang sudah dipublikasikan).",
    "integrity": "File yang dipantau berubah di luar perubahan yang disengaja.",
    "fail2ban": "fail2ban (penjaga login) mendeteksi percobaan tebak password berulang lalu mem-ban IP pelakunya.",
    "firewall": "Firewall menolak koneksi masuk; biasanya karena ada yang mencoba port yang tidak dibuka.",
    "auth": "Ada aktivitas login/autentikasi yang tidak biasa (gagal berulang, user tak dikenal, atau login dari tempat aneh).",
    "kernel": "Ada kejadian di kernel (level terendah sistem operasi) yang tidak biasa.",
    "http": "Ada request web berisiko tinggi yang cocok dengan pola serangan.",
}

GLOSSARY = {
    "ioc": ("IoC (indicator of compromise)", "tanda serangan yang sudah dikenal: alamat IP, domain, URL, atau hash file yang tercatat dipakai menyerang."),
    "threat_intel": ("Threat-intel", "daftar/feed berisi IoC dari sumber riset keamanan, dipakai untuk mencocokkan aktivitas di server ini."),
    "waf": ("WAF (web application firewall)", "filter yang memeriksa request web (URL, parameter) dan menandai pola serangan."),
    "ids": ("IDS (intrusion detection system)", "sensor yang membandingkan traffic jaringan dengan daftar pola serangan."),
    "cve": ("CVE", "nomor resmi untuk celah keamanan yang sudah dipublikasikan, misalnya CVE-2025-1234."),
    "lsm": ("LSM (Linux Security Module)", "lapisan pengaman di dalam kernel yang bisa menolak aksi tertentu seperti memuat kode atau mengubah file kritis."),
    "ebpf": ("eBPF", "program kecil yang berjalan di dalam kernel untuk memantau atau menahan aktivitas sistem."),
    "shirudo": ("Shirudo", "platform keamanan berbasis eBPF yang memeriksa image dan upatch kernel dengan tanda tangan digital."),
    "upatch": ("Upatch", "patch kernel bertanda tangan yang diverifikasi shirudo sebelum dimuat."),
    "auditd": ("auditd", "perekam aktivitas kernel Linux (syscall): mencatat file apa dibuka, perintah apa dijalankan, oleh proses/user mana."),
    "syscall": ("Syscall", "permintaan program ke kernel Linux untuk membuka file, menjalankan proses, membuka koneksi, dan sejenisnya."),
    "ptrace": ("Ptrace", "mekanisme Linux yang memungkinkan satu proses membaca atau mengubah proses lain (dipakai debugger, juga penyadap)."),
    "bpf": ("BPF", "program yang dimuat ke kernel; bisa untuk observasi sah atau untuk menyembunyikan aktivitas."),
    "module_load": ("Kernel module", "kode/driver yang dimuat ke kernel; modul tak dikenal bisa berarti rootkit."),
    "persistence": ("Persistence", "cara agar program tetap jalan setelah reboot: cron, systemd service, atau ld.so."),
    "ssh": ("SSH", "cara masuk remote ke server lewat terminal terenkripsi."),
    "bruteforce": ("Brute-force", "menebak password berulang kali secara otomatis sampai berhasil."),
    "loopback": ("127.0.0.1 (loopback)", "alamat server itu sendiri; request dari sini berasal dari proses di host yang sama, bukan dari internet."),
    "integrity": ("Integrity file", "pemantauan perubahan file penting (konfigurasi, biner) yang seharusnya tetap sama."),
    "score": ("Skor model", "penilaian model Alderson; makin tinggi makin mencurigakan (incident_page butuh minimal 2.0)."),
}

SYNTAX_IMPACT = {
    "sqli": "Upaya membaca atau memanipulasi database melalui input yang tidak divalidasi.",
    "xss": "Upaya menjalankan script di browser pengguna (reflected/stored XSS).",
    "cmdi": "Upaya menjalankan perintah shell di server; potensi remote code execution.",
    "lfi": "Upaya membaca file internal server atau keluar dari webroot.",
    "ssti_jndi": "Upaya injeksi template/JNDI lookup; potensi eksekusi kode.",
    "xxe": "Upaya membaca file lokal atau membuat request internal lewat parser XML.",
    "ssrf": "Upaya memaksa server mengakses alamat internal/metadata cloud.",
}

SYNTAX_ACTION = {
    "sqli": "Blokir pelaku di UFW/WAF, audit query serta kredensial database bila response 2xx, dan pastikan semua query memakai parameter terikat.",
    "xss": "Blokir pelaku, periksa apakah input tersimpan/ditampilkan ulang, dan terapkan output encoding + CSP.",
    "cmdi": "Anggap potensi RCE: blokir pelaku, periksa proses anak dan persistence di host, lalu isolasi layanan bila ada bukti eksekusi.",
    "lfi": "Blokir pelaku, audit akses file/webroot pada rentang waktu kejadian, dan perketat validasi path.",
    "ssti_jndi": "Blokir pelaku, periksa versi library/template dan log akses keluar; eskalasi sebagai potensi RCE.",
    "xxe": "Blokir pelaku, nonaktifkan external entity pada parser XML, dan periksa akses file/egress.",
    "ssrf": "Blokir pelaku, periksa koneksi keluar dari layanan ke IP internal/metadata, dan terapkan allowlist egress.",
}

CATEGORY_LABELS = {
    "http": "HTTP",
    "auth": "Auth",
    "firewall": "Firewall",
    "kernel": "Kernel",
    "audit": "Audit host",
    "fail2ban": "Fail2ban",
    "service": "Service",
    "hermes": "Hermes",
    "docker": "Docker",
    "runtime": "Runtime proses",
    "ids": "IDS jaringan",
    "vulnerability": "Kerentanan",
    "integrity": "Integrity file",
    "correlation": "Korelasi",
    "ioc": "Threat intel",
}

HTTP_RE = re.compile(
    r'"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+([^"\s]+)\s+HTTP/[0-9.]+"\s+(\d{3})',
    re.I,
)
AUTH_FAIL_RE = re.compile(
    r"Failed password for (?:invalid user )?([^\s]+) from ([0-9a-fA-F:.]+)", re.I
)
AUTH_OK_RE = re.compile(
    r"Accepted (?:password|publickey) for ([^\s]+) from ([0-9a-fA-F:.]+)", re.I
)
INVALID_USER_RE = re.compile(r"Invalid user ([^\s]+) from ([0-9a-fA-F:.]+)", re.I)
SUDO_RE = re.compile(r"sudo:\s*([^:]+):.*?COMMAND=(.*)$", re.I)
F2B_BAN_RE = re.compile(r"\b(?:Ban|Unban|Found|Restore Ban)\b.*?([0-9a-fA-F:.]+)?", re.I)
UFW_RE = re.compile(
    r"\[UFW (BLOCK|ALLOW)\].*?IN=(\S*).*?SRC=([0-9a-fA-F:.]+).*?DST=([0-9a-fA-F:.]+).*?PROTO=(\S+)(?:.*?SPT=(\d+))?(?:.*?DPT=(\d+))?",
    re.I,
)


def _fmt_wib(ts: float) -> str:
    dt = datetime.fromtimestamp(ts, WIB)
    return dt.strftime("%Y-%m-%d %H:%M:%S WIB")


def _short(text: str, limit: int = 220) -> str:
    value = " ".join(str(text or "").split())
    return value if len(value) <= limit else value[: limit - 1] + "…"


def _is_public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(str(value)).is_global
    except ValueError:
        return False


def _parse_http(raw: str) -> dict:
    match = HTTP_RE.search(raw or "")
    if not match:
        return {}
    method, target, status = match.group(1).upper(), match.group(2), int(match.group(3))
    return {"method": method, "target": target, "status": status}


def _audit_key(raw: str) -> str:
    match = re.search(r'\bkey="([^"]+)"', raw or "") or re.search(
        r"(?:^|\s)key=([A-Za-z0-9_.:-]+)", raw or ""
    )
    return match.group(1) if match else ""


def _audit_path(raw: str) -> str:
    paths = [p for p in re.findall(r'\bname="([^"]+)"', raw or "") if p]
    files = [p for p in paths if not p.endswith("/")]
    return (files or paths or [""])[-1]


def _audit_proctitle(raw: str) -> str:
    match = re.search(r"\bproctitle=([0-9A-Fa-f]+)", raw or "")
    if not match:
        return ""
    try:
        value = bytes.fromhex(match.group(1)).replace(b"\x00", b" ").decode("utf-8", "replace")
    except ValueError:
        return ""
    return redact(value.strip(), maxlen=180)


def _audit_fields(raw: str) -> dict:
    def field(name: str) -> str:
        m = re.search(rf"\b{name}=(\"[^\"]*\"|[^\s]+)", raw or "")
        return m.group(1).strip('"') if m else ""

    comm = field("comm")
    uid = field("uid")
    success = field("success")
    actor = comm or field("exe") or "proses host"
    if uid:
        actor = f"{actor} · uid={uid}"
    return {
        "key": _audit_key(raw),
        "actor": actor,
        "path": _audit_path(raw),
        "command": _audit_proctitle(raw),
        "success": success,
        "exe": field("exe"),
    }


def _service_label(payload: dict, raw: str) -> str:
    source = str(payload.get("source") or "unknown")
    if source == "correlation" or payload.get("category") == "correlation":
        return "Alderson correlation engine"
    if source == "ioc" or payload.get("category") == "ioc":
        return "pencocokan daftar threat-intel (IoC)"
    if "shirudo" in source:
        return "kernel LSM (shirudo)"
    if source.startswith("docker:"):
        return f"container {source.split(':', 1)[1]}"
    if source.startswith("app:"):
        return f"log aplikasi {source.split(':', 1)[1]}"
    if source.startswith("nginx"):
        return "nginx (host reverse proxy)"
    if source.startswith("hermes:"):
        parts = source.split(":")
        if len(parts) >= 4 and parts[1] == "profile":
            return f"Hermes ({parts[2]}/{parts[3]})"
        return "Hermes (" + "/".join(parts[1:]) + ")"
    if source == "journald":
        ident = ""
        m = re.match(
            r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+)?"
            r"([A-Za-z0-9_.@-]+)(?:\[\d+\])?:",
            raw or "",
        )
        if m:
            ident = m.group(1)
        unit = re.search(r"([A-Za-z0-9_.@-]+\.service)", raw or "")
        if unit:
            return f"journald · {unit.group(1)}"
        return f"journald · {ident}" if ident else "journald"
    mapping = {
        "file:auth": "host auth (auth.log)",
        "file:ufw": "UFW firewall",
        "file:fail2ban": "fail2ban",
        "file:kern": "kernel log",
        "file:audit/audit.log": "auditd (host syscall/FIM)",
    }
    if source in mapping:
        return mapping[source]
    if source.startswith("file:"):
        return source.split(":", 1)[1]
    return source


def _severity(tier: str, syntax: str, event_score, entity_score) -> str:
    prefix = (syntax or "").split(":", 1)[0]
    if prefix == "audit":
        audit_key = syntax.split(":", 1)[1] if ":" in syntax else ""
        if audit_key in {"identity", "privilege", "ssh_keys", "module_load", "audit_rules"}:
            return "CRITICAL"
        return "HIGH"
    if prefix == "corr":
        rule = syntax.split(":", 1)[1] if ":" in syntax else ""
        return "HIGH" if rule == "scan_burst" else "CRITICAL"
    if prefix in {"ioc", "ids", "runtime", "vulnerability", "integrity"}:
        return "HIGH"
    if prefix == "shirudo":
        return "CRITICAL" if syntax.startswith(("shirudo:tamper", "shirudo:integrity")) else "HIGH"
    if prefix in {"cmdi", "ssti_jndi", "xxe", "ssrf"}:
        return "CRITICAL"
    if syntax:
        return "CRITICAL" if tier == "auto_block" else "HIGH"
    if tier == "auto_block":
        return "HIGH"
    try:
        score = max(float(event_score or 0), float(entity_score or 0))
    except (TypeError, ValueError):
        score = 0.0
    if tier == "incident_page":
        return "CRITICAL" if score >= 3.0 else "HIGH" if score >= 2.0 else "MEDIUM"
    return "MEDIUM"


def _telemetry_json(raw: str) -> dict:
    text = str(raw or "")
    for prefix in ("RUNTIME_EVENT ", "IDS_EVENT ", "VULN_EVENT ", "AIDE_EVENT ", "IOC_EVENT ", "SHIRUDO_EVENT "):
        if text.startswith(prefix):
            text = text[len(prefix) :]
            break
    try:
        value = json.loads(text)
        return value if isinstance(value, dict) else {}
    except Exception:
        return {}


def _title(payload: dict, http: dict) -> str:
    syntax = str(payload.get("syntax_evidence") or "")
    if syntax.startswith("audit:"):
        audit_key = syntax.split(":", 1)[1]
        return AUDIT_TITLES.get(audit_key, f"Audit host: {audit_key}")
    if syntax.startswith("corr:"):
        rule = syntax.split(":", 1)[1]
        return CORR_TITLES.get(rule, f"Korelasi multi-stage: {rule}")
    if syntax.startswith("ioc:"):
        data = _telemetry_json(str(payload.get("raw") or ""))
        kind = str(data.get("indicator_type") or "indikator")
        return f"{kind.upper()} terdeteksi di daftar ancaman (IoC)"
    if syntax.startswith(("runtime:", "ids:", "vulnerability:", "integrity:")):
        category = str(payload.get("category") or "service")
        if category == "runtime":
            data = _telemetry_json(str(payload.get("raw") or ""))
            return f"Runtime: eksekusi proses mencurigakan ({data.get('comm') or 'proses'})"
        if category == "ids":
            data = _telemetry_json(str(payload.get("raw") or ""))
            return f"IDS: {data.get('signature') or 'traffic mencurigakan'}"
        if category == "vulnerability":
            data = _telemetry_json(str(payload.get("raw") or ""))
            return f"Kerentanan: {data.get('cve') or data.get('id') or 'paket rentan'}"
        data = _telemetry_json(str(payload.get("raw") or ""))
        return f"Integrity file berubah: {data.get('change') or 'perubahan'}"
    if syntax.startswith("shirudo:"):
        data = _telemetry_json(str(payload.get("raw") or ""))
        kind = str(data.get("kind") or "status")
        detail = str(data.get("detail") or data.get("verdict") or "status")
        if kind == "verdict":
            return f"Shirudo LSM: status {detail}"
        if kind == "tamper":
            return f"Shirudo LSM: tamper attempt {detail.split(':', 1)[-1]} +{data.get('delta') or 1}"
        if kind == "integrity":
            return f"Shirudo LSM: integrity attempt {detail.split(':', 1)[-1]} +{data.get('delta') or 1}"
        if kind == "upatch":
            return f"Shirudo LSM: upatch berubah ({detail})"
        if kind == "condition":
            return f"Shirudo LSM: kondisi {detail}"
        return f"Shirudo LSM: {detail}"
    if syntax:
        if syntax in SYNTAX_TITLES:
            return SYNTAX_TITLES[syntax]
        prefix = syntax.split(":", 1)[0]
        return SYNTAX_PREFIX_TITLES.get(prefix, syntax)
    category = str(payload.get("category") or "service")
    if category == "runtime":
        data = _telemetry_json(str(payload.get("raw") or ""))
        comm = data.get("comm") or "proses"
        return f"Runtime: eksekusi proses mencurigakan ({comm})"
    if category == "ids":
        data = _telemetry_json(str(payload.get("raw") or ""))
        return f"IDS: {data.get('signature') or 'traffic mencurigakan'}"
    if category == "vulnerability":
        data = _telemetry_json(str(payload.get("raw") or ""))
        return f"Kerentanan: {data.get('cve') or data.get('id') or 'paket rentan'}"
    if category == "integrity":
        data = _telemetry_json(str(payload.get("raw") or ""))
        return f"Integrity file berubah: {data.get('change') or 'perubahan'}"
    source = str(payload.get("source") or "")
    tier = str(payload.get("tier") or "")
    if category == "fail2ban":
        return "fail2ban: percobaan tebak password berulang terdeteksi"
    if category == "firewall":
        return "Koneksi masuk diblokir firewall"
    if category == "auth":
        return "Aktivitas login/autentikasi mencurigakan"
    if category == "http":
        return "Request web berisiko tinggi"
    if source.startswith("docker:"):
        return "Perilaku container tidak normal"
    if category == "kernel":
        return "Aktivitas kernel tidak normal"
    if tier == "auto_block":
        return "Keputusan blokir otomatis"
    if category == "ioc":
        return "Koneksi/aktivitas dari alamat di daftar berbahaya (IoC)"
    return "Anomali keamanan (" + CATEGORY_LABELS.get(category, category) + ")"


def _observed(payload: dict, raw: str, http: dict) -> dict:
    actor = str(payload.get("entity_id") or "-")
    if http:
        status = http["status"]
        if 200 <= status < 300:
            state = f"HTTP {status} — request diproses server; verifikasi apakah aksi berhasil."
        elif 300 <= status < 400:
            state = f"HTTP {status} — redirect."
        elif status in (401, 403):
            state = f"HTTP {status} — akses ditolak."
        elif status == 404:
            state = f"HTTP {status} — resource tidak ditemukan; belum ada bukti dampak."
        elif 400 <= status < 500:
            state = f"HTTP {status} — request ditolak."
        else:
            state = f"HTTP {status} — error server; periksa kesehatan layanan."
        return {
            "actor": actor,
            "target": f"{http['method']} {_short(http['target'], 180)}",
            "status": state,
        }
    if payload.get("category") == "ioc":
        data = _telemetry_json(raw)
        indicator = str(data.get("indicator") or actor)
        kind = str(data.get("indicator_type") or "indikator")
        event_value = data.get("event")
        event = event_value if isinstance(event_value, dict) else {}
        detail = str(event.get("status") or "")
        status = f"Indikator {indicator} ({kind}) cocok dengan daftar ancaman {data.get('feed') or 'threat-intel'}; ini tanda untuk diperiksa, bukan bukti server berhasil ditembus."
        if "[preauth]" in detail or "Received disconnect" in detail:
            status += " Log SSH menunjukkan koneksi terputus sebelum autentikasi selesai; belum ada bukti login berhasil."
        elif detail:
            status += f" Catatan event asal: {_short(detail, 180)}"
        return {"actor": indicator, "target": f"{kind} {indicator}", "status": status}

    nginx_request = re.search(r'"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+([^"\s]+)\s+HTTP/[0-9.]+"', raw, re.I)
    if nginx_request and ("access forbidden" in raw.lower() or "denied by rule" in raw.lower()):
        method, target = nginx_request.group(1).upper(), nginx_request.group(2)
        status = "Nginx menolak request ini sebelum membuka file (access forbidden). Log yang tersedia menunjukkan penolakan, bukan bukti file berhasil dibaca."
        client = re.search(r"\bclient:\s*([0-9a-fA-F:.]+)", raw)
        return {
            "actor": client.group(1) if client else actor,
            "target": f"{method} {_short(target, 180)}",
            "status": status,
        }
    if payload.get("category") == "audit" or str(payload.get("source") or "").startswith(
        "file:audit"
    ):
        af = _audit_fields(raw)
        key = af["key"]
        actor = af["actor"]
        path = af["path"]
        command = af["command"]
        success = af["success"] or "?"
        if "type=CONFIG_CHANGE" in raw or key == "audit_rules":
            op_match = re.search(r"\bop=([A-Za-z0-9_]+)", raw)
            op = op_match.group(1) if op_match else "config_change"
            return {
                "actor": actor,
                "target": "auditd rules",
                "status": f"Aturan auditd diubah ({op}) oleh {actor}.",
            }
        if key == "root_exec":
            target = _short(command or af["exe"] or "root exec", 180)
            status = f"Command dijalankan sebagai root oleh {actor} ({success}); {target}"
        elif key in {"privilege_change", "ptrace", "bpf", "module_load"}:
            target = _short(path or af["exe"] or f"audit key {key}", 180)
            status = f"Syscall/audit {key} terdeteksi dari {actor} ({success}); target {target}"
        else:
            target = _short(path or f"audit key {key}", 180)
            status = (
                f"Perubahan pada {target or 'jalur yang dipantau'} oleh {actor} "
                f"(success={success}); key={key or '?'}"
            )
        return {"actor": actor, "target": target, "status": status}
    category = str(payload.get("category") or "")
    actor = str(payload.get("entity_id") or "-")
    if category == "correlation":
        lines = [ln[2:] if ln.startswith("- ") else ln for ln in raw.splitlines()]
        evidence = [ln for ln in lines[1:] if ln]
        status = " | ".join(_short(ln, 160) for ln in evidence[:3]) or _short(raw, 220)
        return {
            "actor": actor,
            "target": "multi-stage timeline",
            "status": status,
        }
    if category == "ioc":
        data = _telemetry_json(raw)
        indicator = data.get("indicator") or "?"
        feed = data.get("feed") or "local threat intel"
        original = data.get("event") or {}
        if isinstance(original, dict):
            status = (
                f"IOC {indicator} cocok dengan {feed}; event asal: "
                f"{original.get('title') or 'lihat raw log'} (HTTP/status {original.get('status') or '-'})."
            )
        else:
            status = f"IOC {indicator} cocok dengan {feed}."
        return {"actor": actor, "target": f"IOC {indicator}", "status": status}
    if category in ("runtime", "ids", "vulnerability", "integrity", "shirudo"):
        data = _telemetry_json(raw)
        if category == "runtime":
            actor = str(data.get("user") or data.get("uid") or "?")
            cmd = _short(data.get("cmdline") or data.get("comm") or "-", 180)
            parent = data.get("parent_comm") or "?"
            status = (
                f"Proses {data.get('comm') or '?'} (pid {data.get('pid') or '?'}, ppid {data.get('ppid') or '?'}, "
                f"induk {parent}) dijalankan oleh {actor}: {cmd}"
            )
            return {"actor": actor, "target": str(data.get("comm") or "-"), "status": status}
        if category == "ids":
            actor = str(data.get("src_ip") or data.get("dest_ip") or data.get("dst_ip") or actor)
            target = f"{data.get('dst_ip') or data.get('dest_ip') or '-'}:{data.get('dst_port') or data.get('dest_port') or '-'}/{data.get('proto') or 'tcp'}"
            status = f"{data.get('signature') or data.get('rule') or 'Outbound flow'} (severity {data.get('severity') or 'HIGH'})"
            if data.get("cmdline"):
                status += f"; cmd: {_short(str(data.get('cmdline')), 160)}"
            return {"actor": actor, "target": target, "status": status}
        if category == "vulnerability":
            actor = str(data.get("target") or socket.gethostname())
            target = f"{data.get('package') or data.get('pkg') or '-'} {data.get('installed') or ''}".strip()
            status = (
                f"{data.get('cve') or data.get('id') or 'CVE'} severity {data.get('severity') or '?'}; "
                f"fixed in {data.get('fixed') or '-'}; {data.get('title') or ''}".strip()
            )
            return {"actor": actor, "target": target, "status": _short(status, 240)}
        if category == "integrity":
            actor = str(data.get("path") or data.get("entry") or "-")
            target = f"change={data.get('change') or '?'}"
            status = _short(data.get("summary") or raw, 240)
            return {"actor": actor, "target": target, "status": status}
        if category == "shirudo":
            verdict = str(data.get("verdict") or "-")
            host = str(data.get("host") or socket.gethostname())
            lsm = "attached" if data.get("lsm_attached") else "tidak attached"
            kind = str(data.get("kind") or "event")
            detail = str(data.get("detail") or verdict)
            parts = [f"shirudo status {verdict} di host {host} (LSM {lsm}); event {kind}: {detail}"]
            if data.get("delta"):
                parts.append(f"delta +{data.get('delta')}")
            if data.get("reason"):
                parts.append(f"alasan: {_short(str(data.get('reason') or ''), 140)}")
            return {
                "actor": f"shirudo:{host}",
                "target": f"kernel LSM ({host})",
                "status": _short("; ".join(parts), 260),
            }
    m = AUTH_FAIL_RE.search(raw)
    if m:
        return {
            "actor": m.group(2),
            "target": "SSH login",
            "status": f"Login SSH gagal untuk user {m.group(1)}.",
        }
    m = AUTH_OK_RE.search(raw)
    if m:
        return {
            "actor": m.group(2),
            "target": "SSH login",
            "status": f"Login SSH berhasil untuk user {m.group(1)}; korelasi dengan aktivitas sah.",
        }
    m = INVALID_USER_RE.search(raw)
    if m:
        return {
            "actor": m.group(2),
            "target": "SSH login",
            "status": f"Percobaan user tidak valid {m.group(1)}.",
        }
    m = SUDO_RE.search(raw)
    if m:
        return {
            "actor": m.group(1).strip(),
            "target": "sudo",
            "status": f"Perintah sudo: {_short(m.group(2), 180)}",
        }
    m = UFW_RE.search(raw)
    if m:
        action, iface, src, dst, proto, spt, dpt = m.groups()
        target = f"{dst}:{dpt}" if dpt else dst
        return {
            "actor": src,
            "target": f"{iface or 'host'} → {target}/{proto}",
            "status": f"UFW {action} koneksi dari {src} ke {target}.",
        }
    m = re.search(
        r"\[([A-Za-z0-9_.-]+)\]\s+(Found|Ban|Unban|Restore Ban)\s+([0-9a-fA-F:.]+)", raw
    )
    if m:
        jail, action, ip = m.group(1), m.group(2), m.group(3)
        if action == "Found":
            status = f"fail2ban [{jail}] mendeteksi {ip} (tahap Found; belum tentu sudah di-ban)."
        elif action == "Unban":
            status = f"fail2ban [{jail}] melepas ban {ip}."
        else:
            status = f"fail2ban [{jail}] {action} {ip}."
        return {
            "actor": ip,
            "target": f"fail2ban ({jail})",
            "status": status,
        }
    return {
        "actor": actor,
        "target": _service_label(payload, raw),
        "status": _short(raw, 220),
    }


def _impact(payload: dict, http: dict) -> str:
    syntax = str(payload.get("syntax_evidence") or "")
    prefix = syntax.split(":", 1)[0] if syntax else ""
    if prefix == "audit":
        audit_key = syntax.split(":", 1)[1] if ":" in syntax else ""
        return AUDIT_IMPACT.get(
            audit_key, "Aturan audit host terpicu; verifikasi perubahan sistem dan proses terkait."
        )
    if prefix == "corr":
        rule = syntax.split(":", 1)[1] if ":" in syntax else ""
        return CORR_IMPACT.get(rule, "Beberapa sinyal berurutan membentuk indikasi aktivitas multi-stage.")
    if prefix == "ioc":
        data = _telemetry_json(str(payload.get("raw") or ""))
        event_value = data.get("event")
        event = event_value if isinstance(event_value, dict) else {}
        indicator = str(data.get("indicator") or payload.get("entity_id") or "alamat")
        feed = str(data.get("feed") or "daftar ancaman")
        detail = str(event.get("status") or "")
        result = f"Indikator {indicator} cocok dengan {feed}. Ini berarti alamat/indikator pernah tercatat dalam daftar ancaman; belum membuktikan server berhasil ditembus."
        if detail:
            result += f" Event asal: {_short(detail, 180)}"
        return result
    if prefix in SYNTAX_IMPACT:
        base = SYNTAX_IMPACT[prefix]
        if http:
            status = http["status"]
            if 200 <= status < 300:
                return base + f" Server membalas HTTP {status}; perlu dipastikan apakah data/aksi benar-benar tercapai."
            if status in (401, 403, 404):
                return base + f" Server membalas HTTP {status}; upaya belum menunjukkan keberhasilan."
            if status >= 500:
                return base + f" Server membalas HTTP {status}; ada indikasi error/crash yang perlu diperiksa."
        return base
    category = str(payload.get("category") or "")
    if category == "runtime":
        return "Proses yang tidak biasa dijalankan; bisa shell interaktif, downloader, atau payload tahap lanjut."
    if category == "ids":
        return "Traffic jaringan cocok signature IDS; perlu korelasi dengan koneksi keluar/masuk dan layanan terkait."
    if category == "vulnerability":
        return "Paket/container memakai versi rentan; kelemahan ini bisa dieksploitasi jika layanannya terekspos."
    if category == "integrity":
        return "File yang dipantau berubah di luar jendela perubahan yang diketahui; bisa berarti modifikasi biner/config atau aktivitas penyerang."
    if category == "shirudo":
        data = _telemetry_json(str(payload.get("raw") or ""))
        kind = str(data.get("kind") or "")
        verdict = str(data.get("verdict") or "")
        if kind in ("tamper", "integrity"):
            return "Ada upaya mengubah/memuat upatch atau image shirudo di luar rantai tepercaya; enforcement LSM bisa dimatikan atau kode tak bertanda tangan dimuat."
        if kind == "unavailable":
            return "Sensor shirudo tidak bisa dihubungi atau di-parse, jadi status enforcement LSM di host ini tidak terpantau."
        if verdict == "lsm-off":
            return "LSM eBPF shirudo tidak ter-attach ke kernel; enforcement dan verifikasi upatch mati, jadi perubahan kernel/upatch tidak terkunci di host ini."
        if verdict == "tampered":
            return "Shirudo mendeteksi image/upatch tidak cocok dengan rantai tanda tangan; integritas kernel-level tidak lagi bisa dipercaya."
        return f"Shirudo melaporkan status {verdict or 'unknown'}; enforcement LSM perlu diverifikasi."
    if category == "ioc":
        return "Aktor/domain cocok threat-intel; verifikasi apakah request/koneksi berhasil dan apakah ada data yang keluar."
    if category == "fail2ban":
        return "Aktivitas brute-force terdeteksi dan sudah ditangani fail2ban."
    if category == "firewall":
        return "Ada koneksi masuk yang diblokir firewall; cocokkan dengan layanan yang dipublikasikan."
    if category == "auth":
        return "Aktivitas autentikasi perlu dikonfirmasi apakah berasal dari pengguna/administrator yang sah."
    if category == "kernel":
        return "Aktivitas kernel/level rendah perlu dikorelasikan dengan perubahan sistem atau proses tak dikenal."
    if category == "http":
        return "Request HTTP berisiko tinggi perlu diverifikasi terhadap log aplikasi dan status respons."
    return "Perilaku layanan menyimpang dari baseline dan perlu diverifikasi sebelum dianggap insiden nyata."


def _action(payload: dict, http: dict, actor: str) -> str:
    syntax = str(payload.get("syntax_evidence") or "")
    prefix = syntax.split(":", 1)[0] if syntax else ""
    category = str(payload.get("category") or "")
    if prefix == "audit":
        audit_key = syntax.split(":", 1)[1] if ":" in syntax else ""
        return AUDIT_ACTION.get(
            audit_key, "Review perubahan sistem pada rentang waktu kejadian dan revert bila tidak sah."
        )
    if prefix == "corr":
        rule = syntax.split(":", 1)[1] if ":" in syntax else ""
        return CORR_ACTION.get(rule, "Buka timeline entity, verifikasi kedua tahap, lalu ack/blokir bila terkonfirmasi.")
    if prefix == "ioc":
        return "Korelasikan IOC dengan log layanan, cek apakah request/koneksi berhasil, lalu blokir IP/domain dan scan host."
    if category == "runtime":
        return "Identifikasi induk dan command line proses; hentikan bila tidak sah, ambil hash biner, dan cek persistence setelahnya."
    if category == "ids":
        return "Cek koneksi terkait di log firewall/aplikasi, blokir sumber bila berbahaya, dan validasi signature tidak false positive."
    if category == "vulnerability":
        return "Jadwalkan upgrade paket/image ke versi fixed; batasi eksposur layanan sampai patch terpasang."
    if category == "integrity":
        return "Bandingkan file dengan baseline/paket resmi, pulihkan bila tak sah, dan cari proses yang mengubahnya."
    if category == "shirudo":
        data = _telemetry_json(str(payload.get("raw") or ""))
        kind = str(data.get("kind") or "")
        if kind in ("tamper", "integrity"):
            return "Jalankan `shirudo status --json`, periksa upatches_loaded dan eventlog; pulihkan image tepercaya, revoke cert bila perlu, audit akses root/loader."
        if kind == "unavailable":
            return "Cek `shirudo version` dan service pemantau; pastikan binary/OpenSSL 3.5 utuh lalu jalankan `shirudo status --json` lagi."
        return "Verifikasi `shirudo status --json`; attach LSM pada host target (kernel bpf-next dengan signed-loader ABI) atau cek kenapa LSM lepas, lalu monitor perubahan status."
    if prefix in SYNTAX_ACTION:
        action = SYNTAX_ACTION[prefix]
        if _is_public_ip(actor):
            action = f"Blokir {actor} di UFW/WAF. " + action.split(". ", 1)[-1] if ". " in action else action
        return action
    if category == "fail2ban":
        raw = str(payload.get("raw") or "")
        if re.search(r"\]\s+Ban\s+", raw):
            return f"IP {actor} sudah di-ban fail2ban; verifikasi masa ban dan pola percobaan login."
        return f"Cek apakah {actor} sudah masuk daftar ban; monitor percobaan berikutnya dan blokir manual bila perlu."
    if category == "firewall":
        return "Cocokkan port tujuan dengan layanan yang sengaja dipublikasikan; blokir bila port tidak seharusnya terbuka."
    if _is_public_ip(actor):
        return f"Blokir {actor} bila tidak dikenal, lalu review log layanan terkait 24 jam terakhir."
    return "Review log layanan terkait, korelasi dengan sumber lain, dan eskalasi bila berulang."


def describe_alert(payload: dict) -> dict:
    raw = redact(str(payload.get("raw") or ""), maxlen=1200)
    tier = str(payload.get("tier") or "unknown")
    category = str(payload.get("category") or "service")
    syntax = str(payload.get("syntax_evidence") or "")
    ts = float(payload.get("ts") or time.time())
    http = _parse_http(raw)
    observed = _observed(payload, raw, http)
    title = _title(payload, http)
    severity = _severity(tier, syntax, payload.get("event_score"), payload.get("entity_score"))
    actor = observed.get("actor") or str(payload.get("entity_id") or "-")
    target = observed.get("target") or "-"
    service = _service_label(payload, raw)
    score_text = f"event {payload.get('event_score', '-')} / entity {payload.get('entity_score', '-')}"
    is_audit = syntax.startswith("audit:")
    is_corr = syntax.startswith("corr:") or category == "correlation"
    is_ioc = syntax.startswith("ioc:") or category == "ioc"
    what_parts = [f"{title} terdeteksi pada {service}."]
    if http:
        what_parts.append(
            f"Request {http['method']} {_short(http['target'], 180)} dari {actor} dibalas HTTP {http['status']}."
        )
    else:
        what_parts.append(observed.get("status") or _short(raw, 180))
    if is_corr:
        what_parts.append("Engine korelasi Alderson mencocokkan beberapa event berurutan pada timeline entity yang sama.")
    elif is_audit:
        what_parts.append(
            f"Aturan audit host (auditd) terpicu untuk key {syntax.split(':', 1)[1]}; "
            f"alert dikirim langsung ke tier {tier.upper()}."
        )
    else:
        what_parts.append(f"Model Alderson memberi tier {tier.upper()} dengan skor {score_text}.")
    summary = f"{title} dari {actor} pada {service} — tier {tier.upper()}"
    evidence = []
    if syntax:
        evidence.append(f"syntax={syntax}")
    if http:
        evidence.append(f"http={http['method']} {_short(http['target'], 120)} → {http['status']}")
    if payload.get("event_score") is not None or payload.get("entity_score") is not None:
        evidence.append(f"score={score_text}")
    result = {
        "severity": severity,
        "title": title,
        "service": service,
        "actor": actor,
        "target": target,
        "status": observed.get("status") or "",
        "what": " ".join(what_parts),
        "impact": _impact(payload, http),
        "action": _action(payload, http, actor),
        "evidence": "; ".join(evidence),
        "summary": summary,
        "confidence": "Tinggi" if syntax or tier == "auto_block" else "Sedang",
        "category": category,
        "tier": tier,
        "syntax": syntax,
        "is_audit": is_audit,
        "is_corr": is_corr,
        "is_ioc": is_ioc,
        "event_score": payload.get("event_score"),
        "entity_score": payload.get("entity_score"),
        "source": str(payload.get("source") or ""),
        "surface": str(payload.get("surface") or ""),
        "host": socket.gethostname(),
        "time_wib": _fmt_wib(ts),
        "time_utc": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts)),
        "raw": raw,
    }
    return result
