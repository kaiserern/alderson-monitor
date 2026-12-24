"""Password hashing, signed session cookies, and CSRF helpers for Alderson."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from urllib.parse import quote, unquote

PBKDF2_ITERATIONS = 390000


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode((text + "=" * (-len(text) % 4)).encode("ascii"))


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", str(password).encode("utf-8"), salt, int(iterations))
    return f"pbkdf2_sha256${int(iterations)}${_b64e(salt)}${_b64e(digest)}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, iterations, salt_b64, digest_b64 = str(encoded or "").split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        salt = _b64d(salt_b64)
        expected = _b64d(digest_b64)
        actual = hashlib.pbkdf2_hmac(
            "sha256", str(password).encode("utf-8"), salt, int(iterations)
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def load_auth(path: str) -> dict:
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


def sign_session(secret: str, username: str, ttl_sec: int = 43200) -> str:
    now = int(time.time())
    payload = {
        "u": str(username),
        "iat": now,
        "exp": now + max(60, int(ttl_sec)),
        "c": secrets.token_urlsafe(24),
    }
    raw = _b64e(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _b64e(hmac.new(str(secret).encode("utf-8"), raw.encode("ascii"), hashlib.sha256).digest())
    return f"{raw}.{sig}"


def verify_session(secret: str, cookie: str, revoked_before: float = 0.0) -> dict | None:
    try:
        raw, sig = str(cookie or "").split(".", 1)
        expected = _b64e(
            hmac.new(str(secret).encode("utf-8"), raw.encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(sig, expected):
            return None
        payload = json.loads(_b64d(raw).decode("utf-8"))
        now = time.time()
        if float(payload.get("exp") or 0) <= now:
            return None
        if float(payload.get("iat") or 0) < float(revoked_before or 0):
            return None
        if not payload.get("u") or not payload.get("c"):
            return None
        return payload
    except Exception:
        return None


def parse_cookies(header: str | None) -> dict:
    result: dict[str, str] = {}
    for part in str(header or "").split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            result[key.strip()] = unquote(value.strip())
    return result


def make_cookie(name: str, value: str, max_age: int, secure: bool = True) -> str:
    bits = [
        f"{name}={quote(value)}",
        "Path=/",
        "HttpOnly",
        f"Max-Age={int(max_age)}",
        "SameSite=Strict",
    ]
    if secure:
        bits.append("Secure")
    return "; ".join(bits)


def clear_cookie(name: str, secure: bool = True) -> str:
    bits = [f"{name}=", "Path=/", "HttpOnly", "Max-Age=0", "SameSite=Strict"]
    if secure:
        bits.append("Secure")
    return "; ".join(bits)
