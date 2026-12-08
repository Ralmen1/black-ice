from __future__ import annotations

import hashlib
import re

from app.db import today_ekb


_RE_BEARER = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9\-._~+/]+=*")
_RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_RE_OPENROUTER = re.compile(r"\bsk-or-v1-[A-Za-z0-9]{16,}\b")
_RE_API_SK = re.compile(r"\b(?:sk|rk|pk|AIza)[A-Za-z0-9_\-]{16,}\b")
_RE_TG_BOT = re.compile(r"\b\d{7,12}:[A-Za-z0-9_-]{30,}\b")
_RE_PRIV_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")
_RE_KV_SECRET = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|DSN)[A-Z0-9_]*)\s*([:=])\s*([^\s\"']+)"
)
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_RE_SUB_PATH = re.compile(r"(/sub/)([A-Za-z0-9_\-]{6,})")
_RE_SUB_KV = re.compile(r"(?i)\b(sub_?id|subId)\s*([:=])\s*([A-Za-z0-9_\-]{6,})")
_RE_CARD = re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b")


def _pseudo(tag: str, value: str) -> str:
    salt = today_ekb()
    digest = hashlib.sha256(f"{salt}:{tag}:{value}".encode("utf-8")).hexdigest()[:4]
    return f"[{tag}#{digest}]"


def redact_text(text: str) -> str:
    """Mask secrets and PII for L1, L2, and Overseer while preserving stable pseudonyms for correlation."""
    if not text:
        return text

    out = _RE_PRIV_KEY.sub("[PRIVATE_KEY_REDACTED]", text)
    out = _RE_OPENROUTER.sub("[SECRET_OPENROUTER]", out)
    out = _RE_TG_BOT.sub("[SECRET_TG_BOT]", out)
    out = _RE_JWT.sub("[SECRET_JWT]", out)
    out = _RE_BEARER.sub(r"\1[SECRET_BEARER]", out)
    out = _RE_API_SK.sub("[SECRET_API_KEY]", out)
    out = _RE_KV_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}[SECRET_VALUE]", out)
    out = _RE_SUB_PATH.sub(lambda m: f"{m.group(1)}{_pseudo('SUB', m.group(2))}", out)
    out = _RE_SUB_KV.sub(lambda m: f"{m.group(1)}{m.group(2)}{_pseudo('SUB', m.group(3))}", out)
    out = _RE_EMAIL.sub(lambda m: _pseudo("EMAIL", m.group(0).lower()), out)
    out = _RE_CARD.sub("[CARD_REDACTED]", out)
    return out
