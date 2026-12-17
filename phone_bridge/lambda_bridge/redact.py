"""Generic secret, credential, and PII redaction helpers."""
from __future__ import annotations

import re

_SECRET_RE = re.compile(
    r"(?i)(?:sk-|ghp_|gho_|AKIA|AIza|xox[baprs]-)[A-Za-z0-9_\-.]{8,}"
    r"|\bbearer\s+[A-Za-z0-9_\-.=:+/]{8,}"
    r"|((?:token|password|passwd|secret|api[_-]?key|cookie)\s*[=:]\s*)\S+"
)
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_PHONE_RE = re.compile(r"\b(01[016789])[- ]?(\d{3,4})[- ]?(\d{4})\b")


def redact_text(text: str) -> str:
    s = str(text or "")
    s = _SECRET_RE.sub(lambda m: f"{m.group(1)}[REDACTED]" if m.group(1) else "[REDACTED]", s)
    s = _CARD_RE.sub("[CARD-REDACTED]", s)
    s = _PHONE_RE.sub(lambda m: f"{m.group(1)}-****-{m.group(3)}", s)
    return s


def redact_item(item: dict) -> dict:
    out = {}
    for k, v in item.items():
        if isinstance(v, str):
            out[k] = redact_text(v)
        elif isinstance(v, list):
            out[k] = [redact_text(x) if isinstance(x, str) else x for x in v]
        else:
            out[k] = v
    return out
