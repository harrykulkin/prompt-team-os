"""Terminal decision-card detection and passkey-gate URL builder."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlencode

_DECIDE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
_DECIDE_OPT_RE = re.compile(r"^[A-D]$")
DECISION_MARKERS = ("[DECISION REQUIRED]", "[결정 필요]")


def is_decision_message(msg: dict[str, Any] | None) -> bool:
    if not isinstance(msg, dict):
        return False
    if msg.get("is_decision"):
        return True
    txt = str(msg.get("text") or "")
    return any(marker in txt for marker in DECISION_MARKERS)


def build_decide_url(
    base_url: str,
    decision_id: str,
    *,
    opt_id: str | None = None,
    auto: bool = True,
) -> str:
    clean_base = str(base_url or "http://127.0.0.1:8787/gate/decide").split("?", 1)[0]
    did = str(decision_id or "").strip()
    if not _DECIDE_ID_RE.fullmatch(did):
        return clean_base
    params: list[tuple[str, str]] = [("id", did)]
    if opt_id:
        oid = str(opt_id).strip().upper()
        if _DECIDE_OPT_RE.fullmatch(oid):
            params.append(("opt", oid))
    if auto:
        params.append(("auto", "1"))
    return f"{clean_base}?{urlencode(params)}"


def approve_in_terminal(base_url: str, decision_id: str, opt_id: str | None = None) -> dict[str, Any]:
    """Never approve high-risk decisions directly inside terminal; always defer to passkey gate."""
    return {
        "ok": False,
        "blocked": True,
        "reason": "Terminal approval is disabled; confirm via WebAuthn passkey gate.",
        "url": build_decide_url(base_url, decision_id, opt_id=opt_id, auto=True),
    }
