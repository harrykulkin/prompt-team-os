"""Generalized 3-stage assistant backup escalation (BotA 4m -> BotB 4m -> LocalFallback)."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
from typing import Any, Callable

from phone_bridge.lambda_bridge.redact import redact_text

STAGE1_TIMEOUT_SEC = 240  # BotA -> BotB after 4 minutes
STAGE2_TIMEOUT_SEC = 240  # BotB -> LocalFallback after additional 4 minutes (8m total, 10m SLA)


def _clip(text: Any, limit: int) -> str:
    one = " ".join(str(text or "").split()).strip()
    if limit > 0 and len(one) > limit:
        return one[: max(1, limit - 1)].rstrip() + "…"
    return one


def _state_file(workspace: str | Path) -> Path:
    return Path(workspace) / "state" / "life_escalations.json"


def _load_records(workspace: str | Path) -> list[dict[str, Any]]:
    path = _state_file(workspace)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []


def _save_records(workspace: str | Path, records: list[dict[str, Any]]) -> Path:
    path = _state_file(workspace)
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    if path.is_symlink():
        raise ValueError(f"Refusing symlink escalation state target: {path}")
    open_recs = [r for r in records if r.get("status") == "open"]
    closed_recs = [r for r in records if r.get("status") != "open"][-100:]
    payload = open_recs + closed_recs

    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    return path


def enqueue_request(workspace: str | Path, req_id: str, text: str, *, now: float | None = None) -> dict[str, Any] | None:
    """Register an interactive assistant request (skipping automated brief-* items)."""
    rid = str(req_id or "").strip()
    if not rid or rid.startswith("brief-"):
        return None
    now_ts = float(time.time() if now is None else now)
    safe_text = redact_text(str(text or "").strip())[:1900]
    rec = {
        "id": rid,
        "summary": _clip(safe_text, 200),
        "text": safe_text,
        "stage": "BotA",
        "status": "open",
        "enqueued_at": now_ts,
        "bot_b_enqueued_at": None,
        "fallback_at": None,
        "closed_at": None,
        "resolved_by": None,
        "resolved_reply_id": None,
    }
    records = [r for r in _load_records(workspace) if r.get("id") != rid] + [rec]
    _save_records(workspace, records)
    return rec


def record_reply(
    workspace: str | Path,
    sender: str,
    *,
    reply_id: str | None = None,
    ts: float | None = None,
    now: float | None = None,
) -> int:
    """Close matching open escalation items when BotA or BotB replies."""
    who = str(sender or "").strip()
    if who not in ("BotA", "BotB"):
        return 0
    now_ts = float(time.time() if now is None else now)
    ev_ts = float(now_ts if ts is None else ts)
    records = _load_records(workspace)
    closed = 0
    for rec in records:
        if rec.get("status") != "open" or rec.get("stage") not in ("BotA", "BotB"):
            continue
        if ev_ts < float(rec.get("enqueued_at") or 0.0) - 30.0:
            continue
        rec["status"] = "done"
        rec["closed_at"] = now_ts
        rec["resolved_by"] = who
        rec["resolved_reply_id"] = reply_id
        closed += 1
    if closed:
        _save_records(workspace, records)
    return closed


def process_escalations(
    workspace: str | Path,
    *,
    enqueue_bot_b: Callable[[str, str], bool],
    notify_front: Callable[[str, str], bool],
    assign_local_fallback: Callable[[str, str], bool],
    now: float | None = None,
) -> dict[str, int]:
    """Advance stale requests: BotA (4m) -> BotB (4m) -> LocalFallback (8m total)."""
    now_ts = float(time.time() if now is None else now)
    records = _load_records(workspace)
    if not records:
        return {"bot_b": 0, "local_fallback": 0}

    bot_b_count = 0
    fallback_count = 0
    changed = False

    for rec in records:
        if rec.get("status") != "open":
            continue
        rid = str(rec.get("id") or "")
        if not rid or rid.startswith("brief-"):
            continue
        body = redact_text(str(rec.get("text") or rec.get("summary") or "")).strip()
        summary = _clip(rec.get("summary") or body, 200)
        stage = rec.get("stage")
        enqueued_at = float(rec.get("enqueued_at") or now_ts)

        if stage == "BotA" and (now_ts - enqueued_at) >= STAGE1_TIMEOUT_SEC:
            msg = f"[Backup Stage 1 · {rid} · BotA 4m timeout]\n{body}"
            if enqueue_bot_b(rid, msg):
                rec["stage"] = "BotB"
                rec["bot_b_enqueued_at"] = now_ts
                changed = True
                bot_b_count += 1
                notify_front(f"escalation-b-{rid}", f"[Backup 1/2] {rid} timed out on BotA (4m) -> escalated to BotB: {summary}")
        elif stage == "BotB" and (now_ts - float(rec.get("bot_b_enqueued_at") or enqueued_at)) >= STAGE2_TIMEOUT_SEC:
            msg = f"[Backup Stage 2 · {rid} · BotA+BotB 8m timeout -> LocalFallback]\n{body}"
            if assign_local_fallback(rid, msg):
                rec["stage"] = "LocalFallback"
                rec["status"] = "done"
                rec["fallback_at"] = now_ts
                rec["closed_at"] = now_ts
                rec["resolved_by"] = "LocalFallback"
                changed = True
                fallback_count += 1
                notify_front(
                    f"escalation-local-{rid}",
                    f"[Backup 2/2] {rid} timed out on BotA+BotB (8m) -> assigned to LocalFallback: {summary}",
                )

    if changed:
        _save_records(workspace, records)
    return {"bot_b": bot_b_count, "local_fallback": fallback_count}
