"""0600 atomic JSON stores with SHA-256 content-digest verification for /m gate."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
from typing import Any

_VALID_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _validate_id(value: str) -> str:
    s = str(value or "").strip()
    if not _VALID_ID_RE.fullmatch(s):
        raise ValueError(f"Invalid identifier: {value!r}")
    return s


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def compute_digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _write_json_atomic(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    if path.is_symlink():
        raise ValueError(f"Refusing symlink state target: {path}")
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, ensure_ascii=False, indent=2)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)
    os.chmod(path, 0o600)


class DecisionStore:
    def __init__(self, state_dir: str | Path) -> None:
        self.path = Path(state_dir) / "decisions.json"

    def _load(self) -> dict[str, Any]:
        data = _read_json(self.path, {"items": []})
        return data if isinstance(data, dict) and isinstance(data.get("items"), list) else {"items": []}

    def create(self, decision_id: str, title: str, options: list[str], *, created_by: str = "assistant") -> dict[str, Any]:
        did = _validate_id(decision_id)
        digest = compute_digest({"id": did, "title": title, "options": list(options)})
        item = {
            "id": did,
            "title": str(title),
            "options": list(options),
            "content_hash": digest,
            "created_by": str(created_by),
            "created_at": _utc_now(),
            "status": "pending",
            "chosen": None,
            "approved_at": None,
        }
        data = self._load()
        data["items"] = [x for x in data["items"] if x.get("id") != item["id"]] + [item]
        _write_json_atomic(self.path, data)
        return item

    def list_pending(self) -> list[dict[str, Any]]:
        return [x for x in self._load()["items"] if x.get("status") == "pending"]

    def approve(self, decision_id: str, option: str, content_hash: str) -> dict[str, Any]:
        did = _validate_id(decision_id)
        data = self._load()
        for item in data["items"]:
            if item.get("id") == did:
                if item.get("status") != "pending":
                    raise ValueError("Decision is not pending")
                if not hmac.compare_digest(str(item.get("content_hash") or ""), str(content_hash or "")):
                    raise ValueError("Content hash mismatch")
                if option not in (item.get("options") or []):
                    raise ValueError("Invalid option")
                item["status"] = "approved"
                item["chosen"] = option
                item["approved_at"] = _utc_now()
                _write_json_atomic(self.path, data)
                return item
        raise KeyError(did)


class ExecQueueStore:
    def __init__(self, state_dir: str | Path) -> None:
        self.path = Path(state_dir) / "exec_queue.json"

    def _load(self) -> dict[str, Any]:
        data = _read_json(self.path, {"items": []})
        return data if isinstance(data, dict) and isinstance(data.get("items"), list) else {"items": []}

    def submit(self, exec_id: str, action: str, target: str, summary: str) -> dict[str, Any]:
        eid = _validate_id(exec_id)
        digest = compute_digest({"id": eid, "action": action, "target": target, "summary": summary})
        item = {
            "id": eid,
            "action": str(action),
            "target": str(target),
            "summary": str(summary),
            "digest": digest,
            "status": "pending",
            "created_at": _utc_now(),
            "confirmed_at": None,
        }
        data = self._load()
        data["items"] = [x for x in data["items"] if x.get("id") != item["id"]] + [item]
        _write_json_atomic(self.path, data)
        return item

    def list_pending(self) -> list[dict[str, Any]]:
        return [x for x in self._load()["items"] if x.get("status") == "pending"]

    def confirm(self, exec_id: str, digest: str) -> dict[str, Any]:
        eid = _validate_id(exec_id)
        data = self._load()
        for item in data["items"]:
            if item.get("id") == eid:
                if item.get("status") != "pending":
                    raise ValueError("Exec request is not pending")
                if not hmac.compare_digest(str(item.get("digest") or ""), str(digest or "")):
                    raise ValueError("Digest mismatch")
                item["status"] = "confirmed"
                item["confirmed_at"] = _utc_now()
                _write_json_atomic(self.path, data)
                return item
        raise KeyError(eid)
