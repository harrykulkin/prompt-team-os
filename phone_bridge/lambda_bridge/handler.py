"""Generic AWS Lambda notification receive & monthly Markdown flush handler (stdlib only)."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
from typing import Any

from phone_bridge.lambda_bridge.redact import redact_item, redact_text

UTC = timezone.utc
SKIP_CODE_RE = re.compile(
    r"\bOTP\b|verification\s*code|security\s*code|login\s*code|2fa|인증\s*(?:번호|코드)|"
    r"보안\s*코드|로그인\s*(?:코드|승인)|2단계\s*인증|비밀번호\s*(?:재설정|변경)",
    re.I,
)
NAV_NOISE_RE = re.compile(
    r"\bturn\s+(?:left|right)\b|\bnavigating\b|route\s+guidance|minutes\s+away|\beta\b|"
    r"길\s*안내|내비게이션|경로\s*안내|이동\s*중|도착\s*예정",
    re.I,
)
RESERVATION_ALLOW_RE = re.compile(
    r"reservation|booking|confirmed|cancelled|canceled|reminder|appointment|"
    r"예약|방문|일정|확정|취소|리마인드",
    re.I,
)
RESERVATION_CHANNELS = frozenset({"maps", "booking", "reservations"})


_VALID_CHANNEL_RE = re.compile(r"^[a-z0-9_-]{1,32}$")


def _validate_channel(ch: str) -> str:
    clean = str(ch or "").strip().lower()
    if not _VALID_CHANNEL_RE.fullmatch(clean):
        raise ValueError(f"Unsafe channel name: {ch!r}")
    return clean


def parse_allowlist(env: dict[str, str] | None = None) -> dict[str, str]:
    """Parse `CHANNEL_MAP` (`channel=pkg,...`) or `ALLOWED_PACKAGES` (`pkg,...`) from env."""
    cfg = env if env is not None else os.environ
    cmap = str(cfg.get("CHANNEL_MAP") or "").strip()
    out: dict[str, str] = {}
    if cmap:
        for pair in cmap.split(","):
            if "=" in pair:
                ch, pkg = pair.split("=", 1)
                if ch.strip() and pkg.strip():
                    out[pkg.strip()] = _validate_channel(ch)
        return out
    for pkg in str(cfg.get("ALLOWED_PACKAGES") or "").split(","):
        p = pkg.strip()
        if p:
            out[p] = "social"
    return out


def verify_shared_key(provided: str | None, expected: str | None) -> bool:
    if not provided or not expected:
        return False
    return hmac.compare_digest(str(provided), str(expected))


def clean_record(item: dict[str, Any], allowlist: dict[str, str], now_ms: int) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    if item.get("ongoing") is True:
        return None
    pkg = str(item.get("pkg") or "").strip()
    channel = allowlist.get(pkg)
    if not channel:
        return None
    post = item.get("post_time")
    if isinstance(post, bool) or not isinstance(post, int) or post <= 0 or post > now_ms + 86_400_000:
        return None
    redacted = redact_item(item)
    title = " ".join(str(redacted.get("title") or "").split())[:300]
    text = " ".join(str(redacted.get("text") or "").split())[:2000]
    combined = f"{title}\n{text}"
    if not (title or text) or SKIP_CODE_RE.search(combined) or NAV_NOISE_RE.search(combined):
        return None
    if channel in RESERVATION_CHANNELS and not RESERVATION_ALLOW_RE.search(combined):
        return None
    return {
        "type": channel,
        "pkg": pkg,
        "post_time": post,
        "title": title,
        "text": text,
    }


def format_markdown_line(rec: dict[str, Any]) -> tuple[str, str, str]:
    """Return `(month_key, sha8, line)` with HTML comment marker for idempotent flush."""
    channel = str(rec["type"])
    dt = datetime.fromtimestamp(int(rec["post_time"]) / 1000.0, tz=UTC)
    month = dt.strftime("%Y-%m")
    title = redact_text(rec.get("title") or "(no title)").replace("<!--", "< !--").replace("-->", "-- >")
    body = redact_text(rec.get("text") or "-").replace("<!--", "< !--").replace("-->", "-- >")
    ident_raw = f"{dt:%Y-%m-%d}\x1f{channel}\x1f{title}\x1f{body}".encode("utf-8")
    sha8 = hashlib.sha1(ident_raw).hexdigest()[:8]
    line = f"- {dt:%Y-%m-%d %H:%M} {title} | {body} <!-- {channel}:{sha8} -->"
    return month, sha8, line


def handle_receive(event: dict[str, Any], *, s3_client: Any, env: dict[str, str] | None = None, now_ms: int | None = None) -> dict[str, Any]:
    cfg = env if env is not None else os.environ
    headers = {str(k).lower(): v for k, v in (event.get("headers") or {}).items()}
    if not verify_shared_key(headers.get("x-bridge-key"), cfg.get("BRIDGE_SHARED_KEY")):
        return {"statusCode": 403, "body": json.dumps({"ok": False, "error": "forbidden"})}
    allowlist = parse_allowlist(cfg)
    try:
        payload = json.loads(event.get("body") or "{}")
    except ValueError:
        return {"statusCode": 400, "body": json.dumps({"ok": False, "error": "invalid_json"})}
    items = payload if isinstance(payload, list) else payload.get("items") or [payload]
    ts_ms = int(now_ms if now_ms is not None else datetime.now(UTC).timestamp() * 1000)
    stored = skipped = 0
    bucket = str(cfg.get("S3_BUCKET") or "starter-bucket")
    for idx, raw_item in enumerate(items):
        rec = clean_record(raw_item, allowlist, ts_ms)
        if rec is None:
            skipped += 1
            continue
        body = json.dumps(rec, ensure_ascii=False, sort_keys=True).encode("utf-8")
        key = f"incoming/{ts_ms:013d}-{idx:03d}-{hashlib.sha1(body).hexdigest()[:8]}.json"
        s3_client.put_object(Bucket=bucket, Key=key, Body=body, ContentType="application/json")
        stored += 1
    return {"statusCode": 200, "body": json.dumps({"ok": True, "stored": stored, "skipped": skipped})}


def merge_monthly_markdown(existing_text: str | None, channel: str, month: str, records: list[dict[str, Any]]) -> str:
    safe_ch = _validate_channel(channel)
    if not re.fullmatch(r"\d{4}-\d{2}", str(month or "")):
        raise ValueError(f"Invalid month key: {month!r}")
    header = f"# {safe_ch} notifications {month}\n\nPushed phone notifications (redacted; OTP skipped).\n\n"
    text = existing_text if existing_text is not None else header
    new_lines: list[str] = []
    for rec in records:
        rec_month, sha8, line = format_markdown_line(rec)
        if rec_month != month:
            continue
        marker = f"<!-- {channel}:{sha8} -->"
        if marker in text or any(marker in ln for ln in new_lines):
            continue
        new_lines.append(line)
    if not new_lines:
        return text
    if text and not text.endswith("\n"):
        text += "\n"
    return text + "\n".join(new_lines) + "\n"
