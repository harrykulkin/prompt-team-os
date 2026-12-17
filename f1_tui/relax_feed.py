"""Public RSS/Atom relax feed + sanitized social inbox reader with 0600 persistence."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import email.utils
import hashlib
import html
import ipaddress
import json
import os
from pathlib import Path
import re
import time
from typing import Any
from urllib.parse import urlsplit
import urllib.request
import xml.etree.ElementTree as ET

UTC = timezone.utc

DEFAULT_POLL_INTERVAL_SEC = 1800
CACHE_CAP = 30
MAX_FEED_BYTES = 512_000

FORBIDDEN_HOSTS: tuple[str, ...] = (
    "threads.net",
    "threads.com",
    "instagram.com",
    "x.com",
    "twitter.com",
    "theqoo.net",
    "dcinside.com",
    "fmkorea.com",
)
_BLOCKED_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0", "169.254.169.254"})
SOCIAL_SKIP_RE = re.compile(
    r"\bOTP\b|verification\s*code|security\s*code|login\s*code|2fa|인증\s*(?:번호|코드)|"
    r"보안\s*코드|로그인\s*(?:코드|승인|시도)|2단계\s*인증|비밀번호\s*(?:재설정|변경|찾기)",
    re.I,
)
NAV_NOISE_RE = re.compile(
    r"\bturn\s+(?:left|right)\b|\bnavigating\b|route\s+guidance|minutes\s+away|\beta\b|"
    r"길\s*안내|내비게이션|경로\s*안내|이동\s*중|도착\s*예정",
    re.I,
)


def _clip(text: Any, limit: int) -> str:
    one = " ".join(html.unescape(str(text or "")).split()).strip()
    if limit > 0 and len(one) > limit:
        return one[: max(1, limit - 1)].rstrip() + "…"
    return one


def _parse_iso_epoch(ts_raw: Any) -> float | None:
    s = str(ts_raw or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.timestamp()
    except ValueError:
        return None


def _is_forbidden_ip_or_host(host: str) -> bool:
    clean = host.strip().lower().rstrip(".")
    if not clean or clean in _BLOCKED_LOCAL_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(clean.strip("[]"))
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        cgnat = ipaddress.IPv4Network((0x64400000, 10))  # RFC 6598 CGNAT /10
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
            or (isinstance(ip, ipaddress.IPv4Address) and ip in cgnat)
        ):
            return True
    except ValueError:
        pass
    for bad in FORBIDDEN_HOSTS:
        if clean == bad or clean.endswith("." + bad):
            return True
    return False


def is_allowed_feed_url(url: Any) -> bool:
    """Allow public http/https URLs while blocking credentials, private/CGNAT IPs, and forbidden hosts."""
    raw = str(url or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return False
    try:
        parts = urlsplit(raw)
    except ValueError:
        return False
    if parts.scheme.lower() not in ("http", "https"):
        return False
    if parts.username or parts.password:
        return False
    host = (parts.hostname or "").strip().lower().rstrip(".")
    return not _is_forbidden_ip_or_host(host)


def state_path(workspace: str | Path) -> Path:
    return Path(workspace) / "state" / "relax_feed.json"


def _default_state() -> dict[str, Any]:
    return {
        "items": [],
        "fetched_at": 0.0,
        "enabled_relax": True,
        "enabled_social": True,
        "updated_at": "",
    }


def load_state(workspace: str | Path | None) -> dict[str, Any]:
    base = _default_state()
    if not workspace:
        return base
    try:
        data = json.loads(state_path(workspace).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return base
    if not isinstance(data, dict):
        return base
    items = [x for x in (data.get("items") or []) if isinstance(x, dict) and x.get("title")]
    return {
        "items": items[:CACHE_CAP],
        "fetched_at": float(data.get("fetched_at") or 0.0),
        "enabled_relax": bool(data.get("enabled_relax", True)),
        "enabled_social": bool(data.get("enabled_social", True)),
        "updated_at": str(data.get("updated_at") or ""),
    }


def save_state(workspace: str | Path, state: dict[str, Any]) -> Path:
    path = state_path(workspace)
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    if path.is_symlink():
        raise ValueError(f"Refusing symlink state target: {path}")
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh, ensure_ascii=False, indent=2)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    return path


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower() if "}" in tag else tag.lower()


def _child_text(elem: ET.Element, *names: str) -> str:
    want = {n.lower() for n in names}
    for ch in elem:
        if _local_tag(ch.tag) in want:
            txt = "".join(ch.itertext()).strip()
            if txt:
                return txt
    return ""


def _atom_link(elem: ET.Element) -> str:
    for ch in elem:
        if _local_tag(ch.tag) == "link":
            href = str(ch.attrib.get("href") or "").strip()
            if href:
                return href
            txt = "".join(ch.itertext()).strip()
            if txt:
                return txt
    return ""


def _parse_feed_date(raw_date: str, fallback_iso: str) -> str:
    s = str(raw_date or "").strip()
    if not s:
        return fallback_iso
    epoch = _parse_iso_epoch(s)
    if epoch is not None:
        return datetime.fromtimestamp(epoch, UTC).isoformat(timespec="seconds")
    try:
        dt = email.utils.parsedate_to_datetime(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC).isoformat(timespec="seconds")
    except (TypeError, ValueError, IndexError):
        return fallback_iso


def parse_rss_xml(
    xml_text: str,
    *,
    source_name: str = "RSS",
    now_iso: str | None = None,
    limit: int = 10,
) -> list[dict[str, str]]:
    raw = str(xml_text or "").strip()
    if not raw or limit <= 0:
        return []
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return []
    fallback_iso = now_iso or datetime.now(UTC).isoformat(timespec="seconds")
    out: list[dict[str, str]] = []
    for node in root.iter():
        tag = _local_tag(node.tag)
        if tag not in ("item", "entry"):
            continue
        title = _clip(_child_text(node, "title"), 120)
        if not title:
            continue
        link = _atom_link(node) if tag == "entry" else _child_text(node, "link")
        link = link.strip()
        if link and urlsplit(link).scheme.lower() not in ("http", "https"):
            link = ""
        pub = _child_text(node, "pubdate", "published", "updated", "date")
        ts = _parse_feed_date(pub, fallback_iso)
        item_id = hashlib.sha1(f"{source_name}|{link}|{title}".encode("utf-8")).hexdigest()[:12]
        out.append({"id": item_id, "source": source_name, "title": title, "link": link, "ts": ts})
        if len(out) >= limit:
            break
    return out


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not is_allowed_feed_url(newurl):
            raise ValueError(f"Blocked redirect target: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_feed_xml(url: str, *, timeout: float = 8.0) -> str:
    if not is_allowed_feed_url(url):
        raise ValueError(f"Blocked feed URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "agent-starter-tui/1.0"})
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    with opener.open(req, timeout=timeout) as resp:
        return resp.read(MAX_FEED_BYTES + 1)[:MAX_FEED_BYTES].decode("utf-8", errors="replace")


def poll_feeds(
    workspace: str | Path,
    *,
    feeds: list[dict[str, str]] | tuple[dict[str, str], ...],
    force: bool = False,
    fetcher=None,
    now_ts: float | None = None,
    min_interval: float = DEFAULT_POLL_INTERVAL_SEC,
) -> dict[str, Any]:
    st = load_state(workspace)
    now = float(time.time() if now_ts is None else now_ts)
    if not force and st["fetched_at"] > 0 and (now - st["fetched_at"]) < min_interval:
        return {"ok": True, "skipped": True, "added": 0, "state": st}
    fetch_fn = fetcher or fetch_feed_xml
    now_iso = datetime.fromtimestamp(now, UTC).isoformat(timespec="seconds")
    fresh: list[dict[str, str]] = []
    any_ok = False
    for feed in feeds:
        url = str(feed.get("url") or "").strip()
        if not is_allowed_feed_url(url):
            continue
        try:
            xml_text = fetch_fn(url)
            fresh.extend(parse_rss_xml(xml_text, source_name=str(feed.get("name") or "RSS"), now_iso=now_iso))
            any_ok = True
        except Exception:
            continue
    if not any_ok:
        return {"ok": False, "skipped": False, "added": 0, "state": st}
    by_id = {str(x.get("id")): x for x in st["items"] if x.get("id")}
    added = sum(1 for item in fresh if item["id"] not in by_id)
    for item in fresh:
        by_id[item["id"]] = item
    st["items"] = sorted(by_id.values(), key=lambda x: (_parse_iso_epoch(x.get("ts")) or 0.0, str(x.get("id"))))[-CACHE_CAP:]
    st["fetched_at"] = now
    st["updated_at"] = now_iso
    save_state(workspace, st)
    return {"ok": True, "skipped": False, "added": added, "state": st}


def load_relax_feed_items(
    workspace: str | Path | None,
    *,
    limit: int = 3,
    max_age_hours: float = 24.0,
    now_ts: float | None = None,
) -> list[dict[str, Any]]:
    if not workspace or limit <= 0:
        return []
    st = load_state(workspace)
    now = float(time.time() if now_ts is None else now_ts)
    cutoff = now - max(0.0, max_age_hours) * 3600.0
    out: list[tuple[float, dict[str, Any]]] = []
    for it in st["items"]:
        epoch = _parse_iso_epoch(it.get("ts"))
        if max_age_hours > 0 and epoch is not None and epoch < cutoff:
            continue
        link = str(it.get("link") or "").strip()
        if link and not is_allowed_feed_url(link):
            link = ""
        title = _clip(it.get("title"), 120)
        src = str(it.get("source") or "RSS")
        out.append((
            epoch or 0.0,
            {
                "id": f"relax:{it['id']}",
                "_source": "relax",
                "by": src,
                "ts": str(it.get("ts") or ""),
                "text": f"{title}\n{link}" if link else title,
            },
        ))
    out.sort(key=lambda pair: pair[0])
    return [pair[1] for pair in out[-limit:]]


def load_social_feed_items(
    workspace: str | Path | None,
    *,
    limit: int = 4,
    max_age_hours: float = 24.0,
    now_ts: float | None = None,
) -> list[dict[str, Any]]:
    if not workspace or limit <= 0:
        return []
    path = Path(workspace) / "state" / "social_inbox.json"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    items = raw.get("items") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return []
    now = float(time.time() if now_ts is None else now_ts)
    cutoff = now - max(0.0, max_age_hours) * 3600.0
    out: list[tuple[float, dict[str, Any]]] = []
    for x in items:
        if not isinstance(x, dict):
            continue
        title = _clip(x.get("title"), 100)
        body = _clip(x.get("text"), 100)
        combined = f"{title}\n{body}"
        if not (title or body) or SOCIAL_SKIP_RE.search(combined) or NAV_NOISE_RE.search(combined):
            continue
        epoch = _parse_iso_epoch(x.get("at"))
        if max_age_hours > 0 and (epoch is None or epoch < cutoff):
            continue
        plat = str(x.get("platform") or "social").strip()
        sid = str(x.get("id") or hashlib.sha1(f"{plat}|{title}|{body}".encode()).hexdigest()[:10])
        detail = f"{title} — {body}" if (title and body) else (body or title)
        out.append((
            epoch or 0.0,
            {
                "id": f"social:{sid}",
                "_source": "social",
                "by": plat,
                "ts": str(x.get("at") or ""),
                "text": _clip(f"[{plat}] {detail}", 190),
            },
        ))
    out.sort(key=lambda pair: pair[0])
    return [pair[1] for pair in out[-limit:]]
