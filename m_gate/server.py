"""Minimal HTTP server for passkey-gated decisions and queued action confirmations."""
from __future__ import annotations

import html
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from typing import Any
from urllib.parse import urlsplit

from m_gate.auth import PasskeyGateAuth, Refused
from m_gate.page import PAGE_JS, render_page
from m_gate.store import DecisionStore, ExecQueueStore


_STORE_LOCK = threading.Lock()  # both listeners share the JSON stores


def create_server(
    host: str,
    port: int,
    *,
    decision_store: DecisionStore,
    exec_store: ExecQueueStore,
    auth: PasskeyGateAuth,
    channel: str = "passkey-net",
    lock: threading.Lock | None = None,
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer bound with explicit trust channel (`passkey-net` vs `local-bot`)."""
    write_lock = lock or _STORE_LOCK

    class GateHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Do not log tokens or decision text to stderr

        def _send_security_headers(self) -> None:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; "
                "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")

        def _send_json(self, code: int, body: Any) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, code: int, body: str) -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> dict[str, Any]:
            n = int(self.headers.get("Content-Length") or "0")
            if n <= 0 or n > 65_536:
                return {}
            try:
                data = json.loads(self.rfile.read(n).decode("utf-8"))
                return data if isinstance(data, dict) else {}
            except (ValueError, UnicodeDecodeError):
                return {}

        def _host_ok(self) -> bool:
            # Refuse foreign Host names (DNS rebinding) on the human channel.
            name = urlsplit("//" + (self.headers.get("Host") or "")).hostname
            return channel != "passkey-net" or name in (auth.rp_id, "localhost", "127.0.0.1")

        def _send_js(self) -> None:
            raw = PAGE_JS.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if not self._host_ok():
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "bad_host"})
                return
            if path == "/health":
                self._send_json(HTTPStatus.OK, {"ok": True, "channel": channel})
            elif path in ("/", "/gate/decide", "/decide"):
                self._send_html(HTTPStatus.OK, render_page(decision_store.list_pending(), exec_store.list_pending()))
            elif path == "/gate.js":
                self._send_js()
            elif path == "/api/decisions":
                self._send_json(HTTPStatus.OK, {"decisions": decision_store.list_pending()})
            elif path == "/api/exec":
                self._send_json(HTTPStatus.OK, {"items": exec_store.list_pending()})
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})

        def _pending(self, kind: str, item_id: str, digest: str) -> dict[str, Any]:
            store, key = (decision_store, "content_hash") if kind == "decision" else (exec_store, "digest")
            for item in store.list_pending():
                if item.get("id") == item_id and item.get(key) == digest:
                    return item
            raise Refused("item_not_pending_or_changed")

        def do_POST(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            body = self._read_json_body()
            if path == "/api/exec/request":
                try:
                    action = str(body.get("action") or "").strip()
                    if not action:
                        raise ValueError("missing_fields")
                    with write_lock:
                        item = exec_store.submit(str(body.get("id") or ""), action,
                                                 str(body.get("target") or ""), str(body.get("summary") or ""))
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                    return
                self._send_json(HTTPStatus.CREATED, {"ok": True, "item": item})
                return

            routes = ("/api/passkey/register/options", "/api/passkey/register", "/api/approve/options", "/api/approve")
            if path not in routes:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})
                return
            # Only the human listener may register or approve. The browser Origin must match.
            if channel != "passkey-net" or not self._host_ok() or self.headers.get("Origin") != auth.origin:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "forbidden"})
                return
            try:
                if path == "/api/passkey/register/options":
                    result = {"options": auth.registration_options(str(body.get("code") or ""))}
                elif path == "/api/passkey/register":
                    auth.register(str(body.get("code") or ""), body.get("credential") or {})
                    result = {}
                elif path == "/api/approve/options":
                    kind, item_id, digest = (str(body.get(k) or "") for k in ("kind", "id", "digest"))
                    if kind not in ("decision", "exec"):
                        raise Refused("bad_kind")
                    option = str(body.get("option") or "")
                    item = self._pending(kind, item_id, digest)
                    if kind == "decision" and option not in item["options"]:
                        raise Refused("bad_option")
                    result = {"options": auth.approval_options((kind, item_id, digest, option))}
                else:
                    kind, item_id, digest, option = auth.verify_approval(body.get("credential") or {})
                    with write_lock:
                        self._pending(kind, item_id, digest)
                        item = (decision_store.approve(item_id, option, digest) if kind == "decision"
                                else exec_store.confirm(item_id, digest))
                    result = {"item": item}
            except (Refused, KeyError, ValueError) as exc:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc)})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, **result})

    return ThreadingHTTPServer((host, port), GateHandler)
