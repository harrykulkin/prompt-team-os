"""Minimal HTTP server for passkey-gated decisions and queued action confirmations."""
from __future__ import annotations

import html
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from typing import Any
from urllib.parse import urlsplit

from m_gate.auth import PasskeyGateAuth
from m_gate.store import DecisionStore, ExecQueueStore


def create_server(
    host: str,
    port: int,
    *,
    decision_store: DecisionStore,
    exec_store: ExecQueueStore,
    auth: PasskeyGateAuth,
    channel: str = "passkey-net",
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer bound with explicit trust channel (`passkey-net` vs `local-bot`)."""

    class GateHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Do not log tokens or decision text to stderr

        def _send_security_headers(self) -> None:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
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

        def _require_passkey(self) -> bool:
            # Trust boundary comes solely from the server's bound listener channel; ignore X-Channel/X-Forwarded-For spoofing.
            token = self.headers.get("X-Passkey-Session")
            if not auth.is_passkey_authenticated(channel=channel, token=token):
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "passkey_required"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if path == "/health":
                self._send_json(HTTPStatus.OK, {"ok": True, "channel": channel})
                return
            if path in ("/", "/gate/decide", "/decide"):
                items = "".join(
                    f"<li><b>{html.escape(str(x['id']), quote=True)}</b>: {html.escape(str(x['title']), quote=True)}</li>"
                    for x in decision_store.list_pending()
                )
                self._send_html(
                    HTTPStatus.OK,
                    f"<!doctype html><html><body><h1>Passkey Decision Gate</h1><ul>{items or '<li>Empty</li>'}</ul></body></html>",
                )
                return
            if path == "/api/decisions":
                self._send_json(HTTPStatus.OK, {"decisions": decision_store.list_pending()})
                return
            if path == "/api/exec":
                self._send_json(HTTPStatus.OK, {"items": exec_store.list_pending()})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            body = self._read_json_body()
            if path == "/api/decisions/approve":
                if not self._require_passkey():
                    return
                try:
                    item = decision_store.approve(
                        str(body.get("id") or ""),
                        str(body.get("option") or ""),
                        str(body.get("content_hash") or ""),
                    )
                except (KeyError, ValueError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "decision": item})
                return

            if path == "/api/exec/request":
                eid = str(body.get("id") or "").strip()
                action = str(body.get("action") or "").strip()
                if not eid or not action:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "missing_fields"})
                    return
                item = exec_store.submit(eid, action, str(body.get("target") or ""), str(body.get("summary") or ""))
                self._send_json(HTTPStatus.CREATED, {"ok": True, "item": item})
                return

            if path == "/api/exec/approve":
                if not self._require_passkey():
                    return
                try:
                    item = exec_store.confirm(str(body.get("id") or ""), str(body.get("digest") or ""))
                except (KeyError, ValueError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "item": item})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})

    return ThreadingHTTPServer((host, port), GateHandler)
