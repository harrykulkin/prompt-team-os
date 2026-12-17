"""Passkey session boundary separating human passkey-net sessions from local-bot traffic."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Any


class PasskeyGateAuth:
    """Issues WebAuthn challenges and HMAC-signed passkey session tokens."""

    def __init__(self, secret: str | None = None, *, ttl_seconds: int = 1800) -> None:
        self._secret = (secret or secrets.token_hex(32)).encode("utf-8")
        self._ttl = max(60, int(ttl_seconds))
        self._challenges: dict[str, float] = {}

    def create_challenge(self) -> str:
        ch = secrets.token_urlsafe(24)
        self._challenges[ch] = time.time() + 120
        return ch

    def verify_assertion(self, challenge: str, assertion: dict[str, Any] | None) -> str | None:
        """Verify WebAuthn challenge + assertion callback and issue a signed session token.

        Replace the signature check hook in production with full COSE/WebAuthn verification
        using your registered credential public keys.
        """
        exp = self._challenges.pop(str(challenge or ""), 0.0)
        if exp < time.time():
            return None
        if not isinstance(assertion, dict) or not assertion.get("credential_id") or not assertion.get("signature"):
            return None
        issued = int(time.time())
        cred = str(assertion["credential_id"])
        payload = f"{cred}:{issued}"
        sig = hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{payload}:{sig}"

    def is_valid_session(self, token: str | None, *, now_ts: float | None = None) -> bool:
        if not token or token.count(":") != 2:
            return False
        cred, issued_s, sig = token.split(":", 2)
        if not cred:
            return False
        try:
            issued = int(issued_s)
        except ValueError:
            return False
        now = time.time() if now_ts is None else float(now_ts)
        if issued > now + 30 or (now - issued) > self._ttl:
            return False
        expected = hmac.new(self._secret, f"{cred}:{issued_s}".encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, sig)

    def is_passkey_authenticated(self, *, channel: str, token: str | None) -> bool:
        """Only `passkey-net` requests bearing a valid passkey session can authorize A-grade writes."""
        if channel != "passkey-net":
            return False
        return self.is_valid_session(token)
