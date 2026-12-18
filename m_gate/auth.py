"""WebAuthn registration and per-action approval, verified by py_webauthn.

Every approval needs a fresh signature whose challenge is bound to one item and its
SHA-256 digest. There is no reusable approval session.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    UserVerificationRequirement,
)

from m_gate.store import _read_json, _write_json_atomic

CHALLENGE_TTL = 120
ENROLL_TTL = 600
ENROLL_TRIES = 5


class Refused(Exception):
    """Request rejected; the message is safe to show to the client."""


class PasskeyGateAuth:
    def __init__(self, state_dir: str | Path, *, rp_id: str = "localhost", origin: str = "http://localhost:8787") -> None:
        self.rp_id, self.origin = rp_id, origin.rstrip("/")
        self.host = urlsplit(self.origin).netloc
        self.path = Path(state_dir) / "credentials.json"
        data = _read_json(self.path, {})
        # Loaded once: a credential written to the file later is ignored until restart.
        self._creds: dict[str, dict[str, Any]] = dict(data.get("credentials") or {}) if isinstance(data, dict) else {}
        self._challenges: dict[str, tuple[float, str, Any]] = {}
        self._enroll: list[Any] | None = None
        self._lock = threading.Lock()

    @property
    def registered(self) -> int:
        return len(self._creds)

    def new_enroll_code(self) -> str:
        """One-time code, shown only to whoever started the server."""
        code = "%08d" % secrets.randbelow(10**8)
        self._enroll = [hashlib.sha256(code.encode()).hexdigest(), time.time() + ENROLL_TTL, 0]
        return code

    def _check_code(self, code: str) -> None:
        e = self._enroll
        if not e or time.time() > e[1] or e[2] >= ENROLL_TRIES:
            raise Refused("enrollment_closed")
        if not secrets.compare_digest(e[0], hashlib.sha256(str(code).encode()).hexdigest()):
            e[2] += 1
            raise Refused("bad_code")

    def _remember(self, kind: str, challenge: bytes, context: Any) -> None:
        now = time.time()
        self._challenges = {k: v for k, v in self._challenges.items() if v[0] > now}
        while len(self._challenges) >= 200:  # drop the oldest rather than lock the owner out
            self._challenges.pop(next(iter(self._challenges)))
        self._challenges[bytes_to_base64url(challenge)] = (now + CHALLENGE_TTL, kind, context)

    def _consume(self, kind: str, credential: dict[str, Any]) -> tuple[bytes, Any]:
        """Take the challenge the client signed. Each challenge works at most once."""
        try:
            client = json.loads(base64url_to_bytes(credential["response"]["clientDataJSON"]))
            key = str(client["challenge"])
        except (KeyError, TypeError, ValueError):
            raise Refused("malformed_credential") from None
        entry = self._challenges.pop(key, None)
        if not entry or entry[0] < time.time() or entry[1] != kind:
            raise Refused("unknown_or_used_challenge")
        return base64url_to_bytes(key), entry[2]

    def registration_options(self, code: str) -> dict[str, Any]:
        with self._lock:
            self._check_code(code)
            opts = generate_registration_options(
                rp_id=self.rp_id, rp_name="Passkey gate example", user_name="owner",
                authenticator_selection=AuthenticatorSelectionCriteria(user_verification=UserVerificationRequirement.REQUIRED),
            )
            self._remember("register", opts.challenge, None)
            return json.loads(options_to_json(opts))

    def register(self, code: str, credential: dict[str, Any]) -> None:
        with self._lock:
            self._check_code(code)
            challenge, _ = self._consume("register", credential)
            try:
                v = verify_registration_response(
                    credential=credential, expected_challenge=challenge, expected_rp_id=self.rp_id,
                    expected_origin=self.origin, require_user_verification=True,
                )
            except Exception:
                raise Refused("registration_not_verified") from None
            self._creds[bytes_to_base64url(v.credential_id)] = {
                "public_key": bytes_to_base64url(v.credential_public_key), "sign_count": v.sign_count}
            self._enroll = None
            _write_json_atomic(self.path, {"credentials": self._creds})

    def approval_options(self, context: Any) -> dict[str, Any]:
        with self._lock:
            if not self._creds:
                raise Refused("no_passkey_registered")
            opts = generate_authentication_options(
                rp_id=self.rp_id, user_verification=UserVerificationRequirement.REQUIRED,
                allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c)) for c in self._creds],
            )
            self._remember("approve", opts.challenge, context)
            return json.loads(options_to_json(opts))

    def verify_approval(self, credential: dict[str, Any]) -> Any:
        """Return the context bound to the signed challenge, or raise Refused."""
        with self._lock:
            challenge, context = self._consume("approve", credential)
            cred_id = str(credential.get("id") or "")
            stored = self._creds.get(cred_id)
            if not stored:
                raise Refused("unregistered_credential")
            try:
                v = verify_authentication_response(
                    credential=credential, expected_challenge=challenge, expected_rp_id=self.rp_id,
                    expected_origin=self.origin, require_user_verification=True,
                    credential_public_key=base64url_to_bytes(stored["public_key"]),
                    credential_current_sign_count=int(stored["sign_count"]),
                )
            except Exception:
                raise Refused("signature_not_verified") from None
            stored["sign_count"] = v.new_sign_count
            _write_json_atomic(self.path, {"credentials": self._creds})
            return context
