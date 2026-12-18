"""m_gate: real WebAuthn verification with a software authenticator, including forgeries."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import cbor2  # noqa: E402  (installed with webauthn)
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from webauthn.helpers import bytes_to_base64url as b64  # noqa: E402

from m_gate.auth import PasskeyGateAuth  # noqa: E402
from m_gate.server import create_server  # noqa: E402
from m_gate.store import DecisionStore, ExecQueueStore  # noqa: E402

ORIGIN = "http://localhost:8787"


class Authenticator:
    def __init__(self, cred_id: bytes = b"test-credential-0001") -> None:
        self.key, self.cred_id, self.count = ec.generate_private_key(ec.SECP256R1()), cred_id, 0

    @staticmethod
    def _client(kind, challenge, origin):
        return json.dumps({"type": kind, "challenge": challenge, "origin": origin}).encode()

    def create(self, options, origin=ORIGIN, rp="localhost", flags=0x45):
        n = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        data = (hashlib.sha256(rp.encode()).digest() + bytes([flags]) + (0).to_bytes(4, "big") + bytes(16)
                + len(self.cred_id).to_bytes(2, "big") + self.cred_id + cose)
        return {"id": b64(self.cred_id), "rawId": b64(self.cred_id), "type": "public-key", "response": {
            "clientDataJSON": b64(self._client("webauthn.create", options["challenge"], origin)),
            "attestationObject": b64(cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": data}))}}

    def get(self, options, origin=ORIGIN, rp="localhost", flags=0x05, key=None):
        self.count += 1
        data = hashlib.sha256(rp.encode()).digest() + bytes([flags]) + self.count.to_bytes(4, "big")
        client = self._client("webauthn.get", options["challenge"], origin)
        sig = (key or self.key).sign(data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": b64(self.cred_id), "rawId": b64(self.cred_id), "type": "public-key", "response": {
            "clientDataJSON": b64(client), "authenticatorData": b64(data), "signature": b64(sig)}}


class GateTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.td = tmp.name
        self.decisions, self.execs = DecisionStore(self.td), ExecQueueStore(self.td)
        self.auth = PasskeyGateAuth(self.td, origin=ORIGIN)
        self.human, self.bot = self._serve("passkey-net"), self._serve("local-bot")
        self.dec = self.decisions.create("dec-1", "Approve?", ["A", "B"])
        self.device = Authenticator()

    def _serve(self, channel):
        srv = create_server("127.0.0.1", 0, decision_store=self.decisions, exec_store=self.execs, auth=self.auth, channel=channel)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_port}"

    def post(self, path, body, base=None, origin=ORIGIN):
        req = urllib.request.Request((base or self.human) + path, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "Origin": origin})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as err:
            with err:
                return err.code, json.loads(err.read())

    def enroll(self):
        code = self.auth.new_enroll_code()
        opts = self.post("/api/passkey/register/options", {"code": code})[1]["options"]
        status, body = self.post("/api/passkey/register", {"code": code, "credential": self.device.create(opts)})
        self.assertEqual(status, 200, body)

    def challenge(self, **over):
        body = {"kind": "decision", "id": "dec-1", "digest": self.dec["content_hash"], "option": "A", **over}
        status, result = self.post("/api/approve/options", body)
        self.assertEqual(status, 200, result)
        return result["options"]

    def approve(self, credential, **kw):
        return self.post("/api/approve", {"credential": credential}, **kw)

    def status(self):
        return json.loads(self.decisions.path.read_text())["items"][0]["status"]

    def test_valid_signature_approves_once(self):
        self.enroll()
        credential = self.device.get(self.challenge())
        self.assertEqual(self.approve(credential)[0], 200)
        self.assertEqual(self.status(), "approved")
        self.assertEqual(self.approve(credential)[0], 403)  # replay
        self.assertEqual(stat.S_IMODE(self.auth.path.stat().st_mode), 0o600)

    def test_exec_item(self):
        self.enroll()
        item = self.post("/api/exec/request", {"id": "ex-1", "action": "publish", "target": "demo"}, base=self.bot)[1]["item"]
        opts = self.challenge(kind="exec", id="ex-1", digest=item["digest"], option="")
        status, body = self.approve(self.device.get(opts))
        self.assertEqual((status, body["item"]["status"]), (200, "confirmed"))

    def test_forgeries_are_refused(self):
        self.enroll()
        other = ec.generate_private_key(ec.SECP256R1())
        cases = {
            "other key": {"key": other},
            "other origin": {"origin": "http://evil.example"},
            "other rp": {"rp": "evil.example"},
            "no user verification": {"flags": 0x01},
        }
        for name, kw in cases.items():
            with self.subTest(name):
                self.assertEqual(self.approve(self.device.get(self.challenge(), **kw))[0], 403)
        with self.subTest("unregistered credential"):
            self.assertEqual(self.approve(Authenticator(b"someone-else-000001").get(self.challenge()))[0], 403)
        with self.subTest("made-up strings"):
            self.assertEqual(self.approve({"id": "cred-1", "signature": "sig"})[0], 403)
        with self.subTest("challenge never issued"):
            self.assertEqual(self.approve(self.device.get({"challenge": b64(b"x" * 64)}))[0], 403)
        self.assertEqual(self.status(), "pending")

    def test_item_changed_after_challenge(self):
        self.enroll()
        credential = self.device.get(self.challenge())
        self.decisions.create("dec-1", "Something else entirely", ["A", "B"])
        self.assertEqual(self.approve(credential)[0], 403)
        self.assertEqual(self.status(), "pending")

    def test_bot_listener_and_foreign_origin_cannot_approve(self):
        self.enroll()
        credential = self.device.get(self.challenge())
        self.assertEqual(self.approve(credential, base=self.bot)[0], 403)
        self.assertEqual(self.approve(credential, origin="http://evil.example")[0], 403)
        self.assertEqual(self.status(), "pending")

    def test_registration_needs_the_code(self):
        self.assertEqual(self.post("/api/passkey/register/options", {"code": "00000000"})[0], 403)
        code = self.auth.new_enroll_code()
        wrong = "%08d" % ((int(code) + 1) % 10**8)
        for _ in range(5):
            self.assertEqual(self.post("/api/passkey/register/options", {"code": wrong})[0], 403)
        self.assertEqual(self.post("/api/passkey/register/options", {"code": code})[0], 403)  # locked
        self.assertEqual(self.auth.registered, 0)

    def test_code_works_once(self):
        code = self.auth.new_enroll_code()
        opts = self.post("/api/passkey/register/options", {"code": code})[1]["options"]
        self.assertEqual(self.post("/api/passkey/register", {"code": code, "credential": self.device.create(opts)})[0], 200)
        self.assertEqual(self.post("/api/passkey/register/options", {"code": code})[0], 403)


if __name__ == "__main__":
    unittest.main(verbosity=2)
