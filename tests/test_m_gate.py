"""Standalone tests for m_gate passkey auth boundary and SHA-256 digest stores."""
from __future__ import annotations

import json
import os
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

from m_gate.auth import PasskeyGateAuth  # noqa: E402
from m_gate.server import create_server  # noqa: E402
from m_gate.store import DecisionStore, ExecQueueStore  # noqa: E402


def _http(url: str, method: str = "GET", body: dict | None = None, headers: dict | None = None):
    raw = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=raw, method=method, headers=headers or {})
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        try:
            return err.code, json.loads(err.read().decode("utf-8"))
        finally:
            err.close()


class TestMGate(unittest.TestCase):
    def test_passkey_boundary_and_digest_locks(self):
        with tempfile.TemporaryDirectory() as td:
            dstore = DecisionStore(td)
            estore = ExecQueueStore(td)
            auth = PasskeyGateAuth("test-hmac-key-0123456789abcdef")

            dec = dstore.create("dec-1", "Approve public template?", ["A", "B"])
            self.assertEqual(stat.S_IMODE(os.stat(dstore.path).st_mode), 0o600)
            self.assertEqual(len(dstore.list_pending()), 1)

            ch = auth.create_challenge()
            token = auth.verify_assertion(ch, {"credential_id": "cred-1", "signature": "sig-ok"})
            self.assertIsNotNone(token)
            self.assertTrue(auth.is_passkey_authenticated(channel="passkey-net", token=token))
            # Even with a valid token, local-bot channel must never pass passkey gate!
            self.assertFalse(auth.is_passkey_authenticated(channel="local-bot", token=token))

            # Tampered hash must be rejected
            with self.assertRaises(ValueError):
                dstore.approve("dec-1", "A", "wrong-hash")

            # Start ephemeral passkey-net server
            srv = create_server("127.0.0.1", 0, decision_store=dstore, exec_store=estore, auth=auth, channel="passkey-net")
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{srv.server_port}"
                st_health, j_health = _http(f"{base}/health")
                self.assertEqual((st_health, j_health["ok"]), (200, True))

                # Missing token -> 403
                st_no, _ = _http(f"{base}/api/decisions/approve", method="POST",
                                 body={"id": "dec-1", "option": "A", "content_hash": dec["content_hash"]})
                self.assertEqual(st_no, 403)

                # Valid passkey session -> 200
                st_ok, j_ok = _http(f"{base}/api/decisions/approve", method="POST",
                                    body={"id": "dec-1", "option": "A", "content_hash": dec["content_hash"]},
                                    headers={"X-Passkey-Session": token})
                self.assertEqual(st_ok, 200)
                self.assertEqual(j_ok["decision"]["chosen"], "A")

                # Exec queue request & confirm
                st_req, j_req = _http(f"{base}/api/exec/request", method="POST",
                                      body={"id": "ex-1", "action": "publish", "target": "demo", "summary": "ok"})
                self.assertEqual(st_req, 201)
                digest = j_req["item"]["digest"]
                st_ex_ok, j_ex_ok = _http(f"{base}/api/exec/approve", method="POST",
                                          body={"id": "ex-1", "digest": digest},
                                          headers={"X-Passkey-Session": token})
                self.assertEqual((st_ex_ok, j_ex_ok["item"]["status"]), (200, "confirmed"))
            finally:
                srv.shutdown()
                srv.server_close()

            # Ephemeral local-bot server must return 403 even with a valid session header
            bot_srv = create_server("127.0.0.1", 0, decision_store=dstore, exec_store=estore, auth=auth, channel="local-bot")
            t2 = threading.Thread(target=bot_srv.serve_forever, daemon=True)
            t2.start()
            try:
                bot_base = f"http://127.0.0.1:{bot_srv.server_port}"
                st_bot, _ = _http(f"{bot_base}/api/exec/approve", method="POST",
                                  body={"id": "ex-1", "digest": "x"},
                                  headers={"X-Passkey-Session": token})
                self.assertEqual(st_bot, 403)
            finally:
                bot_srv.shutdown()
                bot_srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
