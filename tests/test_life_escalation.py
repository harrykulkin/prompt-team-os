"""Standalone tests for 3-stage assistant backup escalation (BotA -> BotB -> LocalFallback)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from f1_tui.life_escalation import enqueue_request, process_escalations, record_reply  # noqa: E402


class TestLifeEscalation(unittest.TestCase):
    def test_early_bot_a_reply_closes_and_persists_0600(self):
        with tempfile.TemporaryDirectory() as ws:
            t0 = 1_800_000_000.0
            rec = enqueue_request(ws, "req-001", "Check grocery delivery ETA", now=t0)
            self.assertEqual(rec["stage"], "BotA")
            state_file = Path(ws) / "state" / "life_escalations.json"
            self.assertEqual(stat.S_IMODE(os.stat(state_file).st_mode), 0o600)

            closed = record_reply(ws, "BotA", reply_id="r-a-1", ts=t0 + 120, now=t0 + 120)
            self.assertEqual(closed, 1)

            calls: list[tuple[str, str]] = []
            res = process_escalations(
                ws,
                enqueue_bot_b=lambda rid, msg: calls.append(("b", rid)) or True,
                notify_front=lambda k, msg: calls.append(("front", k)) or True,
                assign_local_fallback=lambda rid, msg: calls.append(("local", rid)) or True,
                now=t0 + 600,
            )
            self.assertEqual(res, {"bot_b": 0, "local_fallback": 0})
            self.assertEqual(calls, [])

    def test_4m_to_bot_b_and_8m_to_local_fallback_idempotently(self):
        with tempfile.TemporaryDirectory() as ws:
            t0 = 1_800_000_000.0
            secret = "sk-" + "demo1234567890abcdef"
            enqueue_request(ws, "req-002", f"Confirm dentist visit {secret}", now=t0)

            b_calls, front_calls, local_calls = [], [], []
            res_early = process_escalations(
                ws,
                enqueue_bot_b=lambda rid, msg: b_calls.append((rid, msg)) or True,
                notify_front=lambda k, msg: front_calls.append((k, msg)) or True,
                assign_local_fallback=lambda rid, msg: local_calls.append((rid, msg)) or True,
                now=t0 + 239,
            )
            self.assertEqual(res_early, {"bot_b": 0, "local_fallback": 0})

            res_4m = process_escalations(
                ws,
                enqueue_bot_b=lambda rid, msg: b_calls.append((rid, msg)) or True,
                notify_front=lambda k, msg: front_calls.append((k, msg)) or True,
                assign_local_fallback=lambda rid, msg: local_calls.append((rid, msg)) or True,
                now=t0 + 240,
            )
            self.assertEqual(res_4m, {"bot_b": 1, "local_fallback": 0})
            self.assertEqual(len(b_calls), 1)
            self.assertNotIn(secret, b_calls[0][1])

            res_8m = process_escalations(
                ws,
                enqueue_bot_b=lambda rid, msg: b_calls.append((rid, msg)) or True,
                notify_front=lambda k, msg: front_calls.append((k, msg)) or True,
                assign_local_fallback=lambda rid, msg: local_calls.append((rid, msg)) or True,
                now=t0 + 480,
            )
            self.assertEqual(res_8m, {"bot_b": 0, "local_fallback": 1})
            self.assertEqual(len(local_calls), 1)
            self.assertNotIn(secret, local_calls[0][1])

            # Re-running does not trigger duplicates
            res_again = process_escalations(
                ws,
                enqueue_bot_b=lambda rid, msg: b_calls.append((rid, msg)) or True,
                notify_front=lambda k, msg: front_calls.append((k, msg)) or True,
                assign_local_fallback=lambda rid, msg: local_calls.append((rid, msg)) or True,
                now=t0 + 600,
            )
            self.assertEqual(res_again, {"bot_b": 0, "local_fallback": 0})
            rows = json.loads((Path(ws) / "state" / "life_escalations.json").read_text(encoding="utf-8"))
            self.assertEqual((rows[0]["stage"], rows[0]["status"], rows[0]["resolved_by"]), ("LocalFallback", "done", "LocalFallback"))

    def test_bot_b_reply_closes_before_8m_and_brief_is_skipped(self):
        with tempfile.TemporaryDirectory() as ws:
            t0 = 1_800_000_000.0
            self.assertIsNone(enqueue_request(ws, "brief-1234", "Daily summary", now=t0))
            self.assertFalse((Path(ws) / "state" / "life_escalations.json").exists())

            enqueue_request(ws, "req-003", "Book shuttle ticket", now=t0)
            process_escalations(
                ws,
                enqueue_bot_b=lambda rid, msg: True,
                notify_front=lambda k, msg: True,
                assign_local_fallback=lambda rid, msg: True,
                now=t0 + 240,
            )
            self.assertEqual(record_reply(ws, "BotB", reply_id="r-b-1", ts=t0 + 360, now=t0 + 360), 1)
            local_calls = []
            res = process_escalations(
                ws,
                enqueue_bot_b=lambda rid, msg: True,
                notify_front=lambda k, msg: True,
                assign_local_fallback=lambda rid, msg: local_calls.append(rid) or True,
                now=t0 + 600,
            )
            self.assertEqual((res["local_fallback"], local_calls), (0, []))

    def test_symlink_state_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as ws:
            state_dir = Path(ws) / "state"
            state_dir.mkdir(parents=True)
            victim = Path(ws) / "victim.json"
            victim.write_text("[]", encoding="utf-8")
            (state_dir / "life_escalations.json").symlink_to(victim)
            with self.assertRaises(ValueError):
                enqueue_request(ws, "req-999", "Test symlink guard", now=1_800_000_000.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
