"""Standalone tests for phone_bridge Lambda receive, redaction, and flush logic."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from phone_bridge.lambda_bridge.handler import handle_receive, merge_monthly_markdown  # noqa: E402
from phone_bridge.lambda_bridge.redact import redact_text  # noqa: E402


class FakeS3:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}

    def put_object(self, Bucket: str, Key: str, Body: bytes, ContentType: str = "") -> None:  # noqa: N803
        self.objects[f"{Bucket}/{Key}"] = Body


class TestPhoneBridge(unittest.TestCase):
    def test_redact_text_masks_secrets_cards_and_phones(self):
        secret_tok = "sk-" + "demo1234567890abcdef"
        out = redact_text(f"call 010-1234-5678 key={secret_tok}")
        self.assertIn("010-****-5678", out)
        self.assertNotIn(secret_tok, out)

    def test_receive_auth_allowlist_otp_filter_and_monthly_markdown_dedup(self):
        env = {
            "BRIDGE_SHARED_KEY": "shared-test-key",
            "CHANNEL_MAP": "threads=com.example.threads,social=com.example.social",
            "S3_BUCKET": "demo-bucket",
        }
        s3 = FakeS3()
        now_ms = int(datetime(2026, 12, 17, 7, 0, tzinfo=timezone.utc).timestamp() * 1000)

        # Bad key -> 403
        bad = handle_receive({"headers": {"X-Bridge-Key": "wrong"}, "body": "{}"}, s3_client=s3, env=env, now_ms=now_ms)
        self.assertEqual(bad["statusCode"], 403)

        items = [
            {"pkg": "com.example.threads", "post_time": now_ms, "title": "Threads", "text": "@user replied: hi!"},
            {"pkg": "com.example.threads", "post_time": now_ms + 1000, "title": "Threads", "text": "Your OTP is 123456"},
            {"pkg": "com.evil.lookalike", "post_time": now_ms + 2000, "title": "Evil", "text": "ignore me"},
            {"pkg": "com.example.social", "post_time": now_ms + 3000, "title": "Social", "text": "New comment on photo"},
        ]
        ok = handle_receive(
            {"headers": {"X-Bridge-Key": "shared-test-key"}, "body": json.dumps({"items": items})},
            s3_client=s3,
            env=env,
            now_ms=now_ms + 5000,
        )
        self.assertEqual(ok["statusCode"], 200)
        summary = json.loads(ok["body"])
        self.assertEqual((summary["stored"], summary["skipped"]), (2, 2))

        stored_recs = [json.loads(v.decode("utf-8")) for v in s3.objects.values()]
        threads_recs = [r for r in stored_recs if r["type"] == "threads"]
        md1 = merge_monthly_markdown(None, "threads", "2026-12", threads_recs)
        self.assertIn("@user replied: hi!", md1)
        self.assertIn("<!-- threads:", md1)
        # Re-merging same record produces zero duplicate lines
        md2 = merge_monthly_markdown(md1, "threads", "2026-12", threads_recs)
        self.assertEqual(md1, md2)

    def test_reservation_channel_drops_navigation_and_ongoing_noise(self):
        env = {
            "BRIDGE_SHARED_KEY": "shared-test-key",
            "CHANNEL_MAP": "maps=com.example.maps,social=com.example.social",
            "S3_BUCKET": "demo-bucket",
        }
        s3 = FakeS3()
        now_ms = int(datetime(2026, 12, 17, 8, 0, tzinfo=timezone.utc).timestamp() * 1000)
        items = [
            {"pkg": "com.example.maps", "post_time": now_ms, "ongoing": True, "title": "Maps", "text": "Navigating 10 min"},
            {"pkg": "com.example.maps", "post_time": now_ms + 1000, "title": "Maps", "text": "Turn right in 200m (ETA 5 min)"},
            {"pkg": "com.example.maps", "post_time": now_ms + 2000, "title": "Maps", "text": "Reservation confirmed at Bistro 19:00"},
            {"pkg": "com.example.social", "post_time": now_ms + 3000, "title": "Social", "text": "Dinner reservation reminder"},
        ]
        ok = handle_receive(
            {"headers": {"X-Bridge-Key": "shared-test-key"}, "body": json.dumps({"items": items})},
            s3_client=s3,
            env=env,
            now_ms=now_ms + 5000,
        )
        self.assertEqual(ok["statusCode"], 200)
        summary = json.loads(ok["body"])
        self.assertEqual((summary["stored"], summary["skipped"]), (2, 2))
        stored_texts = [json.loads(v.decode("utf-8"))["text"] for v in s3.objects.values()]
        self.assertTrue(any("Reservation confirmed" in t for t in stored_texts))
        self.assertFalse(any("Turn right" in t or "Navigating" in t for t in stored_texts))


if __name__ == "__main__":
    unittest.main(verbosity=2)
