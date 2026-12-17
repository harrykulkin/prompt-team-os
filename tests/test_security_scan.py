"""Standalone tests verifying security_scan catches leaks and starter kit passes clean."""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.security_scan import scan_directory  # noqa: E402


class TestSecurityScan(unittest.TestCase):
    def test_scanner_catches_synthetic_leaks_and_deny_file(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            ts_ip = ".".join(("100", "69", "90", "123"))
            fake_home = "/" + "home/" + "alice/" + "notes"
            fake_tok = "sk-" + "abcdefghijkl123456"
            fake_arn = "arn:aws:iam::" + "123456789012" + ":role/demo"
            (p / "sample.py").write_text(
                f"HOST = '{ts_ip}'\nPATH = '{fake_home}'\nKEY = '{fake_tok}'\nROLE = '{fake_arn}'\nORG = 'SECRETWORD'\n",
                encoding="utf-8",
            )
            deny = p / "deny.txt"
            deny.write_text("SECRETWORD\n", encoding="utf-8")
            findings = scan_directory(td, deny_file=deny)
            rules = {f["rule"] for f in findings}
            self.assertIn("tailscale_ip", rules)
            self.assertIn("hardcoded_user_home", rules)
            self.assertIn("api_token_or_key", rules)
            self.assertIn("aws_arn_account_id", rules)
            self.assertTrue(any(str(r).startswith("deny_list_") for r in rules))

    def test_starter_kit_tree_has_zero_findings(self):
        self.assertEqual(scan_directory(ROOT), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
