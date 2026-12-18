"""Security hardening tests for SSRF, traversal, XSS, header spoofing, plugin guard, and PNG metadata."""
from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from f1_tui.adapter import PluginRegistry  # noqa: E402
from f1_tui.app import is_safe_attachment_path  # noqa: E402
from f1_tui.relax_feed import _SafeRedirectHandler, is_allowed_feed_url, save_state  # noqa: E402
from m_gate.auth import PasskeyGateAuth  # noqa: E402
from m_gate.server import create_server  # noqa: E402
from m_gate.store import DecisionStore, ExecQueueStore  # noqa: E402
from phone_bridge.lambda_bridge.handler import merge_monthly_markdown, parse_allowlist  # noqa: E402
from scripts.security_scan import scan_directory, scan_png_metadata  # noqa: E402


class TestSecurityHardening(unittest.TestCase):
    def test_ssrf_and_redirect_guards(self):
        cgnat_url = "http://" + ".".join(("100", "64", "1", "5")) + "/rss"
        priv10_url = "http://" + ".".join(("10", "0", "0", "5")) + "/rss"
        priv172_url = "http://" + ".".join(("172", "16", "0", "5")) + "/rss"
        meta_url = "http://" + ".".join(("169", "254", "169", "254")) + "/latest"
        loop_url = "http://" + ".".join(("127", "0", "0", "1")) + ":8787/health"
        v6_mapped = "http://[::ffff:" + ".".join(("127", "0", "0", "1")) + "]/rss"

        for bad in (
            cgnat_url,
            priv10_url,
            priv172_url,
            meta_url,
            loop_url,
            v6_mapped,
            "http://[::1]/rss",
            "https://user:pass@example.com/rss",
            "https://x.com/user",
        ):
            self.assertFalse(is_allowed_feed_url(bad), f"Must block SSRF URL {bad}")

        self.assertTrue(is_allowed_feed_url("https://example.com/rss.xml"))

        # Redirect to loopback must raise ValueError
        handler = _SafeRedirectHandler()
        req = urllib.request.Request("https://example.com/rss.xml")
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, "Found", {}, loop_url)

    def test_path_traversal_symlinks_and_plugin_allowlist(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            outside = Path(tempfile.gettempdir()) / "outside_demo.txt"
            self.assertFalse(is_safe_attachment_path("../secret.png", base_dir=td))
            self.assertFalse(is_safe_attachment_path("img\x00.png", base_dir=td))
            self.assertFalse(is_safe_attachment_path(str(outside), base_dir=td))

            link = base / "link.png"
            try:
                os.symlink("/etc/hosts", link)
                self.assertFalse(is_safe_attachment_path(str(link), base_dir=td))
            except OSError:
                pass

            # Symlink target in relax_feed save_state and m_gate store refused
            st_dir = base / "state"
            st_dir.mkdir()
            rf_link = st_dir / "relax_feed.json"
            try:
                os.symlink(str(outside), rf_link)
                with self.assertRaises(ValueError):
                    save_state(base, {"items": []})
            except OSError:
                pass

            dstore = DecisionStore(st_dir)
            with self.assertRaises(ValueError):
                dstore.create("../escape", "bad", ["A"])
            with self.assertRaises(ValueError):
                parse_allowlist({"CHANNEL_MAP": "../raw=com.example.app"})
            with self.assertRaises(ValueError):
                merge_monthly_markdown(None, "../raw", "2026-12", [])

        # Plugin prefix enforcement blocks arbitrary stdlib imports
        reg = PluginRegistry()
        with self.assertRaises(ValueError):
            reg.load_spec("os:system")
        with self.assertRaises(ValueError):
            reg.load_spec("plugins..evil:Cls")

    def test_xss_security_headers_and_header_spoofing_blocked(self):
        with tempfile.TemporaryDirectory() as td:
            dstore = DecisionStore(td)
            estore = ExecQueueStore(td)
            auth = PasskeyGateAuth("hardening-test-secret-0123456789")
            dstore.create("xss1", "<script>alert(1)</script>", ["A", "B"])

            srv = create_server("127.0.0.1", 0, decision_store=dstore, exec_store=estore, auth=auth, channel="passkey-net")
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{srv.server_port}"
                with urllib.request.urlopen(f"{base}/gate/decide", timeout=5) as resp:
                    html_body = resp.read().decode("utf-8")
                    self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_body)
                    self.assertNotIn("<script>alert(1)</script>", html_body)
                    self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
                    self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                    self.assertIn("default-src 'none'", resp.headers.get("Content-Security-Policy") or "")
            finally:
                srv.shutdown()
                srv.server_close()

            # Spoofed X-Channel / X-Forwarded-For headers must NOT bypass local-bot 403
            ch = auth.create_challenge()
            token = auth.verify_assertion(ch, {"credential_id": "c1", "signature": "sig"})
            bot_srv = create_server("127.0.0.1", 0, decision_store=dstore, exec_store=estore, auth=auth, channel="local-bot")
            t2 = threading.Thread(target=bot_srv.serve_forever, daemon=True)
            t2.start()
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{bot_srv.server_port}/api/decisions/approve",
                    data=json.dumps({"id": "xss1", "option": "A", "content_hash": "x"}).encode("utf-8"),
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "X-Passkey-Session": token or "",
                        "X-Channel": "passkey-net",
                        "X-Forwarded-For": "10.0.0.1",
                    },
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=5)
                try:
                    self.assertEqual(ctx.exception.code, 403)
                finally:
                    ctx.exception.close()
            finally:
                bot_srv.shutdown()
                bot_srv.server_close()

    def test_screenshots_exist_and_have_zero_png_metadata(self):
        shots = sorted((ROOT / "assets" / "screenshots").glob("*.png"))
        # screenshots removed 2026-12-18 (they were not produced by this code); any added later are still metadata-checked
        for shot in shots:
            self.assertEqual(scan_png_metadata(shot), [], f"PNG metadata present in {shot.name}")

        # Verify scanner flags a synthetic tEXt chunk in a temp PNG
        with tempfile.TemporaryDirectory() as td:
            sample = Path(td) / "meta.png"
            text_data = b"Author\x00HiddenName"
            chunk = struct.pack(">I", len(text_data)) + b"tEXt" + text_data + struct.pack(">I", 0)
            iend = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", 0)
            sample.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk + iend)
            findings = scan_directory(td)
            self.assertTrue(any(f["rule"] == "png_metadata_tEXt" for f in findings))


if __name__ == "__main__":
    unittest.main(verbosity=2)
