"""Standalone tests for f1_tui core, adapter plugins, and relax/social feeds."""
from __future__ import annotations

from datetime import datetime, timezone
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

from f1_tui.adapter import ConnectorPlugin, PluginRegistry  # noqa: E402
from f1_tui.app import GenericF1App, is_safe_attachment_path, main as cli_main  # noqa: E402
from f1_tui.config import load_config  # noqa: E402
from f1_tui.decision_card import approve_in_terminal, build_decide_url, is_decision_message  # noqa: E402
from f1_tui.relax_feed import is_allowed_feed_url, parse_rss_xml, poll_feeds  # noqa: E402


class TestF1Tui(unittest.TestCase):
    def test_config_loads_json_and_plugins(self):
        with tempfile.TemporaryDirectory() as td:
            cfg_file = Path(td) / "config.json"
            cfg_file.write_text(
                json.dumps(
                    {
                        "actors": ["DevBot", "OpsBot"],
                        "decision_gate": {"base_url": "http://127.0.0.1:19000/gate/decide"},
                        "plugins": ["plugins.example_plugin:ExampleConnectorPlugin"],
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(cfg_file, workspace_dir=td)
            self.assertEqual(cfg.actors, ("DevBot", "OpsBot"))
            self.assertEqual(cfg.gate_url, "http://127.0.0.1:19000/gate/decide")
            app = GenericF1App(cfg)
            self.assertEqual([p.name for p in app.registry.plugins], ["example"])
            self.assertEqual(app.handle_slash("/example ping")["plugin_result"], {"ok": True, "echo": "ping"})

    def test_faulty_plugin_is_isolated(self):
        class BrokenPlugin(ConnectorPlugin):
            name = "broken"

            def feed_items(self, ctx):
                raise RuntimeError("boom")

            def handle_slash(self, cmd, arg, ctx):
                raise RuntimeError("boom")

        reg = PluginRegistry()
        reg.register(BrokenPlugin())
        self.assertEqual(reg.collect_feed_items({}), [])
        self.assertIsNone(reg.dispatch_slash("/any", "", {}))

    def test_decision_card_terminal_approval_blocked(self):
        self.assertTrue(is_decision_message({"text": "[DECISION REQUIRED] Push release?"}))
        self.assertEqual(
            build_decide_url("http://127.0.0.1:8787/gate/decide", "d-101", opt_id="B"),
            "http://127.0.0.1:8787/gate/decide?id=d-101&opt=B&auto=1",
        )
        res = approve_in_terminal("http://127.0.0.1:8787/gate/decide", "d-101", opt_id="A")
        self.assertFalse(res["ok"])
        self.assertTrue(res["blocked"])
        self.assertIn("opt=A", res["url"])

    def test_relax_feed_and_social_inbox_with_0600_and_otp_filter(self):
        self.assertTrue(is_allowed_feed_url("https://hnrss.org/frontpage"))
        self.assertFalse(is_allowed_feed_url("https://threads.net/@demo"))
        self.assertFalse(is_allowed_feed_url("http://127.0.0.1:8000/rss"))

        rss_xml = """<rss version="2.0"><channel><item>
            <title>Starter Kit Release</title>
            <link>https://example.com/topic/1</link>
            <pubDate>Thu, 17 Dec 2026 07:00:00 GMT</pubDate>
        </item></channel></rss>"""
        parsed = parse_rss_xml(rss_xml, source_name="DemoRSS")
        self.assertEqual(len(parsed), 1)

        with tempfile.TemporaryDirectory() as ws:
            now_dt = datetime.now(timezone.utc)
            res = poll_feeds(
                ws,
                feeds=[
                    {"name": "Blocked", "url": "https://instagram.com/feed"},
                    {"name": "DemoRSS", "url": "https://example.com/rss"},
                ],
                force=True,
                fetcher=lambda _u: (
                    "<rss version='2.0'><channel><item><title>Fresh Topic</title>"
                    "<link>https://example.com/topic/2</link>"
                    f"<pubDate>{now_dt.strftime('%a, %d %b %Y %H:%M:%S +0000')}</pubDate>"
                    "</item></channel></rss>"
                ),
            )
            self.assertTrue(res["ok"])
            self.assertEqual(stat.S_IMODE(os.stat(Path(ws) / "state" / "relax_feed.json").st_mode), 0o600)

            social_path = Path(ws) / "state" / "social_inbox.json"
            social_path.write_text(
                json.dumps(
                    {
                        "items": [
                            {"id": "s1", "platform": "threads", "at": now_dt.isoformat(), "title": "Threads", "text": "Hello world"},
                            {"id": "s2", "platform": "threads", "at": now_dt.isoformat(), "title": "Threads", "text": "OTP 123456"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(workspace_dir=ws)
            app = GenericF1App(cfg)
            feed = app.refresh_feed()
            ids = [m["id"] for m in feed]
            self.assertTrue(any(str(i).startswith("relax:") for i in ids))
            self.assertIn("social:s1", ids)
            self.assertNotIn("social:s2", ids)

            app.handle_slash("/feed off")
            self.assertFalse(any(str(m["id"]).startswith("relax:") for m in app.display_messages))
            app.handle_slash("/social off")
            self.assertNotIn("social:s1", [m["id"] for m in app.display_messages])

    def test_attachment_guard_and_cli_smoke(self):
        self.assertTrue(is_safe_attachment_path("notes/screenshot.png"))
        self.assertFalse(is_safe_attachment_path("/tmp/api_secret_token.txt"))
        self.assertEqual(cli_main(["--smoke"]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
