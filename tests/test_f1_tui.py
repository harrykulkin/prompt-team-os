"""Standalone tests for f1_tui core, adapter plugins, and relax/social feeds."""
from __future__ import annotations

from datetime import date, datetime, timezone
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

    def test_shift_enter_wheel_scroll_and_three_split_layout_modes(self):
        app = GenericF1App()
        self.assertTrue(app.show_scrollbars)
        self.assertEqual(app.handle_prompt_key("hello", "\x1b[13;2u"), {"action": "newline", "text": "hello\n", "submitted": False})
        self.assertEqual(app.handle_prompt_key("hello", "\x1b[27;2;13~"), {"action": "newline", "text": "hello\n", "submitted": False})
        self.assertEqual(app.handle_prompt_key("hello", "\r"), {"action": "submit", "text": "hello", "submitted": True})

        app.feed_scroll.vertical_scroll = 10
        app.feed_scroll.focus_area = "prompt"
        app.feed_scroll.selected_idx = 4
        st = app.handle_wheel("feed", "SCROLL_UP", max_offset=10, step=3)
        self.assertEqual((st.vertical_scroll, st.auto_follow_bottom, st.focus_area, st.selected_idx), (7, False, "prompt", 4))
        st = app.handle_wheel("feed", "SCROLL_DOWN", max_offset=10, step=5)
        self.assertEqual((st.vertical_scroll, st.auto_follow_bottom), (10, True))

        # Search (Ctrl+F) and compose default to 3-split narrow mode; only Ctrl+W enables wide mode
        self.assertFalse(app.open_search())
        self.assertFalse(app.open_compose())
        self.assertTrue(app.toggle_wide())
        self.assertFalse(app.close_compose())
        self.assertTrue(app.close_search() is False)

    def test_compact_week_schedule_and_flexible_sidebar_helper_tiers(self):
        app = GenericF1App()
        ws = date(2026, 12, 14)
        compact = app.render_week_schedule(ws, {date(2026, 12, 17): ["10:00 Standup"]})
        full = app.render_week_schedule(ws, {date(2026, 12, 17): ["10:00 Standup"]}, omit_empty=False)
        self.assertLess(len(compact), len(full))
        self.assertEqual(len(app.render_week_schedule(ws, {})), 2)  # header + 1-line empty notice

        # Compact week schedule frees rows so side avatar stays visible while active helper shrinks/yields
        tight = app.compute_sidebar_layout(terminal_rows=45, room_count=30, calendar_lines=14, right_avatar_shown=False, has_active_helper=True)
        self.assertEqual(tight["side_avatar_rows"], 15)
        self.assertIsNone(tight["helper_tier"])

        week_only = app.compute_sidebar_layout(terminal_rows=51, room_count=30, calendar_lines=3, right_avatar_shown=False, has_active_helper=True)
        self.assertEqual(week_only["side_avatar_rows"], 15)
        self.assertEqual(week_only["helper_tier"], ("spot", "11x14", 9))

    def test_social_inbox_filters_navigation_noise(self):
        with tempfile.TemporaryDirectory() as ws:
            now_iso = datetime.now(timezone.utc).isoformat()
            (Path(ws) / "state").mkdir(parents=True)
            (Path(ws) / "state" / "social_inbox.json").write_text(
                json.dumps(
                    {
                        "items": [
                            {"id": "nav1", "platform": "maps", "at": now_iso, "title": "Maps", "text": "Turn left in 100m, ETA 4 min"},
                            {"id": "res1", "platform": "maps", "at": now_iso, "title": "Maps", "text": "Dinner reservation confirmed 19:00"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            app = GenericF1App(load_config(workspace_dir=ws))
            ids = [m["id"] for m in app.refresh_feed()]
            self.assertIn("social:res1", ids)
            self.assertNotIn("social:nav1", ids)

    def test_attachment_guard_and_cli_smoke(self):
        self.assertTrue(is_safe_attachment_path("notes/screenshot.png"))
        self.assertFalse(is_safe_attachment_path("/tmp/api_secret_token.txt"))
        self.assertEqual(cli_main(["--smoke"]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
