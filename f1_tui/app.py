"""Generic F1 TUI controller with plugin dispatch, relax/social feeds, and smoke CLI."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import os
import re
from typing import Any

from f1_tui.adapter import PluginRegistry
from f1_tui.config import AppConfig, load_config
from f1_tui.decision_card import approve_in_terminal, is_decision_message
from f1_tui.relax_feed import load_relax_feed_items, load_social_feed_items, poll_feeds
from f1_tui.ui_behavior import (
    LayoutModeState,
    ScrollState,
    compute_sidebar_layout,
    handle_mouse_wheel,
    handle_prompt_key as _dispatch_prompt_key,
    render_compact_week_schedule,
)

_SECRET_PATH_RE = re.compile(r"(token|secret|password|passwd|credential|private[_-]?key|\.env)", re.I)


def is_safe_attachment_path(path: str, base_dir: str | None = None) -> bool:
    """Reject attachment paths with traversal, symlinks, null bytes, or secret-like names."""
    raw = str(path or "")
    if not raw or "\x00" in raw:
        return False
    norm = raw.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if not parts or ".." in parts:
        return False
    name = parts[-1]
    if _SECRET_PATH_RE.search(name):
        return False
    if os.path.islink(raw):
        return False
    if base_dir is not None:
        base_real = os.path.realpath(base_dir)
        target_real = os.path.realpath(os.path.join(base_real, norm) if not os.path.isabs(raw) else raw)
        try:
            if os.path.commonpath([base_real, target_real]) != base_real:
                return False
        except ValueError:
            return False
    return True


class GenericF1App:
    """Headless-friendly F1 feed & command orchestrator for the public starter kit."""

    def __init__(self, config: AppConfig | None = None, *, registry: PluginRegistry | None = None) -> None:
        self.config = config or load_config()
        self.registry = registry or PluginRegistry()
        if not self.registry.plugins:
            for spec in self.config.plugins:
                try:
                    self.registry.load_spec(spec)
                except Exception:
                    pass
        self.chat_messages: list[dict[str, Any]] = []
        self.relax_enabled = True
        self.social_enabled = True
        self.display_messages: list[dict[str, Any]] = []
        self.status_message = ""
        self.show_scrollbars = True
        self.feed_scroll = ScrollState(focus_area="prompt")
        self.prompt_scroll = ScrollState(focus_area="prompt")
        self.layout_mode = LayoutModeState()

    def _ctx(self) -> dict[str, Any]:
        return {
            "workspace_dir": self.config.workspace_dir,
            "gate_url": self.config.gate_url,
            "actors": self.config.actors,
        }

    def add_chat_message(self, msg: dict[str, Any]) -> None:
        row = dict(msg)
        row.setdefault("_source", "chat")
        row.setdefault("ts", datetime.now(timezone.utc).isoformat(timespec="seconds"))
        row["is_decision"] = is_decision_message(row)
        self.chat_messages.append(row)

    def refresh_feed(self) -> list[dict[str, Any]]:
        merged: list[dict[str, Any]] = list(self.chat_messages)
        if self.relax_enabled:
            merged.extend(load_relax_feed_items(self.config.workspace_dir))
        if self.social_enabled:
            merged.extend(load_social_feed_items(self.config.workspace_dir))
        merged.extend(self.registry.collect_feed_items(self._ctx()))
        merged.sort(key=lambda m: str(m.get("ts") or ""))
        self.display_messages = merged
        return list(self.display_messages)

    def refresh_relax_feeds(self, *, force: bool = False, fetcher=None) -> dict[str, Any]:
        return poll_feeds(
            self.config.workspace_dir,
            feeds=self.config.feeds,
            force=force,
            fetcher=fetcher,
        )

    def approve_selected_decision(self, decision_id: str, opt_id: str = "A") -> dict[str, Any]:
        return approve_in_terminal(self.config.gate_url, decision_id, opt_id=opt_id)

    def handle_prompt_key(self, text: str, key: str) -> dict[str, Any]:
        return _dispatch_prompt_key(text, key)

    def handle_wheel(self, target: str, direction: str, *, max_offset: int, step: int = 3) -> ScrollState:
        state = self.prompt_scroll if target == "prompt" else self.feed_scroll
        return handle_mouse_wheel(state, direction, max_offset=max_offset, step=step)

    def wide_mode(self) -> bool:
        return self.layout_mode.wide_mode()

    def toggle_wide(self) -> bool:
        return self.layout_mode.toggle_wide()

    def open_search(self) -> bool:
        return self.layout_mode.open_search()

    def close_search(self) -> bool:
        return self.layout_mode.close_search()

    def open_compose(self) -> bool:
        return self.layout_mode.open_compose()

    def close_compose(self) -> bool:
        return self.layout_mode.close_compose()

    def render_week_schedule(self, week_start, events_by_date, holidays=None, *, omit_empty: bool = True) -> list[str]:
        return render_compact_week_schedule(week_start, events_by_date, holidays, omit_empty=omit_empty)

    def compute_sidebar_layout(
        self,
        terminal_rows: int,
        room_count: int,
        calendar_lines: int,
        *,
        left_width: int = 40,
        right_avatar_shown: bool = False,
        has_active_helper: bool = False,
    ) -> dict[str, Any]:
        return compute_sidebar_layout(
            terminal_rows,
            room_count,
            calendar_lines,
            left_width=left_width,
            right_avatar_shown=right_avatar_shown,
            has_active_helper=has_active_helper,
        )

    def handle_slash(self, raw_cmd: str) -> dict[str, Any]:
        parts = str(raw_cmd or "").strip().split(None, 1)
        if not parts or not parts[0].startswith("/"):
            return {"handled": False}
        cmd = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        if cmd == "/help":
            self.status_message = "Commands: /feed [on|off], /social [on|off], /decide <id>, /plugins"
            return {"handled": True, "status": self.status_message}
        if cmd == "/feed":
            self.relax_enabled = (arg.lower() == "on") if arg.lower() in ("on", "off") else (not self.relax_enabled)
            self.refresh_feed()
            self.status_message = f"relax_feed={'on' if self.relax_enabled else 'off'}"
            return {"handled": True, "relax_enabled": self.relax_enabled}
        if cmd == "/social":
            self.social_enabled = (arg.lower() == "on") if arg.lower() in ("on", "off") else (not self.social_enabled)
            self.refresh_feed()
            self.status_message = f"social_feed={'on' if self.social_enabled else 'off'}"
            return {"handled": True, "social_enabled": self.social_enabled}
        if cmd == "/decide":
            res = self.approve_selected_decision(arg or "demo-1")
            self.status_message = res["url"]
            return {"handled": True, **res}
        if cmd == "/plugins":
            names = [p.name for p in self.registry.plugins]
            self.status_message = f"plugins={names}"
            return {"handled": True, "plugins": names}

        plugin_res = self.registry.dispatch_slash(cmd, arg, self._ctx())
        if plugin_res is not None:
            return {"handled": True, "plugin_result": plugin_res}
        return {"handled": False}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generic F1 TUI runner")
    parser.add_argument("--smoke", action="store_true", help="Run a non-interactive smoke check and exit 0")
    args = parser.parse_args(argv)
    if args.smoke:
        app = GenericF1App()
        app.add_chat_message({"id": "smoke-1", "by": "desk", "text": "[DECISION REQUIRED] Deploy starter config?"})
        feed = app.refresh_feed()
        res = app.approve_selected_decision("smoke-1")
        assert len(feed) >= 1 and res["blocked"] is True
        print(f"F1_TUI_SMOKE_OK messages={len(feed)} plugins={len(app.registry.plugins)}")
        return 0
    print("Use --smoke or integrate GenericF1App into your terminal UI.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
