"""Example third-party connector plugin keeping domain-specific code out of core."""
from __future__ import annotations

from typing import Any

from f1_tui.adapter import ConnectorPlugin


class ExampleConnectorPlugin(ConnectorPlugin):
    name = "example"

    def feed_items(self, ctx: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            {
                "id": "example:welcome",
                "by": "example-plugin",
                "ts": "2026-01-01T00:00:00+00:00",
                "text": "Example plugin connected (replace with your calendar or portal adapter).",
            }
        ]

    def handle_slash(self, cmd: str, arg: str, ctx: dict[str, Any]) -> dict[str, Any] | None:
        if cmd == "/example":
            return {"ok": True, "echo": arg or "pong"}
        return None

    def compose_context(self, target: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any] | None:
        name = str(target.get("name") or "").strip()
        if not name:
            return None
        return {"source": "example", "summary": f"Sample task context for {name}"}
