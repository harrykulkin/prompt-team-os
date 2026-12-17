"""Pluggable domain adapter protocol and error-isolated registry."""
from __future__ import annotations

import importlib
from typing import Any


class ConnectorPlugin:
    """Base adapter contract for external tools (work portals, calendars, issue trackers)."""

    name: str = "unnamed"

    def feed_items(self, ctx: dict[str, Any]) -> list[dict[str, Any]]:
        """Return optional feed messages (`id`, `_source`, `by`, `ts`, `text`)."""
        return []

    def handle_slash(self, cmd: str, arg: str, ctx: dict[str, Any]) -> dict[str, Any] | None:
        """Handle custom slash commands; return None if unhandled."""
        return None

    def compose_context(self, target: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any] | None:
        """Optionally contribute context snippets when composing a message to `target`."""
        return None


class PluginRegistry:
    """Loads and dispatches external ConnectorPlugin instances with fault isolation."""

    def __init__(self) -> None:
        self._plugins: list[ConnectorPlugin] = []

    @property
    def plugins(self) -> list[ConnectorPlugin]:
        return list(self._plugins)

    def register(self, plugin: ConnectorPlugin) -> None:
        if any(p.name == plugin.name for p in self._plugins):
            raise ValueError(f"Duplicate plugin name: {plugin.name}")
        self._plugins.append(plugin)

    def load_spec(
        self,
        dotted_spec: str,
        *,
        allowed_prefixes: tuple[str, ...] = ("plugins.",),
    ) -> ConnectorPlugin:
        """Import and instantiate `module.path:ClassName` strictly from allowed plugin prefixes."""
        if ":" not in dotted_spec:
            raise ValueError(f"Plugin spec must be module:ClassName, got {dotted_spec!r}")
        mod_name, cls_name = dotted_spec.split(":", 1)
        mod_clean = mod_name.strip()
        cls_clean = cls_name.strip()
        if not mod_clean or not cls_clean or ".." in mod_clean:
            raise ValueError(f"Unsafe plugin spec: {dotted_spec!r}")
        if allowed_prefixes and not any(mod_clean.startswith(pref) for pref in allowed_prefixes):
            raise ValueError(f"Plugin module {mod_clean!r} is outside allowed prefixes {allowed_prefixes}")
        mod = importlib.import_module(mod_clean)
        cls = getattr(mod, cls_clean)
        if not isinstance(cls, type) or not issubclass(cls, ConnectorPlugin):
            raise TypeError(f"{cls_clean!r} must inherit ConnectorPlugin")
        plugin = cls()
        self.register(plugin)
        return plugin

    def collect_feed_items(self, ctx: dict[str, Any]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for plugin in self._plugins:
            try:
                rows = plugin.feed_items(ctx) or []
            except Exception:
                continue
            for row in rows:
                if isinstance(row, dict) and row.get("text"):
                    item = dict(row)
                    item.setdefault("_source", f"plugin:{plugin.name}")
                    item.setdefault("by", plugin.name)
                    out.append(item)
        return out

    def dispatch_slash(self, cmd: str, arg: str, ctx: dict[str, Any]) -> dict[str, Any] | None:
        for plugin in self._plugins:
            try:
                res = plugin.handle_slash(cmd, arg, ctx)
            except Exception:
                continue
            if res is not None:
                return res
        return None

    def collect_compose_context(self, target: dict[str, Any], ctx: dict[str, Any]) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []
        for plugin in self._plugins:
            try:
                hit = plugin.compose_context(target, ctx)
            except Exception:
                continue
            if isinstance(hit, dict) and hit.get("summary"):
                hits.append(dict(hit, plugin=plugin.name))
        return hits
