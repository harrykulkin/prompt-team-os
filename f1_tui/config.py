"""Environment and JSON configuration loader for f1_tui."""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AppConfig:
    workspace_dir: Path
    gate_url: str = "http://127.0.0.1:8787/gate/decide"
    exec_url: str = "http://127.0.0.1:8787/gate/exec"
    actors: tuple[str, ...] = ("DevBot", "OpsBot")
    feeds: tuple[dict[str, str], ...] = (
        {"name": "HNFrontpage", "url": "https://hnrss.org/frontpage"},
    )
    plugins: tuple[str, ...] = ()
    social_channels: dict[str, dict[str, str]] = field(default_factory=dict)


def _parse_env_feeds(raw: str) -> tuple[dict[str, str], ...]:
    items: list[dict[str, str]] = []
    for chunk in str(raw or "").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "|" in chunk:
            name, url = chunk.split("|", 1)
            items.append({"name": name.strip() or "RSS", "url": url.strip()})
        else:
            items.append({"name": "RSS", "url": chunk})
    return tuple(items)


def load_config(
    config_path: str | Path | None = None,
    *,
    workspace_dir: str | Path | None = None,
) -> AppConfig:
    """Load config from JSON file and environment overrides with safe generic defaults."""
    ws = Path(workspace_dir or os.environ.get("WORKSPACE_DIR") or "./workspace").resolve()
    raw: dict[str, Any] = {}
    candidate = Path(config_path) if config_path else (ws / "config.json")
    if candidate.is_file():
        try:
            loaded = json.loads(candidate.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                raw = loaded
        except (OSError, ValueError):
            raw = {}

    gate = raw.get("decision_gate") if isinstance(raw.get("decision_gate"), dict) else {}
    gate_url = os.environ.get("GATE_URL") or str(gate.get("base_url") or "http://127.0.0.1:8787/gate/decide")
    exec_url = os.environ.get("EXEC_URL") or str(gate.get("exec_url") or "http://127.0.0.1:8787/gate/exec")

    actors_raw = raw.get("actors")
    actors = tuple(str(a).strip() for a in actors_raw if str(a).strip()) if isinstance(actors_raw, list) else ("DevBot", "OpsBot")

    env_feeds = os.environ.get("RELAX_FEED_URLS", "").strip()
    if env_feeds:
        feeds = _parse_env_feeds(env_feeds)
    elif isinstance(raw.get("feeds"), list):
        feeds = tuple(
            {"name": str(f.get("name") or "RSS"), "url": str(f.get("url") or "").strip()}
            for f in raw["feeds"]
            if isinstance(f, dict) and str(f.get("url") or "").strip()
        )
    else:
        feeds = ({"name": "HNFrontpage", "url": "https://hnrss.org/frontpage"},)

    plugins_raw = raw.get("plugins")
    plugins = tuple(str(p).strip() for p in plugins_raw if str(p).strip()) if isinstance(plugins_raw, list) else ()
    social = raw.get("social_channels") if isinstance(raw.get("social_channels"), dict) else {}
    return AppConfig(
        workspace_dir=ws,
        gate_url=gate_url,
        exec_url=exec_url,
        actors=actors,
        feeds=feeds,
        plugins=plugins,
        social_channels=social,
    )
