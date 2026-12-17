"""Generic F1 UX ergonomics, compact schedule rendering, flexible sidebar budget, and 3-split layout."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any, Mapping, Sequence

PROMPT_NEWLINE_KEYS: tuple[str, ...] = (
    "\x1b[13;2u",
    "\x1b[27;2;13~",
    "s-enter",
    "c-j",
    "escape+enter",
)
PROMPT_SUBMIT_KEYS: tuple[str, ...] = ("\r", "enter")

CELL_SPOT_TIERS: tuple[tuple[str, str, int], ...] = (
    ("spot", "30x26", 15),
    ("spot", "22x20", 12),
    ("spot", "11x14", 9),
    ("spot", "11x10", 7),
)
SIDE_AVATAR_ROWS = 15
_WEEKDAYS_EN = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def handle_prompt_key(text: str, key: str) -> dict[str, Any]:
    """Insert newline on Shift+Enter / Ctrl+J; submit only on plain Enter."""
    if key in PROMPT_NEWLINE_KEYS:
        return {"action": "newline", "text": f"{text}\n", "submitted": False}
    if key in PROMPT_SUBMIT_KEYS:
        return {"action": "submit", "text": text, "submitted": True}
    return {"action": "noop", "text": text, "submitted": False}


@dataclass
class ScrollState:
    vertical_scroll: int = 0
    auto_follow_bottom: bool = True
    focus_area: str = "prompt"
    selected_idx: int | None = None
    has_scrollbar: bool = True


def handle_mouse_wheel(
    state: ScrollState,
    direction: str,
    *,
    max_offset: int,
    step: int = 3,
) -> ScrollState:
    """Scroll feed or prompt cleanly without shifting focus or selecting lines."""
    cap = max(0, int(max_offset))
    delta = max(1, int(step))
    d = str(direction or "").upper()
    if d == "SCROLL_UP":
        state.vertical_scroll = max(0, state.vertical_scroll - delta)
        state.auto_follow_bottom = state.vertical_scroll >= cap and cap == 0
    elif d == "SCROLL_DOWN":
        state.vertical_scroll = min(cap, state.vertical_scroll + delta)
        state.auto_follow_bottom = state.vertical_scroll >= cap
    return state


def render_compact_week_schedule(
    week_start: date,
    events_by_date: Mapping[date, Sequence[str]],
    holidays: Mapping[date, str] | None = None,
    *,
    omit_empty: bool = True,
) -> list[str]:
    """Render Mon-Sun schedule omitting empty days by default, or 1 line if all empty."""
    hols = holidays or {}
    week_end = week_start + timedelta(days=6)
    lines = [f"Week {week_start.isocalendar().week:02d} ({week_start:%m/%d} ~ {week_end:%m/%d})"]
    emitted = 0
    for off in range(7):
        d = week_start + timedelta(days=off)
        hol = hols.get(d)
        evs = list(events_by_date.get(d) or ())
        if not hol and not evs:
            if omit_empty:
                continue
            lines.append(f" {d:%m/%d}({_WEEKDAYS_EN[d.weekday()]}) | -")
            emitted += 1
            continue
        emitted += 1
        parts = ([f"[{hol}]"] if hol else []) + [str(e) for e in evs]
        lines.append(f" {d:%m/%d}({_WEEKDAYS_EN[d.weekday()]}) | " + " / ".join(parts))
    if omit_empty and emitted == 0:
        lines.append(" No scheduled events this week")
    return lines


def pick_helper_tier(
    active_count: int,
    width: int,
    spare_rows: int,
    *,
    max_rows: int | None = None,
) -> tuple[str, str, int] | None:
    """Pick largest helper spotlight tier fitting width/spare_rows/max_rows."""
    if active_count <= 0:
        return None
    for tier in CELL_SPOT_TIERS:
        _, size, rows = tier
        if max_rows is not None and rows > max_rows:
            continue
        w = int(size.split("x")[0])
        if w <= width and rows <= spare_rows:
            return tier
    return None


def compute_sidebar_layout(
    terminal_rows: int,
    room_count: int,
    calendar_lines: int,
    *,
    left_width: int = 40,
    right_avatar_shown: bool = False,
    has_active_helper: bool = False,
) -> dict[str, Any]:
    """Allocate sidebar rows with priority: calendar > room_list > side_avatar > helper_cell."""
    avail = max(0, int(terminal_rows) - 2)
    cal_rows = max(5, min(22, int(calendar_lines) + 2))
    compact_rooms = max(6, min(int(room_count) + 1, 8))
    normal_rooms = max(6, min(int(room_count) + 1, 12))

    side_avatar_rows = 0
    if not right_avatar_shown and (avail - compact_rooms - cal_rows) >= SIDE_AVATAR_ROWS:
        side_avatar_rows = SIDE_AVATAR_ROWS

    cell_spare = max(0, avail - normal_rooms - cal_rows - side_avatar_rows)
    max_cell_rows = 9 if side_avatar_rows > 0 else None
    helper_tier = pick_helper_tier(
        1 if has_active_helper else 0,
        left_width,
        cell_spare,
        max_rows=max_cell_rows,
    )
    rooms_used = compact_rooms if (side_avatar_rows > 0 and avail - normal_rooms - cal_rows < side_avatar_rows) else normal_rooms
    return {
        "cal_rows": cal_rows,
        "room_rows": rooms_used,
        "side_avatar_rows": side_avatar_rows,
        "helper_tier": helper_tier,
        "helper_rows": helper_tier[2] if helper_tier else 0,
    }


@dataclass
class LayoutModeState:
    search_visible: bool = False
    compose_visible: bool = False
    wide_manual: bool | None = None

    def wide_mode(self) -> bool:
        """Keep both search (Ctrl+F) and compose in 3-split center pane unless Ctrl+W overrides."""
        return self.wide_manual is True

    def open_search(self) -> bool:
        self.search_visible = True
        return self.wide_mode()

    def close_search(self) -> bool:
        self.search_visible = False
        self.wide_manual = None
        return self.wide_mode()

    def open_compose(self) -> bool:
        self.compose_visible = True
        return self.wide_mode()

    def close_compose(self) -> bool:
        self.compose_visible = False
        self.wide_manual = None
        return self.wide_mode()

    def toggle_wide(self) -> bool:
        self.wide_manual = False if self.wide_mode() else True
        return self.wide_mode()
