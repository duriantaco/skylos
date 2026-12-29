"""Draw the graves for a terminal and as one page that can be shared."""

from __future__ import annotations

import datetime as dt
import html
import json
import re
from collections.abc import Iterator
from importlib.resources import files
from pathlib import Path

from skylos.graveyard.dig import Grave
from skylos.graveyard.history import PAGE_MARKER

STONE_WIDTH = 30
_ROOM_PER_STONE = STONE_WIDTH + 3
_STONES_ON_SCREEN = 3
_STONES_IN_PICTURE = 5
_LISTED = 15
_NAME_WIDTH = 38
_MIN_PLACE_WIDTH = 16


def _life(grave: Grave) -> str:
    if grave.died:
        return f"{grave.born[:4]} - {grave.died[:4]}"
    return f"since {grave.born[:4]}" if grave.born else "date unknown"


def _wrapped(text: str, width: int) -> list[str]:
    rows = [""]
    for word in text.split():
        if len(rows[-1]) + len(word) + 1 > width:
            rows.append("")
        rows[-1] = f"{rows[-1]} {word}".strip()
    return rows


def stone(grave: Grave) -> list[str]:
    inner = STONE_WIDTH - 4
    name = grave.name if len(grave.name) <= inner else grave.name[: inner - 3] + "..."
    words = [*_wrapped(grave.epitaph, inner), ""][:2]
    body = ["R.I.P.", "", name, _life(grave), "", *words]
    rows = ["  " + "_" * (inner - 1), " /" + " " * inner + "\\"]
    rows += [f"|{row.center(STONE_WIDTH - 2)}|" for row in body]
    rows.append(f"|{'_' * (STONE_WIDTH - 2)}|")
    return [row.ljust(STONE_WIDTH) for row in rows]


def front_row(graves: list[Grave], count: int) -> list[Grave]:
    """As many different stories as there are, code that was once used first."""
    seen, first, later = set(), [], []
    for grave in sorted(graves, key=lambda grave: not grave.died):
        story = re.sub(r"\d+", "", grave.epitaph)
        (later if story in seen else first).append(grave)
        seen.add(story)
    return sorted((first + later)[:count], key=graves.index)


def printable(words: str) -> str:
    """Without the control characters that a file name can hold and a terminal obeys."""
    return "".join(char if char.isprintable() else "?" for char in words)


def _fitted_place(grave: Grave, room: int) -> str:
    room = max(room, _MIN_PLACE_WIDTH)
    place = printable(f"{grave.path}:{grave.line}")
    return place if len(place) <= room else "..." + place[3 - room :]


def _month(day: str | None) -> str:
    return dt.date.fromisoformat(day).strftime("%b %Y") if day else "unknown"


def _table(graves: list[Grave], columns: int) -> Iterator[str]:
    listed = graves[:_LISTED]
    wide = min(_NAME_WIDTH, max(len(grave.name) for grave in listed))
    head = f"  {'':{wide}s}  {'introduced':10s}  {'last used':9s}  {'dead for':9s}"
    yield head.rstrip()
    for grave in listed:
        last = "never" if grave.never else _month(grave.died)
        row = (
            f"  {grave.name[:_NAME_WIDTH]:{wide}s}  {_month(grave.born):10s}  "
            f"{last:9s}  {grave.dead_for or 'unknown':9s}  "
        )
        yield row + _fitted_place(grave, columns - len(row))
    if len(graves) > len(listed):
        yield f"  and {len(graves) - len(listed)} more on the page"


def _notes(graves: list[Grave], without_stone: int) -> Iterator[str]:
    total = sum(grave.lines for grave in graves)
    them = "it" if len(graves) == 1 else "them"
    yield (
        f"  {len(graves)} dead, {total:,} lines. "
        f"Nothing in this repository uses {them}, tests aside."
    )
    if without_stone:
        yield (
            f"  {without_stone} more look unused but got no stone, because something "
            "might still reach them. See: skylos ."
        )
    never = sum(grave.never for grave in graves)
    if never:
        were, those = ("was", "it") if never == 1 else ("were", "those")
        yield (
            f"  {never} {were} never used. Some frameworks call code by its name, "
            f"so check {those} first."
        )
    yield "  If other people import this project, they may use some of it. Look before you delete."


def terminal_text(
    name: str, graves: list[Grave], without_stone: int, columns: int
) -> str:
    fit = min(_STONES_ON_SCREEN, max(1, (columns + 1) // _ROOM_PER_STONE))
    stones = [stone(grave) for grave in front_row(graves, fit)]
    rows = ["", f"  The graveyard of {printable(name)}", ""]
    rows += ["  " + "   ".join(row).rstrip() for row in zip(*stones, strict=True)]
    rows += ["", *_table(graves, columns), "", *_notes(graves, without_stone)]
    return "\n".join(rows)


def page_html(name: str, graves: list[Grave], today: str) -> str:
    data = {
        "repo": name,
        "today": today,
        "graves": [grave.as_dict() for grave in graves],
        "front": [graves.index(g) for g in front_row(graves, _STONES_IN_PICTURE)],
    }
    text = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")
    template = files("skylos.graveyard").joinpath("page.html").read_text("utf-8")
    title = html.escape(f"The graveyard of {name}")
    return template.replace("__TITLE__", title).replace("__DATA__", text)


def is_our_page(path: Path) -> bool:
    try:
        return PAGE_MARKER in path.read_text("utf-8", "replace")[:2000]
    except OSError:
        return False
