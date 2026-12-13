"""Facts about text put together from pieces: ``+``, ``$"..."`` and paths."""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

from .facts import (
    APP_ROOT,
    CONTAINED,
    DOTLESS,
    FIXED,
    FOLDER,
    LEAF,
    NAMED,
    NONE,
    OPENS_FILE,
    PATH,
    Facts,
    is_fixed,
)

_SEPARATOR_RE = re.compile(r"[/\\]+")
_DRIVE_RE = re.compile(r"[A-Za-z]:")
_NAME_PART_RE = re.compile(r"[\w-]+")
# A backslash may begin ``\u002e``, which is a dot.
_NO_DOTS_RE = re.compile(r"[^.\\]*")
_PARENT_STEP = ".."


@dataclass(frozen=True)
class Piece:
    """``separator`` marks a piece that is only ``/`` or ``\\``; ``climbs`` one
    that may hold ``..``; ``trusted`` unknown text without request data;
    ``written`` the text itself, where the program spells it out."""

    facts: Facts
    separator: bool = False
    climbs: bool = False
    trusted: bool = False
    written: str | None = None


_EMPTY = Piece(FIXED)


def text_piece(text: str) -> Piece:
    return Piece(
        text_facts(text),
        separator=bool(_SEPARATOR_RE.fullmatch(text)),
        climbs=_PARENT_STEP in text,
        written=text,
    )


def text_facts(text: str) -> Facts:
    """Facts about text written in the program, without its quotes."""
    if not _names_something(text):
        return FIXED
    ends_folder = _SEPARATOR_RE.fullmatch(text[-1:]) is not None
    return FIXED | ({NAMED, FOLDER} if ends_folder else {NAMED})


def _names_something(text: str) -> bool:
    steps: list[str] = []
    for step in _SEPARATOR_RE.split(text):
        if step == _PARENT_STEP:
            steps = steps[:-1]
        elif step not in {"", "."} and not _DRIVE_RE.fullmatch(step):
            steps.append(step)
    return bool(steps)


def joined_text(pieces: list[Piece]) -> Facts:
    """``a + b`` and ``$"{a}{b}"``. A folder has to end in a separator here:
    ``root + "/"``; ``root`` alone also begins ``/srv-other``."""
    pieces = _dotless_inside(pieces)
    facts = _common(pieces)
    last = pieces[-1]
    if FOLDER in last.facts or (last.separator and _is_named(pieces)):
        facts |= {FOLDER}
    if LEAF in last.facts and FOLDER in joined_text(pieces[:-1] or [_EMPTY]):
        facts |= _file_in(pieces[:-1])
    return facts


def _dotless_inside(pieces: list[Piece]) -> list[Piece]:
    """``"list_" + name.Replace(".", "") + ".csv"``: text without dots cannot
    step up, nor begin another path behind a folder or the start of a name. Only
    one later piece may hold dots; two could meet around empty text."""
    first = next((i for i, item in enumerate(pieces) if DOTLESS in item.facts), 0)
    if not first or sum(map(_may_hold_dots, pieces[first:])) > 1:
        return pieces
    start = pieces[:first]
    if FOLDER not in joined_text(start) and not all(map(_is_part_of_name, start)):
        return pieces
    return [
        replace(item, facts=item.facts | CONTAINED) if DOTLESS in item.facts else item
        for item in pieces
    ]


def _may_hold_dots(piece: Piece) -> bool:
    if DOTLESS in piece.facts:
        return False
    return piece.written is None or not _NO_DOTS_RE.fullmatch(piece.written)


def _is_part_of_name(piece: Piece) -> bool:
    return (
        piece.written is not None and _NAME_PART_RE.fullmatch(piece.written) is not None
    )


def joined_path(pieces: list[Piece]) -> Facts:
    """``Path.Combine(a, b)``, which adds no separator at the end."""
    facts = _common(pieces)
    if FOLDER in pieces[-1].facts:
        facts |= {FOLDER}
    if LEAF in pieces[-1].facts:
        facts |= _file_in(pieces[:-1])
    return facts


def _file_in(folder: list[Piece]) -> Facts:
    """One name below ``folder``, if that is a folder the program chose."""
    inside = _stays_inside(folder) and _is_named(folder)
    return frozenset({OPENS_FILE}) if inside else NONE


def _common(pieces: list[Piece]) -> Facts:
    facts = NONE
    if all(is_fixed(piece.facts) for piece in pieces):
        facts = FIXED
    elif _stays_inside(pieces):
        facts = CONTAINED
    if not _is_named(pieces):
        return facts | (pieces[0].facts & {APP_ROOT})
    if any(NAMED in piece.facts for piece in pieces):
        facts |= {NAMED}
    return facts


def _stays_inside(pieces: list[Piece]) -> bool:
    """Every piece keeps its folder and nothing steps up after the first one
    that came from the request."""
    from_request = False
    for piece in pieces:
        if PATH not in piece.facts and not piece.trusted:
            return False
        if from_request and piece.climbs:
            return False
        from_request |= PATH in piece.facts and not is_fixed(piece.facts)
    return True


def _is_named(pieces: list[Piece]) -> bool:
    """The text names a folder of its own, other than the application's."""
    named = False
    for piece in pieces:
        if piece.climbs:
            named = NAMED in piece.facts
        elif NAMED in piece.facts or not (
            is_fixed(piece.facts) or APP_ROOT in piece.facts
        ):
            named = True
    return named
