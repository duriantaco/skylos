"""Which values a stretch of C# may rewrite, whether or not it parses."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from . import vocabulary
from .declared import is_declaration, names_within
from .tokens import ASSIGN_OPERATORS, KEYWORDS, TokenSource

_STEP_OPERATORS = frozenset({"++", "--"})
_WRITE_OPERATORS = ASSIGN_OPERATORS | _STEP_OPERATORS
# Stands for every ``x["key"]`` in ``Changes.members``.
INDEXED = "[]"
_HARMLESS_BEFORE = frozenset({"==", "!="})
_HARMLESS_AFTER = frozenset({"==", "!=", "is", "switch"})
_JOIN_CALLS = (["string", ".", "Join"], ["String", ".", "Join"])


@dataclass
class Changes:
    """``written`` counts assignments per name, ``members`` holds member names
    assigned on any object, and ``touched`` the access paths whose object was
    handed out or had a method called that may change it."""

    written: Counter[str] = field(default_factory=Counter)
    members: set[str] = field(default_factory=set)
    touched: set[str] = field(default_factory=set)
    calls_self: bool = False
    calls_other: bool = False

    def include(self, other: Changes) -> None:
        self.written.update(other.written)
        self.members |= other.members
        self.touched |= other.touched
        self.calls_self |= other.calls_self
        self.calls_other |= other.calls_other

    def note_write(self, path: str, parent: str) -> None:
        if not parent:
            self.written[path] += 1
        elif path.endswith("]"):
            self.touched.add(parent)
            self.members.add(INDEXED)
        else:
            self.members.add(path.rsplit(".", 1)[-1])

    def note_call(self, path: str, parent: str, *, creates: bool) -> None:
        if not parent:
            self.calls_self |= not creates
        elif path.removeprefix(parent + ".") not in vocabulary.READ_METHODS:
            self.touched.add(parent)
            self.calls_other = True


def find_changes(
    source: TokenSource, first: int, last: int, skip: frozenset[int] = frozenset()
) -> Changes:
    changes = Changes()
    by_reference = _passed_by_reference(source, first, last)
    for index in range(first, last):
        token = source.tokens[index]
        if token.kind == "interpolated":
            for hole in source.holes(index):
                changes.include(find_changes(hole, 0, len(hole.tokens)))
        elif token.kind == "op":
            changes.written.update(_unpacked_into(source, first, index))
        elif token.text == "this":
            changes.calls_self |= _hands_out_this(source, index)
        elif _names_value(source, index) and index not in skip:
            _note_use(source, index, last, index in by_reference, changes)
    return changes


def _unpacked_into(source: TokenSource, first: int, index: int) -> list[str]:
    """``(a, b) = ...`` writes every name in the parentheses."""
    if source.tokens[index].text != "=" or index <= first:
        return []
    opening = source.opener(index - 1)
    return names_within(source, opening) if opening >= 0 else []


def _hands_out_this(source: TokenSource, index: int) -> bool:
    return [token.text for token in source.tokens[index + 1 : index + 2]] not in (
        [],
        ["."],
    )


def _names_value(source: TokenSource, index: int) -> bool:
    token = source.tokens[index]
    return (
        token.kind == "id"
        and token.text not in KEYWORDS
        and _starts_path(source, index)
    )


def _passed_by_reference(source: TokenSource, first: int, last: int) -> set[int]:
    """Indexes of names after ``out``/``ref``, declared there or not."""
    found = set()
    for index in range(first, last - 1):
        if source.tokens[index].text not in {"out", "ref"}:
            continue
        name = source.type_end(index + 1, last)
        declares = 0 <= name < last and source.tokens[name].kind == "id"
        found.add(name if declares else index + 1)
    return found


def _starts_path(source: TokenSource, index: int) -> bool:
    tokens = source.tokens
    if index == 0 or tokens[index - 1].text != ".":
        return True
    return index > 1 and tokens[index - 2].text == "this"


def _path_at(source: TokenSource, index: int, last: int) -> tuple[str, str, int]:
    """Path from a name on, the path before its last step, and the end."""
    tokens = source.tokens
    path, parent = tokens[index].text, ""
    index += 1
    while index < last:
        step = index
        while step < last - 1 and tokens[step].text in {"!", "?"}:
            step += 1
        if tokens[step].text == "." and step + 1 < last:
            parent, path = path, f"{path}.{tokens[step + 1].text}"
            index = step + 2
        elif tokens[step].text == "[" and step in source.closers:
            close = source.closers[step]
            key = "*" if close != step + 2 else tokens[step + 1].text
            parent, path = path, f"{path}[{key}]"
            index = close + 1
        else:
            break
    return path, parent, index


def _note_use(
    source: TokenSource, index: int, last: int, by_reference: bool, changes: Changes
) -> None:
    path, parent, end = _path_at(source, index, last)
    before = source.tokens[index - 1].text if index else ""
    after = _following(source, end, last)
    written = by_reference or before in _STEP_OPERATORS or after in _WRITE_OPERATORS
    if written or (not parent and is_declaration(source, index)):
        changes.note_write(path, parent)
    elif after == "(":
        changes.note_call(path, parent, creates=before == "new")
    elif not _is_harmless(source, index, before, after):
        changes.touched.add(path)


def _following(source: TokenSource, end: int, last: int) -> str:
    """The token after a path, past the type arguments of a generic call."""
    after = source.tokens[end].text if end < last else ""
    if after == "<":
        generic = source.generics_end(end, last)
        if 0 <= generic < last and source.tokens[generic].text == "(":
            return "("
    return after


def _is_harmless(source: TokenSource, index: int, before: str, after: str) -> bool:
    """A bare mention that neither keeps nor changes the object."""
    if before in _HARMLESS_BEFORE or after in _HARMLESS_AFTER:
        return True
    if after == ":" and before in {"(", ","}:
        return True
    if before == "in":
        return index > 1 and source.tokens[index - 2].kind == "id"
    return after in {",", ")"} and _is_join_argument(source, index)


def _is_join_argument(source: TokenSource, index: int) -> bool:
    tokens = source.tokens
    for opening in range(index - 1, 2, -1):
        if source.closers.get(opening, -1) > index:
            called = [token.text for token in tokens[opening - 3 : opening]]
            return called in _JOIN_CALLS
    return False
