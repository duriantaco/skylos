"""``System.Random`` used to make a password, a token or a key."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from ._statements import _masked_code, _matching_paren
from .request_text import carried_code
from .secret_flow import assignments
from .secret_names import is_secret_name, stored_as

_RANDOM = r"(?:System\s*\.\s*)?Random"
_DRAW_RE = re.compile(
    rf"(?<![\w.])(?:new\s+{_RANDOM}\s*\([^()]*(?:\([^()]*\))?[^()]*\)"
    rf"|{_RANDOM}\s*\.\s*Shared|(?:this\s*\.\s*)?(?P<owner>@?[A-Za-z_]\w*))"
    r"\s*\.\s*(?P<method>Next|NextInt64|NextDouble|NextSingle|NextBytes|GetItems)"
    r"\s*(?:<[^;{}()]*>)?\s*\("
)
_MADE_RE = re.compile(rf"\s*(?:new\s+{_RANDOM}\s*\(|{_RANDOM}\s*\.\s*Shared\b)")
_TARGET_TYPED_RE = re.compile(r"\s*new\s*\(")
_ADDED_RE = re.compile(
    r"^\s*(?P<name>@?[A-Za-z_]\w*)\s*\.\s*(?:Add|AddRange|Append|AppendFormat|"
    r"Insert|Enqueue|Push)\s*\("
)
_INDEXED_RE = re.compile(r"(?P<new>\bnew\s+)?(?P<name>[A-Za-z_]\w*)\s*\[\s*\Z")
_SHUFFLE_RE = re.compile(r"\b(?:OrderBy|OrderByDescending|ThenBy|Sort)\s*\(")
# Calls whose result is made of the characters or numbers they are given.
_KEEPING_CALLS = frozenset(
    {
        "Abs", "Aggregate", "Append", "AppendFormat", "Add", "AddRange", "Concat",
        "ElementAt", "Enqueue", "Floor", "Format", "GetBytes", "GetItems",
        "GetString", "Insert", "Join", "Next", "NextBytes", "NextDouble", "NextInt64",
        "NextSingle", "PadLeft", "PadRight", "Push", "Range", "Repeat", "Replace",
        "Select", "ToArray", "ToBase64String", "ToChar", "ToCharArray",
        "ToHexString", "ToHexStringLower", "ToInt32", "ToList", "ToLower",
        "ToLowerInvariant", "ToString", "ToUpper", "ToUpperInvariant", "Trim",
        "TrimEnd", "await", "return", "string",
    }
)  # fmt: skip


class WeakRandom:
    """One method. ``derived`` maps a variable to the place of the draw that
    its value was made from."""

    def __init__(
        self, field_types: dict[str, set[str]], params: dict[str, str]
    ) -> None:
        self._fields = field_types
        self._generators = {name for name, kind in params.items() if kind == "Random"}
        self._known = set(params)
        self._derived: dict[str, int] = {}

    def findings(
        self,
        statements: list[tuple[int, str]],
        method: str,
        is_native: Callable[[str], bool],
        *,
        returns_value: bool,
    ) -> Iterator[int]:
        if not is_native("Random"):
            return
        codes = [(offset, _masked_code(text)) for offset, text in statements]
        for offset, code in codes * 2:
            self._read_generators(code)
            self._read_values(offset, code)
            self._read_buffers(offset, code)
        names_secret = is_secret_name(method)
        unnamed = "return" if returns_value else ""
        for offset, code in codes:
            for target, origin in self._stored(offset, code, unnamed):
                if is_secret_name(target) or (names_secret and target == "return"):
                    yield origin

    def _stored(
        self, offset: int, code: str, unnamed: str = ""
    ) -> Iterator[tuple[str, int]]:
        for position, origin in self._drawn(offset, code):
            target = stored_as(code, position)
            yield unnamed if target is None else target, origin

    def _read_generators(self, code: str) -> None:
        for assigned in assignments(code):
            self._known.add(assigned.name)
            if _MADE_RE.match(assigned.value) or (
                assigned.type in {"Random", "System.Random"}
                and _TARGET_TYPED_RE.match(assigned.value)
            ):
                self._generators.add(assigned.name)

    def _read_values(self, offset: int, code: str) -> None:
        added = _ADDED_RE.match(code)
        for stored, origin in self._stored(offset, code):
            target = added.group("name") if added else stored
            if target and target != "return":
                self._derived.setdefault(target.lstrip("@"), origin)

    def _read_buffers(self, offset: int, code: str) -> None:
        for draw in self._draws(code):
            if draw.group("method") == "NextBytes":
                close = _matching_paren(code, draw.end() - 1)
                buffer = re.match(r"@?[A-Za-z_]\w*", code[draw.end() : close].strip())
                if buffer:
                    self._derived.setdefault(buffer.group(), offset + draw.start())

    def _draws(self, code: str) -> Iterator[re.Match[str]]:
        for match in _DRAW_RE.finditer(code):
            owner = (match.group("owner") or "").lstrip("@")
            if not owner or self._is_generator(owner):
                yield match

    def _is_generator(self, name: str) -> bool:
        if name in self._generators:
            return True
        return name not in self._known and "Random" in self._fields.get(name, ())

    def _drawn(self, offset: int, code: str) -> Iterator[tuple[int, int]]:
        """(position, place of the draw) of random values in ``code``."""
        code = carried_code(code, _KEEPING_CALLS)
        hidden = [
            (match.end(), _matching_paren(code, match.end() - 1))
            for match in _SHUFFLE_RE.finditer(code)
        ]
        found = [(draw.start(), offset + draw.start()) for draw in self._draws(code)]
        for name, origin in self._derived.items():
            mentions = re.finditer(rf"(?<![\w.])@?{re.escape(name)}\b", code)
            found.extend((match.start(), origin) for match in mentions)
        for position, origin in found:
            if any(start <= position < end for start, end in hidden):
                continue
            picked = _INDEXED_RE.search(code[:position])
            if picked is None or not _only_sized_or_chosen(picked):
                yield position, origin


def _only_sized_or_chosen(picked: re.Match[str]) -> bool:
    """``new byte[random.Next(n)]`` is filled later, and
    ``apiKeys[random.Next(n)]`` takes a secret that was made elsewhere."""
    name = picked.group("name")
    return (
        picked.group("new") is not None
        or is_secret_name(name)
        or is_secret_name(name.removesuffix("s"))
    )
