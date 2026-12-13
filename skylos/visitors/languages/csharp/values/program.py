"""What one C# file says about its types and their fields and properties."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, replace
from functools import cached_property

from . import vocabulary
from .changes import Changes, find_changes
from .declared import declared_names
from .parser import Expressions
from .tokens import TokenSource, Unparsed

_KEYWORD_TYPES = {
    "bool": "System.Boolean",
    "byte": "System.Byte",
    "decimal": "System.Decimal",
    "double": "System.Double",
    "float": "System.Single",
    "int": "System.Int32",
    "long": "System.Int64",
    "nint": "System.IntPtr",
    "nuint": "System.UIntPtr",
    "sbyte": "System.SByte",
    "short": "System.Int16",
    "string": "System.String",
    "uint": "System.UInt32",
    "ulong": "System.UInt64",
    "ushort": "System.UInt16",
}
_FRAMEWORK_NAMES = frozenset(vocabulary.FRAMEWORK_TYPES.values())
# Common enough as a project class name that the import has to be visible.
_IMPORT_REQUIRED = frozenset({"Version"})
_MEMBER_MODIFIERS = frozenset(
    """abstract const extern file internal new override partial private protected
    public readonly required sealed static unsafe virtual volatile""".split()
)
_PARENT_STEP = ".."


@dataclass(frozen=True)
class Member:
    """A field or property; ``first`` to ``last`` are its value's tokens."""

    name: str
    type: str
    mods: frozenset[str]
    index: int
    first: int
    last: int
    is_property: bool = False
    settable: bool = False

    @property
    def is_private(self) -> bool:
        return not self.mods & {"internal", "protected", "public"}


class Program:
    def __init__(self, source, masked, classes, aliases, project_types) -> None:
        self.source = source
        self.classes = classes
        self._masked = masked
        self._aliases = aliases
        self._project_types = project_types
        self._alias_names = frozenset(
            re.findall(r"\busing\s+([A-Za-z_]\w*)\s*=", masked)
        )
        class_names = frozenset(info.name for info in classes)
        self.enums = (
            frozenset(re.findall(r"\benum\s+([A-Za-z_]\w*)", masked)) - class_names
        )
        delegates = re.findall(
            r"\bdelegate\s+[^;(]*?(\w+)\s*(?:<[^;(]*>)?\s*\(", masked
        )
        self._declared_types = class_names | self.enums | frozenset(delegates)
        self._imports_system = bool(
            re.search(r"\busing\s+(?:global\s*::\s*)?System\s*;", masked)
        )
        self._members: dict[int, dict[str, Member]] = {}
        self.member_facts: dict[tuple[int, str], frozenset[str]] = {}

    @cached_property
    def expressions(self) -> Expressions:
        return Expressions(self.source)

    @cached_property
    def declared_names(self) -> Counter[str]:
        return declared_names(self.expressions, 0, len(self.expressions.tokens))

    @cached_property
    def writes_parent_steps(self) -> bool:
        """Some text in this file holds ``..``, so a constant might too."""
        return any(
            token.kind not in {"id", "op"} and _PARENT_STEP in token.text
            for token in self.expressions.tokens
        )

    @cached_property
    def changes(self) -> Changes:
        """Everything the file changes, except the values members start with."""
        started = {
            member.index
            for info in self.classes
            for member in self.members(info).values()
        }
        return find_changes(
            self.expressions, 0, len(self.expressions.tokens), frozenset(started)
        )

    def framework(self, text: str) -> str:
        """Full name of the framework type ``text`` refers to, or ""."""
        text = re.sub(r"<.*>|[\s@]", "", text, flags=re.DOTALL).removesuffix("?")
        if text in _KEYWORD_TYPES:
            return _KEYWORD_TYPES[text]
        text = self._expanded(text)
        if "." in text:
            known = text in _FRAMEWORK_NAMES and text not in self._project_types
            return text if known else ""
        hidden = text in self._declared_types or text in self._alias_names
        if hidden or (text in _IMPORT_REQUIRED and not self._imports_system):
            return ""
        return vocabulary.FRAMEWORK_TYPES.get(text, "")

    def _expanded(self, text: str) -> str:
        seen: set[str] = set()
        while not text.startswith("global::"):
            first, dot, rest = text.partition(".")
            if first not in self._aliases or first in seen:
                return text
            seen.add(first)
            text = self._aliases[first] + dot + rest
        return text.removeprefix("global::")

    def is_plain(self, type_text: str) -> bool:
        """Numbers, dates, GUIDs and this file's enums cannot carry text."""
        text = type_text.strip().removesuffix("?")
        if text.endswith("]"):
            return False
        return (
            self.framework(text) in vocabulary.PLAIN_VALUE_TYPES
            or text in {"nint", "nuint"}
            or text in self.enums
        )

    def owner_at(self, position: int):
        around = [info for info in self.classes if info.open < position < info.close]
        return max(around, key=lambda info: info.open, default=None)

    def unique_class(self, name: str):
        found = [info for info in self.classes if info.name == name]
        return found[0] if len(found) == 1 else None

    def is_interface(self, info) -> bool:
        return bool(re.search(rf"\binterface\s+{re.escape(info.name)}\b", self._masked))

    def members(self, info) -> dict[str, Member]:
        if info.open not in self._members:
            first, last = self.expressions.span(info.open + 1, info.close)
            try:
                found = list(_class_members(self.expressions, first, last))
            except Unparsed:
                found = []
            names = Counter(member.name for member in found)
            self._members[info.open] = {
                member.name: member for member in found if names[member.name] == 1
            }
        return self._members[info.open]


def _class_members(source: TokenSource, index: int, last: int) -> Iterator[Member]:
    tokens = source.tokens
    while index < last:
        while index < last and tokens[index].text == "[":
            index = source.closer(index) + 1
        first = index
        while index < last and tokens[index].text in _MEMBER_MODIFIERS:
            index += 1
        mods = frozenset(token.text for token in tokens[first:index])
        member = _member(source, index, last)
        if member is None:
            index = _member_end(source, index, last)
        else:
            yield replace(member, mods=mods)
            index = member.last + (
                member.last < last and tokens[member.last].text == ";"
            )


def _member(source: TokenSource, start: int, last: int) -> Member | None:
    """The field or property whose type begins at ``start``."""
    tokens = source.tokens
    name = source.type_end(start, last)
    if not start < name < last - 1 or tokens[name].kind != "id":
        return None
    described = Member(
        name=tokens[name].text,
        type="".join(token.text for token in tokens[start:name]),
        mods=frozenset(),
        index=name,
        first=name + 1,
        last=name + 1,
        is_property=tokens[name + 1].text in {"{", "=>"},
    )
    value = name + 1
    if tokens[value].text == "{":
        close = source.closer(value)
        settable = any(token.text in {"init", "set"} for token in tokens[value:close])
        described = replace(
            described, first=close + 1, last=close + 1, settable=settable
        )
        value = close + 1
        if value >= last or tokens[value].text != "=":
            return described
    if tokens[value].text not in {"=", "=>", ";"}:
        return None
    end = _semicolon(source, value, last)
    return replace(described, first=min(value + 1, end), last=end)


def _semicolon(source: TokenSource, index: int, last: int) -> int:
    while index < last and source.tokens[index].text != ";":
        if source.tokens[index].text in {"(", "[", "{"}:
            index = source.closer(index)
        index += 1
    return index


def _member_end(source: TokenSource, index: int, last: int) -> int:
    while index < last:
        text = source.tokens[index].text
        if text == ";":
            return index + 1
        if text in {"(", "[", "{"}:
            index = source.closer(index)
            if text == "{":
                return index + 1
        index += 1
    return last
