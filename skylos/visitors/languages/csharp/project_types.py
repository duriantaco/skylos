"""Where the types of a C# project are declared, read from declaration heads."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from ._statements import _matching_paren

_MODIFIER = (
    r"(?:public|private|protected|internal|static|sealed|abstract|partial|"
    r"readonly|unsafe|file|new|ref)"
)
_TYPE_RE = re.compile(
    rf"(?m)^[ \t]*(?:\[[^\n]*\][ \t]*)*(?P<mods>(?:{_MODIFIER}\s+)*)"
    r"(?P<kind>record\s+(?:class|struct)|class|record|struct|interface)\s+"
    r"(?P<name>@?[A-Za-z_]\w*)"
)
_NAMESPACE_RE = re.compile(r"(?m)^[ \t]*namespace\s+(?P<name>[\w.]+)")
_USING_RE = re.compile(
    r"(?P<everywhere>\bglobal\s+)?\busing\s+(?P<name>[A-Za-z_][\w.]*)\s*;"
)
_HEAD_END_RE = re.compile(r"[{;]|\bwhere\b")
_MAX_HEAD = 2000


@dataclass(frozen=True)
class DeclaredType:
    file: str
    name: str
    namespace: str
    is_interface: bool
    is_partial: bool
    bases: tuple[str, ...]


class ProjectTypes:
    def __init__(self) -> None:
        self._by_name: dict[str, list[DeclaredType]] = defaultdict(list)
        self._derived: dict[str, list[DeclaredType]] = defaultdict(list)
        self._imports: dict[str, set[str]] = {}
        self._everywhere: set[str] = set()

    def add(self, file: str, source: str) -> None:
        imports = self._imports[file] = set()
        for match in _USING_RE.finditer(source):
            target = self._everywhere if match.group("everywhere") else imports
            target.add(match.group("name"))
        namespaces = [
            (m.start(), m.group("name")) for m in _NAMESPACE_RE.finditer(source)
        ]
        imports.update(name for _, name in namespaces)
        for match in _TYPE_RE.finditer(source):
            around = [name for start, name in namespaces if start < match.start()]
            declared = DeclaredType(
                file,
                match.group("name").lstrip("@"),
                around[-1] if around else "",
                match.group("kind") == "interface",
                "partial" in match.group("mods").split(),
                _bases(source[match.end() : match.end() + _MAX_HEAD]),
            )
            self._by_name[declared.name].append(declared)
            for base in declared.bases:
                self._derived[base].append(declared)

    def find(self, name: str, file: str) -> list[DeclaredType]:
        """The one type that ``name`` means in ``file``, in all its parts."""
        visible = [item for item in self._by_name[name] if self._sees(file, item)]
        if len({item.namespace for item in visible}) != 1:
            return []
        if len(visible) > 1 and not all(item.is_partial for item in visible):
            return []
        return visible

    def with_code(self, name: str, file: str) -> list[DeclaredType]:
        """Types whose methods a call on ``name`` can run, in all their parts."""
        found = self.find(name, file)
        if not found or not found[0].is_interface:
            return found
        parts = [
            part
            for item in self._derived[name]
            if not item.is_interface and self.find(name, item.file) == found
            for part in self.find(item.name, item.file)
        ]
        return list(dict.fromkeys(parts))

    def _sees(self, file: str, declared: DeclaredType) -> bool:
        namespaces = self._imports.get(file, set()) | self._everywhere | {""}
        return declared.namespace in namespaces or any(
            name.startswith(declared.namespace + ".") for name in self._imports[file]
        )


def _bases(head: str) -> tuple[str, ...]:
    """``IFiles`` and ``Base`` of ``<T>(int size) : Base(size), IFiles``."""
    head = re.sub(r"^\s*<[^{}()]*>", "", head)
    if head.lstrip().startswith("("):
        head = head[_matching_paren(head, head.index("(")) + 1 :]
    end = _HEAD_END_RE.search(head)
    head = head[: end.start()] if end else head
    if not head.lstrip().startswith(":"):
        return ()
    return tuple(_simple_names(head.lstrip()[1:]))


def _simple_names(text: str) -> Iterable[str]:
    while re.search(r"<[^<>]*>|\([^()]*\)", text):
        text = re.sub(r"<[^<>]*>|\([^()]*\)", "", text)
    for part in text.split(","):
        name = part.strip().rpartition(".")[2].strip()
        if re.fullmatch(r"@?[A-Za-z_]\w*", name):
            yield name.lstrip("@")
