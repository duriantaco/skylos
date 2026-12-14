"""Inheritance, methods and frameworks of the classes of a Ruby project."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import PurePath

from .classes import ClassInfo, Method
from .settings import Settings
from .sources import RubySources
from .syntax import RubyFile

_LOADED_HERE = re.compile(r"^[ \t]*(?:require_relative|load)\b", re.MULTILINE)
_CORE_CLASSES = frozenset(
    """Array BasicObject Comparable Enumerable Hash IO Integer Kernel Module NilClass
    Object Process String Symbol""".split()
)
_CONTROLLERS = frozenset(
    {"ActionController.API", "ActionController.Base", "ActionController.Metal"}
)
_RECORDS = frozenset({"ActiveRecord.Base", "ApplicationRecord"})
_SINATRA = frozenset({"Sinatra.Application", "Sinatra.Base"})
_SINATRA_LOADED = re.compile(r"""^[ \t]*require[ (]+["']sinatra["']""", re.MULTILINE)


@dataclass
class Lineage:
    """Project classes a class inherits from, nearest first, and library ones."""

    names: list[str] = field(default_factory=list)
    libraries: list[str] = field(default_factory=list)


class RubyProject(RubySources):
    """``whole`` is false when other project files may define more."""

    def __init__(
        self,
        paths: Iterable[str],
        read: Callable[[str], str | None],
        *,
        whole: bool,
        parsed: dict[str, RubyFile] | None = None,
    ):
        super().__init__(paths, read, parsed)
        self.whole = whole
        self.settings = Settings(self.paths, self.text)
        self._lineages: dict[str, Lineage] = {}

    def stored_values(self, owner: str, name: str) -> list[tuple]:
        """Each value that the class assigns to instance variable ``name``."""
        return [
            (value, info)
            for info in self.ancestors(owner)
            for value in info.stored.get(name, ())
        ]

    def constant(self, spelling: str, owner: str):
        """The value assigned to a constant and the class around it, or None."""
        scope, _, name = spelling.removeprefix("::").rpartition(".")
        absolute = spelling.startswith("::")
        if scope:
            resolved = self.resolve(("::" if absolute else "") + scope, owner)
            owners = [resolved] if resolved else []
        else:
            owners = [""] if absolute else self._constant_owners(owner)
        for candidate in owners:
            values = self.assigned(candidate, name)
            if values:
                return values[0] if len(values) == 1 else (None, values[0][1])
        return None

    def _constant_owners(self, owner: str) -> list[str]:
        parts = owner.split(".") if owner else []
        outer = [".".join(parts[:size]) for size in range(len(parts), 0, -1)]
        inherited = self.lineage(owner).names if owner else []
        return list(dict.fromkeys([*outer, *inherited, ""]))

    def is_library(self, name: str) -> bool:
        """Whether no project code defines or replaces constant ``name``."""
        parts = name.split(".")
        return all(
            not self.pieces(".".join(parts[:size]))
            and self.constant(f"::{'.'.join(parts[:size])}", "") is None
            for size in range(1, len(parts) + 1)
        )

    def lineage(self, name: str) -> Lineage:
        if name not in self._lineages:
            self._lineages[name] = self._read_lineage(name)
        return self._lineages[name]

    def _read_lineage(self, name: str) -> Lineage:
        lineage = Lineage()
        pending = [name]
        while pending:
            current = pending.pop(0)
            if current not in lineage.names:
                lineage.names.append(current)
                pending += self._parents(current, lineage.libraries)
        return lineage

    def _parents(self, name: str, libraries: list[str]) -> list[str]:
        """Project classes that ``name`` takes methods from; others are noted."""
        found = []
        for info in self.pieces(name):
            for spelling in filter(None, (*reversed(info.mixins), *info.bases)):
                target = self.resolve(spelling, name.rpartition(".")[0])
                if target and target != name:
                    found.append(target)
                else:
                    libraries.append(spelling.removeprefix("::"))
        return found

    def ancestors(self, owner: str) -> Iterator[ClassInfo]:
        for name in self.lineage(owner).names:
            yield from self.pieces(name)

    def method(self, owner: str, name: str, *, singleton: bool) -> Method | None:
        """The one definition that a call of ``name`` on ``owner`` runs."""
        found: list[Method] = []
        for info in self.ancestors(owner):
            if found and found[0].owner != info.name:
                break
            found += _defined(info, name, singleton)
        one_file = len({method.file.path for method in found}) == 1
        return found[-1] if one_file else None

    def defines(self, owner: str, name: str, *, singleton: bool) -> bool:
        return any(_defined(info, name, singleton) for info in self.ancestors(owner))

    def function(self, path: str, name: str) -> Method | None:
        """A method defined outside any class of the same file."""
        info = self.classes(path).get("")
        found = info.methods.get(name, []) if info is not None else []
        return found[-1] if found else None

    def reads_variable(self, owner: str, name: str) -> bool:
        return any(name in info.readers for info in self.ancestors(owner))

    def association(self, owner: str, name: str) -> str:
        for info in self.ancestors(owner):
            if name in info.associations:
                return self.resolve(info.associations[name], info.name)
        return ""

    @cached_property
    def replaced_methods(self) -> frozenset[str]:
        """Names of methods that the project redefines on Ruby's own classes."""
        names = set()
        for core in sorted(_CORE_CLASSES):
            for info in self.pieces(core):
                names |= {*info.methods, *info.singletons}
        return frozenset(names)

    def loads_unseen_code(self, path: str) -> bool:
        return not self.whole and bool(_LOADED_HERE.search(self.text(path)))

    def is_record(self, owner: str) -> bool:
        return self._inherits(owner, _RECORDS)

    def _inherits(self, owner: str, roots: frozenset[str]) -> bool:
        return any(
            name in roots and self.is_library(name)
            for name in self.lineage(owner).libraries
        )

    def handler(self, info: ClassInfo) -> str:
        """The web framework whose request methods this code can use."""
        if info.name and self._is_controller(info):
            return "rails"
        if info.name and self._inherits(info.name, _SINATRA):
            return "sinatra"
        if not info.name and _SINATRA_LOADED.search(self.text(info.file.path)):
            return "sinatra"
        return ""

    def _is_controller(self, info: ClassInfo) -> bool:
        if info.module:
            return "controllers" in PurePath(info.file.path).parts
        return self._inherits(info.name, _CONTROLLERS) or any(
            name.endswith("Controller") and self.is_library(name)
            for name in self.lineage(info.name).libraries
        )


def _defined(info: ClassInfo, name: str, singleton: bool) -> list[Method]:
    if not singleton:
        return info.methods.get(name, [])
    found = info.singletons.get(name, [])
    if not found and info.shares_methods:
        found = info.methods.get(name, [])
    return found
