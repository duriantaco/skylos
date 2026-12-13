"""The classes of a Ruby project, parsed file by file when a name asks for them."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from functools import cached_property

from .classes import ClassInfo, ClassReader
from .syntax import RubyFile

_CLASS = re.compile(
    r"^[ \t]*(?:class|module)[ \t]+(?:::)?((?:[A-Z]\w*::)*[A-Z]\w*)", re.MULTILINE
)
_CONSTANT = re.compile(r"^[ \t]*([A-Z]\w*)[ \t]*=(?![=~>])", re.MULTILINE)
_INPUT = re.compile(r"\b(?:params|request|cookies|ARGV|STDIN|gets)\b|\$stdin\b")


class RubySources:
    def __init__(
        self,
        paths: Iterable[str],
        read: Callable[[str], str | None],
        parsed: dict[str, RubyFile] | None = None,
    ):
        self.paths = sorted(paths)
        self._read = read
        self._files: dict[str, RubyFile] = dict(parsed or {})
        self._classes: dict[str, dict[str, ClassInfo]] = {}

    def text(self, path: str) -> str:
        return self._read(path) or ""

    def file(self, path: str) -> RubyFile:
        if path not in self._files:
            self._files[path] = RubyFile(path, self.text(path).encode("utf-8"))
        return self._files[path]

    def has_input(self, path: str) -> bool:
        """Whether code of the file may read a request or the command line."""
        return bool(_INPUT.search(self.text(path)))

    def classes(self, path: str) -> dict[str, ClassInfo]:
        if path not in self._classes:
            file = self.file(path)
            self._classes[path] = ClassReader(file).class_table() if file.readable else {}
        return self._classes[path]

    @cached_property
    def _index(self) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
        """Files by the last part of each class name and by constant name."""
        classes: dict[str, list[str]] = {}
        constants: dict[str, list[str]] = {}
        for path in self.paths:
            text = self.text(path)
            for name in dict.fromkeys(_CLASS.findall(text)):
                found = classes.setdefault(name.rpartition("::")[2], [])
                if path not in found:
                    found.append(path)
            for name in dict.fromkeys(_CONSTANT.findall(text)):
                constants.setdefault(name, []).append(path)
        return classes, constants

    def pieces(self, name: str) -> list[ClassInfo]:
        """Every place that defines or reopens class ``name``."""
        paths = self._index[0].get(name.rpartition(".")[2], ())
        found = [self.classes(path).get(name) for path in paths]
        return [info for info in found if info is not None]

    def resolve(self, spelling: str, owner: str) -> str:
        """The project class that ``spelling`` means inside ``owner``."""
        if spelling.startswith("::"):
            spelling, owner = spelling[2:], ""
        parts = owner.split(".") if owner else []
        for size in range(len(parts), -1, -1):
            candidate = ".".join([*parts[:size], spelling])
            if self.pieces(candidate):
                return candidate
        return ""

    def assigned(self, owner: str, name: str) -> list[tuple]:
        """Each value that the body of ``owner`` gives to constant ``name``."""
        return [
            (value, info)
            for path in self._index[1].get(name, ())
            if (info := self.classes(path).get(owner)) is not None
            for value in info.constants.get(name, ())
        ]
