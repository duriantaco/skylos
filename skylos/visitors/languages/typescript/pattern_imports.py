"""Turn an import whose name is a pattern into imports of the scanned files.

A bundler or Node can load every file that fits ``./pages/*.js``, so none of
them is unused. The files come from the scan, not from the disk, and an alias
such as ``@/pages/*`` is decided by the resolver that plain imports use."""

from __future__ import annotations

import itertools
import os
import re
from bisect import bisect_left
from dataclasses import dataclass

from .glob_patterns import compile_glob

_EXTENSION_RE = re.compile(r"\.(?:[cm]?[jt]s|[jt]sx)$")
_ANY_EXTENSION = r"\.(?:[cm]?[jt]s|[jt]sx)"
_MAGIC = frozenset("*?[{(!")
_PACKAGE_FILES = ("package.json", "vite.config.js", "vite.config.ts")


def expand_pattern_imports(raw_imports: dict, files, resolve) -> None:
    """Replace the pattern entries of ``raw_imports`` in place.

    ``resolve(name, importer)`` gives the file that a plain import loads."""
    modules = None
    for importer, items in raw_imports.items():
        if not any(item.get("pattern") for item in items):
            continue
        modules = modules or _Modules(files, resolve)
        raw_imports[importer] = [
            found for item in items for found in _expanded(item, str(importer), modules)
        ]


def _expanded(item: dict, importer: str, modules: _Modules) -> list[dict]:
    if not item.get("pattern"):
        return [item]
    plain = {key: item[key] for key in ("source", "names", "line", "consume_all_exports")}
    files = modules.matching(item, importer)
    return [{**plain, "resolved_file": file} for file in files if file != importer]


class _Modules:
    def __init__(self, files, resolve) -> None:
        self._files = sorted(str(file) for file in files if _EXTENSION_RE.search(str(file)))
        self._resolve = resolve

    def matching(self, item: dict, importer: str) -> list[str]:
        pattern, is_glob = item["pattern"], bool(item.get("is_glob"))
        files = _FilePattern.of(
            pattern, is_glob=is_glob, name_filter=item.get("name_filter")
        )
        if files is None:
            return []
        if pattern.startswith("."):
            folder = os.path.join(os.path.dirname(importer), files.folder)
            return self._below(os.path.normpath(folder), files)
        if pattern.startswith("/"):
            return self._below_package(files, importer)
        return self._through_alias(files, importer)

    def _below(self, folder: str, files: _FilePattern) -> list[str]:
        start = folder.rstrip(os.sep) + os.sep
        first = bisect_left(self._files, start)
        last = bisect_left(self._files, start[:-1] + chr(ord(os.sep) + 1))
        return [
            file
            for file in self._files[first:last]
            if files.fits(file[len(start) :].replace(os.sep, "/"))
        ]

    def _below_package(self, files: _FilePattern, importer: str) -> list[str]:
        """``/src/pages/*.js`` counts from the folder of the package."""
        folder = os.path.dirname(importer)
        while folder != os.path.dirname(folder):
            if any(os.path.isfile(os.path.join(folder, name)) for name in _PACKAGE_FILES):
                found = self._below(folder + files.folder, files)
                if found:
                    return found
            folder = os.path.dirname(folder)
        return []

    def _through_alias(self, files: _FilePattern, importer: str) -> list[str]:
        _, separator, folder = files.folder.partition("/")
        if not separator:
            return []
        found = []
        for file in self._files:
            _, matched, rest = file.replace(os.sep, "/").rpartition(f"/{folder}/")
            if matched and files.fits(rest):
                loaded = self._resolve(f"{files.folder}/{rest}", importer)
                if loaded and os.path.realpath(loaded) == os.path.realpath(file):
                    found.append(file)
        return found


@dataclass(frozen=True, slots=True)
class _FilePattern:
    folder: str
    regex: re.Pattern
    name_filter: re.Pattern | None

    @classmethod
    def of(cls, pattern: str, *, is_glob: bool, name_filter: str | None):
        """An import may leave out the extension and ``index``, and a ``.js``
        name may mean a ``.ts`` file."""
        folder = _folder(pattern)
        rest = pattern[len(folder) :].lstrip("/")
        has_extension = _EXTENSION_RE.search(rest) is not None
        rest = _EXTENSION_RE.sub("", rest)
        if rest == "*" and not is_glob and _names_a_folder(folder):
            # A name may hold a slash: ``require("./pages/" + name)``.
            rest = "**"
        compiled = compile_glob(rest)
        if compiled is None:
            return None
        index = "" if has_extension else "(?:/index)?"
        regex = re.compile(f"(?:{compiled.pattern}){index}{_ANY_EXTENSION}")
        return cls(folder, regex, _compiled(name_filter))

    def fits(self, relative: str) -> bool:
        if self.regex.fullmatch(relative) is None:
            return False
        return self.name_filter is None or bool(self.name_filter.search(f"./{relative}"))


def _folder(pattern: str) -> str:
    """The folders before the first part that is not fixed."""
    parts = pattern.split("/")[:-1]
    fixed = itertools.takewhile(lambda part: not _MAGIC.intersection(part), parts)
    return "/".join(fixed)


def _names_a_folder(folder: str) -> bool:
    return any(part not in {"", ".", ".."} for part in folder.split("/"))


def _compiled(pattern: str | None) -> re.Pattern | None:
    try:
        return re.compile(pattern) if pattern else None
    except re.error:
        return None
