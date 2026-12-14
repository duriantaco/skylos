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

_JS_EXTENSIONS = (".js", ".ts", ".mjs", ".mts", ".cjs", ".cts", ".jsx", ".tsx")
_SOURCE_SUFFIXES = {
    ".js": ".{ts,tsx,mts,cts,js,jsx}",
    ".jsx": ".{tsx,js,jsx}",
    ".mjs": ".{mts,cts,ts,tsx,js,jsx,mjs}",
    ".cjs": ".{mts,cts,ts,tsx,js,jsx,cjs}",
}
_MAGIC = frozenset("*?[{(!")
_PACKAGE_FILES = ("package.json", "vite.config.js", "vite.config.ts")
_PATTERN_FIELDS = frozenset({"pattern", "is_glob", "name_filter", "glob_excludes"})


def expand_computed_imports(raw_imports: dict, files, resolve) -> None:
    """Replace the pattern entries of ``raw_imports`` in place.

    ``resolve(name, importer)`` gives the file that a plain import loads."""
    modules = None
    for importer, items in raw_imports.items():
        if not any(item.get("pattern") for item in items):
            continue
        modules = modules or ModuleIndex(files, resolve)
        raw_imports[importer] = [
            found for item in items for found in _expanded(item, str(importer), modules)
        ]


def _expanded(item: dict, importer: str, modules: ModuleIndex) -> list[dict]:
    if not item.get("pattern"):
        return [item]
    plain = {key: value for key, value in item.items() if key not in _PATTERN_FIELDS}
    files = modules.matching(item, str(item.get("component_file") or importer))
    return [{**plain, "resolved_file": file} for file in files if file != importer]


class ModuleIndex:
    """Match specifiers against scanned source files or exact component filenames."""

    def __init__(self, files, resolve, *, extensions=None) -> None:
        suffixes = _JS_EXTENSIONS if extensions is None else tuple(extensions)
        self._files = sorted(str(file) for file in files if str(file).endswith(suffixes))
        self._exact = extensions is not None
        self._resolve = resolve

    def matching(self, item: dict, importer: str) -> list[str]:
        found = self._matching(item, importer)
        if not found or not item.get("glob_excludes"):
            return found
        excluded = set()
        for pattern in item["glob_excludes"]:
            excluded.update(self._matching({"pattern": pattern, "is_glob": True}, importer))
        return [file for file in found if file not in excluded]

    def _matching(self, item: dict, importer: str) -> list[str]:
        pattern, is_glob = item["pattern"], bool(item.get("is_glob"))
        files = FilePattern.of(
            pattern, is_glob=is_glob or self._exact, name_filter=item.get("name_filter")
        )
        if files is None:
            return []
        if pattern.startswith("."):
            folder = os.path.join(os.path.dirname(importer), files.folder)
            return self._below(os.path.normpath(folder), files)
        if pattern.startswith("/"):
            return self._below_package(files, importer)
        return self._through_alias(files, importer)

    def _below(self, folder: str, files: FilePattern) -> list[str]:
        start = folder.rstrip(os.sep) + os.sep
        first = bisect_left(self._files, start)
        last = bisect_left(self._files, start[:-1] + chr(ord(os.sep) + 1))
        return [
            file
            for file in self._files[first:last]
            if files.fits(file[len(start) :].replace(os.sep, "/"))
        ]

    def _below_package(self, files: FilePattern, importer: str) -> list[str]:
        """``/src/pages/*.js`` counts from the folder of the package."""
        folder = os.path.dirname(importer)
        while folder != os.path.dirname(folder):
            if any(os.path.isfile(os.path.join(folder, name)) for name in _PACKAGE_FILES):
                found = self._below(os.path.normpath(folder + files.folder), files)
                if found:
                    return found
            folder = os.path.dirname(folder)
        return []

    def _through_alias(self, files: FilePattern, importer: str) -> list[str]:
        _, _, folder = files.folder.partition("/")
        prefix = f"/{folder}/" if folder else "/"
        found = []
        for file in self._files:
            _, matched, rest = file.replace(os.sep, "/").rpartition(prefix)
            if matched and files.fits(rest):
                loaded = self._resolve(f"{files.folder}/{rest}", importer)
                if loaded and os.path.realpath(loaded) == os.path.realpath(file):
                    found.append(file)
        return found


@dataclass(frozen=True, slots=True)
class FilePattern:
    folder: str
    regex: re.Pattern
    name_filter: re.Pattern | None

    @classmethod
    def of(cls, pattern: str, *, is_glob: bool, name_filter: str | None):
        """An import may leave out the extension and ``index``, and a ``.js``
        name may mean a ``.ts`` file."""
        folder = _folder(pattern)
        rest = pattern[len(folder) :].lstrip("/")
        if not is_glob:
            rest = _module_pattern(folder, rest)
        compiled = compile_glob(rest)
        return cls(folder, compiled, _compiled(name_filter)) if compiled is not None else None

    def fits(self, relative: str) -> bool:
        if self.regex.fullmatch(relative) is None:
            return False
        return self.name_filter is None or bool(self.name_filter.search(f"./{relative}"))


def _module_pattern(folder: str, rest: str) -> str:
    """Only module resolution can substitute a source suffix or index file."""
    if rest.endswith((*_JS_EXTENSIONS, ".vue", ".astro")):
        stem, suffix = os.path.splitext(rest)
        return stem + _SOURCE_SUFFIXES.get(suffix, suffix)
    if rest == "*" and _names_a_folder(folder):
        # A name may hold a slash: ``require("./pages/" + name)``.
        return "**"
    return rest + "{,/index}.{" + ",".join(ext[1:] for ext in _JS_EXTENSIONS) + "}"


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
