"""Next.js project roots and their ``next.config`` page extensions."""

from __future__ import annotations

import os
import re
from functools import lru_cache

from .resolve import _read_json_file

NEXT_CONFIG_FILES = tuple(
    f"next.config.{ext}" for ext in ("js", "mjs", "cjs", "ts", "mts", "cts")
)
_PACKAGE_DEPENDENCY_FIELDS = (
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
)
_MAX_NEXT_CONFIG_BYTES = 256 * 1024
_PAGE_EXTENSIONS_RE = re.compile(r"\bpageExtensions\s*:\s*\[([^\]]*)\]")
_PAGE_EXTENSION_ITEM_RE = re.compile(r"""\s*(['"`])([^'"`\s]+)\1\s*""")


@lru_cache(maxsize=4096)
def _directory_is_nextjs_root(directory: str) -> bool:
    if any(
        os.path.isfile(os.path.join(directory, name)) for name in NEXT_CONFIG_FILES
    ):
        return True
    package_json = os.path.join(directory, "package.json")
    if not os.path.isfile(package_json):
        return False
    data = _read_json_file(package_json)
    return any(
        isinstance(data.get(field), dict) and "next" in data[field]
        for field in _PACKAGE_DEPENDENCY_FIELDS
    )


def nextjs_project_locations(
    fname: str | os.PathLike[str],
) -> list[tuple[str, str]]:
    absolute = os.path.abspath(os.fspath(fname))
    directory = os.path.dirname(absolute)
    locations: list[tuple[str, str]] = []
    while True:
        if _directory_is_nextjs_root(directory):
            locations.append(
                (directory, os.path.relpath(absolute, directory).replace(os.sep, "/"))
            )
        parent = os.path.dirname(directory)
        if parent == directory:
            return locations
        directory = parent


def nextjs_project_paths(fname: str | os.PathLike[str]) -> list[str]:
    """Return ``fname`` relative to each enclosing Next.js project root.

    A Next.js project root is a directory holding a ``next.config.*`` file or a
    ``package.json`` that depends on ``next``. Roots are listed innermost
    first; the list is empty outside any Next.js project.
    """
    return [relative for _, relative in nextjs_project_locations(fname)]


def has_enclosing_manifest(fname: str | os.PathLike[str]) -> bool:
    current = os.path.dirname(os.path.abspath(str(fname)))
    while True:
        if os.path.isfile(os.path.join(current, "package.json")):
            return True
        parent = os.path.dirname(current)
        if parent == current:
            return False
        current = parent


@lru_cache(maxsize=4096)
def _root_has_directory(root: str, name: str) -> bool:
    return os.path.isdir(os.path.join(root, name))


@lru_cache(maxsize=1024)
def nextjs_page_extensions(root: str) -> tuple[str, ...] | None:
    """The literal ``pageExtensions`` of the project's ``next.config.*``.

    ``None`` when the config is missing, unreadable, does not set the option,
    or sets it to anything but an array of string literals.
    """
    for name in NEXT_CONFIG_FILES:
        path = os.path.join(root, name)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as handle:  # skylos: ignore[SKY-D215] analyzer reads the scanned project's next.config
                source = handle.read(_MAX_NEXT_CONFIG_BYTES)
        except (OSError, UnicodeDecodeError):
            return None
        match = _PAGE_EXTENSIONS_RE.search(source)
        if match is None:
            return None
        items = [item for item in match.group(1).split(",") if item.strip()]
        extensions = []
        for item in items:
            literal = _PAGE_EXTENSION_ITEM_RE.fullmatch(item)
            if literal is None:
                return None
            extensions.append(literal.group(2).lstrip("."))
        return tuple(extensions) or None
    return None


def router_relative_path(root: str, relative_path: str, router: str) -> str | None:
    """The path inside the ``app`` or ``pages`` router, or None.

    ``src/app`` and ``src/pages`` are used only when the project root has no
    ``app``/``pages`` directory of its own; Next.js ignores them otherwise.
    """
    if relative_path.startswith(f"{router}/"):
        return relative_path[len(router) + 1 :]
    if relative_path.startswith(f"src/{router}/") and not _root_has_directory(
        root, router
    ):
        return relative_path[len(router) + 5 :]
    return None
