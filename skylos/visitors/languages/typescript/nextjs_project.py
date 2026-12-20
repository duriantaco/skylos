"""Next.js project roots and their ``next.config`` page extensions."""

from __future__ import annotations

import os
import re
import stat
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
_JS_COMMENT_OR_STRING_RE = re.compile(
    r"""
    '(?:\\.|[^'\\\n])*'
    | "(?:\\.|[^"\\\n])*"
    | `(?:\\.|[^`\\])*`
    | //[^\n]*
    | /\*[\s\S]*?(?:\*/|\Z)
    """,
    re.VERBOSE,
)
_ROUTER_DIRS = ("app", "pages", "src/app", "src/pages")


def _strip_js_comments(source: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        token = match.group(0)
        if token.startswith("//"):
            return ""
        if token.startswith("/*"):
            return " "
        return token

    return _JS_COMMENT_OR_STRING_RE.sub(_replace, source)


def _file_stamp(path: str) -> tuple[int, ...] | None:
    try:
        info = os.stat(path)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@lru_cache(maxsize=4096)
def _package_has_next_dep(package_json: str, _stamp: tuple[int, ...]) -> bool:
    data = _read_json_file(package_json)
    return any(
        isinstance(data.get(field), dict) and "next" in data[field]
        for field in _PACKAGE_DEPENDENCY_FIELDS
    )


def _directory_is_nextjs_root(directory: str) -> bool:
    if any(
        _file_stamp(os.path.join(directory, name)) is not None
        for name in NEXT_CONFIG_FILES
    ):
        return True
    package_json = os.path.join(directory, "package.json")
    stamp = _file_stamp(package_json)
    if stamp is None:
        return False
    return _package_has_next_dep(package_json, stamp)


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


def _root_has_directory(root: str, name: str) -> bool:
    return os.path.isdir(os.path.join(root, name))


def has_nextjs_router_dir(root: str) -> bool:
    return any(_root_has_directory(root, name) for name in _ROUTER_DIRS)


@lru_cache(maxsize=1024)
def _parse_nextjs_page_extensions(
    path: str, _stamp: tuple[int, ...]
) -> tuple[str, ...] | None:
    try:
        with open(path, encoding="utf-8") as handle:  # skylos: ignore[SKY-D215] analyzer reads the scanned project's next.config
            source = handle.read(_MAX_NEXT_CONFIG_BYTES)
    except (OSError, UnicodeDecodeError):
        return None
    match = _PAGE_EXTENSIONS_RE.search(_strip_js_comments(source))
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


def nextjs_page_extensions(root: str) -> tuple[str, ...] | None:
    """The literal ``pageExtensions`` of the project's ``next.config.*``.

    ``None`` when the config is missing, unreadable, does not set the option,
    or sets it to anything but an array of string literals.
    """
    for name in NEXT_CONFIG_FILES:
        path = os.path.join(root, name)
        stamp = _file_stamp(path)
        if stamp is None:
            continue
        return _parse_nextjs_page_extensions(path, stamp)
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


def relative_to_project_root(
    fname: str | os.PathLike[str],
    project_root: str | os.PathLike[str],
) -> str | None:
    root_abs = os.path.realpath(os.fspath(project_root))
    file_abs = os.path.realpath(os.fspath(fname))
    try:
        if os.path.commonpath((file_abs, root_abs)) != root_abs:
            return None
    except ValueError:
        return None
    return os.path.relpath(file_abs, root_abs).replace(os.sep, "/")


def _app_inside_from_path(
    fname: str | os.PathLike[str],
    project_root: str | os.PathLike[str] | None,
) -> str | None:
    if project_root is not None:
        relative = relative_to_project_root(fname, project_root)
        if relative is None:
            return None
        if relative.startswith("app/"):
            return relative[4:]
        return relative[8:] if relative.startswith("src/app/") else None
    normalized = os.fspath(fname).replace(os.sep, "/")
    if normalized.startswith("app/"):
        return normalized[4:]
    idx = normalized.rfind("/app/")
    return None if idx < 0 else normalized[idx + 5 :]


def is_app_router_fallback_path(
    fname: str | os.PathLike[str],
    *,
    project_root: str | os.PathLike[str] | None = None,
) -> bool:
    inside = _app_inside_from_path(fname, project_root)
    if inside is None:
        return False
    *folders, _basename = inside.split("/")
    return not any(folder.startswith("_") for folder in folders)


def has_local_nextjs_evidence(fname: str | os.PathLike[str]) -> bool:
    parent_dir = os.path.dirname(os.path.abspath(os.fspath(fname)))
    return has_nextjs_router_dir(parent_dir)
