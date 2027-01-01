"""Folders in which Laravel looks for event listeners.

Laravel 10 and older discover listeners only when an event service provider's
``shouldDiscoverEvents()`` returns true. The Laravel 11
``Application::configure()`` builder discovers unless ``withEvents(false)``
turns discovery off. ``withEvents(discover: [...])`` and a provider's
``discoverEventsWithin()`` name folders other than ``app/Listeners``, and each
folder may be a pattern such as ``app/Domain/*/Listeners``.
"""

from __future__ import annotations

import os
import posixpath
import re
from collections.abc import Iterable, Iterator
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path

from .core import PhpCore

_DEFAULT_FOLDER = "app/Listeners"
# Stands for a configured folder that the source does not spell out.
_UNKNOWN_FOLDER = "**"
_MAX_SOURCE_BYTES = 1_000_000

_SHOULD_DISCOVER_EVENTS_TRUE_RE = re.compile(
    r"function\s+shouldDiscoverEvents\s*\(\s*\)\s*(?::\s*\??bool\s*)?"
    r"\{\s*return\s+true\s*;",
    re.IGNORECASE,
)
_APPLICATION_BUILDER_RE = re.compile(r"\bApplication::configure\s*\(")
_EVENT_DISCOVERY_DISABLED_RE = re.compile(
    r"\bwithEvents\s*\(\s*(?:discover\s*:\s*)?false\b", re.IGNORECASE
)
_PATH_HELPERS = {"app_path": "app", "base_path": "", "path": "app", "basepath": ""}


def is_listener_folder(root: str, relative: str) -> bool:
    """Whether event discovery reads the file ``relative`` to ``root``."""
    folders = relative.split("/")[:-1]
    for pattern in _listener_folders(root):
        if pattern == _UNKNOWN_FOLDER:
            if "Listeners" in folders:
                return True
            continue
        parts = pattern.split("/")
        if len(parts) <= len(folders) and all(map(fnmatchcase, folders, parts)):
            return True
    return False


@lru_cache(maxsize=256)
def _listener_folders(root: str) -> frozenset[str]:
    """The folders that discovery reads; none when discovery is off."""
    bootstrap = os.path.join(root, "bootstrap", "app.php")
    providers = (str(path) for path in _provider_files(root))
    if not _is_enabled(_read_source(bootstrap), providers):
        return frozenset()
    folders = {_DEFAULT_FOLDER}
    folders.update(_configured_folders(root, bootstrap))
    for path in _provider_files(root):
        folders.update(_configured_folders(root, str(path)))
    return frozenset(folders)


def _provider_files(root: str) -> Iterator[Path]:
    providers = Path(root, "app", "Providers")
    if not providers.is_dir() or providers.is_symlink():
        return
    for dirpath, dirnames, filenames in os.walk(providers, followlinks=False):
        dirnames[:] = sorted(
            name for name in dirnames
            if name not in {".git", "vendor", "node_modules"}
        )
        base = Path(dirpath)
        for name in sorted(filenames):
            if name.endswith(".php"):
                path = base / name
                if not path.is_symlink() and path.is_file():
                    yield path


def _is_enabled(bootstrap: str, providers: Iterable[str]) -> bool:
    if any(
        _SHOULD_DISCOVER_EVENTS_TRUE_RE.search(_read_source(path)) for path in providers
    ):
        return True
    return bool(
        _APPLICATION_BUILDER_RE.search(bootstrap)
        and not _EVENT_DISCOVERY_DISABLED_RE.search(bootstrap)
    )


def _read_source(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:  # skylos: ignore[SKY-D215] analyzer reads a discovered PHP source file
            return handle.read(_MAX_SOURCE_BYTES)
    except OSError:
        return ""


def _configured_folders(root: str, path: str) -> Iterator[str]:
    source = _read_source(path)
    if "withEvents" not in source and "discoverEventsWithin" not in source:
        return
    data = source.encode("utf-8")
    tree = PhpCore(path, data).root_node
    here = os.path.relpath(os.path.dirname(path), root).replace(os.sep, "/")
    for value in _folder_lists(tree):
        for folder in _listed_folders(value, here):
            if folder is None:
                yield _UNKNOWN_FOLDER
            elif not folder.startswith(".."):
                yield folder


def _folder_lists(tree) -> Iterator:
    for node in _descendants(tree):
        name = _name_of(node)
        if node.type == "member_call_expression" and name == "withevents":
            yield from _arguments(node)
        elif node.type == "method_declaration" and name == "discovereventswithin":
            yield from _returned(node)


def _returned(method) -> Iterator:
    for node in _descendants(method):
        if node.type == "return_statement":
            yield from node.named_children


def _listed_folders(value, here: str) -> Iterator[str | None]:
    if value.type in {"boolean", "comment"}:
        return
    if value.type != "array_creation_expression":
        yield None
        return
    for element in value.named_children:
        if element.type == "comment":
            continue
        folder = None
        if element.type == "array_element_initializer" and element.named_children:
            folder = _folder_path(element.named_children[-1], here)
        yield posixpath.normpath(folder.lstrip("/")) if folder is not None else None


def _folder_path(node, here: str) -> str | None:
    """The path that an expression names, from the project's root."""
    if node.type == "string":
        return node.text.decode("utf-8", "replace")[1:-1]
    if node.type == "name" and node.text == b"__DIR__":
        return here
    if node.type == "binary_expression":
        return _joined_path(node, here)
    if node.type.endswith("call_expression"):
        return _helper_path(node, here)
    return None


def _joined_path(node, here: str) -> str | None:
    operator = node.child_by_field_name("operator")
    if operator is None or operator.text != b".":
        return None
    sides = [_folder_path(side, here) for side in node.named_children]
    return None if None in sides else "".join(sides)


def _helper_path(call, here: str) -> str | None:
    """``app_path('Domain')`` and ``$this->app->path('Domain')``."""
    start = _PATH_HELPERS.get(_name_of(call))
    arguments = [_folder_path(argument, here) for argument in _arguments(call)]
    if start is None or None in arguments:
        return None
    return posixpath.join(start, *(argument.lstrip("/") for argument in arguments))


def _name_of(node) -> str:
    name = node.child_by_field_name("name") or node.child_by_field_name("function")
    return name.text.decode("utf-8", "replace").casefold() if name is not None else ""


def _arguments(call) -> Iterator:
    arguments = call.child_by_field_name("arguments")
    for argument in arguments.named_children if arguments is not None else ():
        if argument.type == "argument" and argument.named_children:
            yield argument.named_children[-1]


def _descendants(node) -> Iterator:
    waiting = [node]
    while waiting:
        current = waiting.pop()
        yield current
        waiting.extend(reversed(current.named_children))
