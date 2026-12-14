"""Source files a Claude Code plugin's hooks file loads.

A plugin is a directory with ``.claude-plugin/plugin.json``. Its
``hooks/hooks.json``, and any hooks file the plugin manifest names, can list
``modules``: paths from that file to the modules Claude Code imports and calls.
Nothing in the plugin imports them, and the plugin needs no ``package.json``.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Iterator

_PLUGIN_MANIFEST = os.path.join(".claude-plugin", "plugin.json")
_DEFAULT_HOOKS_FILE = os.path.join("hooks", "hooks.json")


def plugin_hook_modules(files: Iterable[str], project_root: str) -> set[str]:
    modules: set[str] = set()
    for root in _plugin_roots(files, project_root):
        for hooks_file in _hooks_files(root):
            modules.update(
                path
                for name in _names(_read_object(hooks_file).get("modules"))
                if (path := _inside(root, os.path.dirname(hooks_file), name))
            )
    return modules


def _plugin_roots(files: Iterable[str], project_root: str) -> Iterator[str]:
    top = os.path.realpath(project_root)
    seen: set[str] = set()
    for file in files:
        directory = os.path.dirname(os.path.realpath(file))
        while directory not in seen and _is_within(directory, top):
            seen.add(directory)
            if os.path.isfile(os.path.join(directory, _PLUGIN_MANIFEST)):
                yield directory
            directory = os.path.dirname(directory)


def _hooks_files(root: str) -> set[str]:
    declared = _read_object(os.path.join(root, _PLUGIN_MANIFEST)).get("hooks")
    named = {_inside(root, root, name) for name in _names(declared)}
    return {os.path.join(root, _DEFAULT_HOOKS_FILE), *filter(None, named)}


def _inside(root: str, directory: str, name: str) -> str | None:
    path = os.path.realpath(os.path.join(directory, name))
    return path if _is_within(path, root) else None


def _is_within(path: str, top: str) -> bool:
    return path == top or path.startswith(top.rstrip(os.sep) + os.sep)


def _names(value: object) -> list[str]:
    values = value if isinstance(value, list) else [value]
    return [item for item in values if isinstance(item, str) and item]


def _read_object(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}
