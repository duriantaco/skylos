"""Bindings that the classic JSX transform reads without naming them.

With ``"jsx": "react"``, classic JSX compilation emits calls such as
``React.createElement("div")``, so the factory's root identifier must be in
scope although the source never spells it. ``jsxFactory`` and
``jsxFragmentFactory`` rename the factory, and a ``@jsx`` / ``@jsxFrag``
pragma in the file overrides both. Modes such as ``react-jsx``,
``react-jsxdev``, ``preserve``, and ``react-native`` do not imply classic
``React.createElement`` emission. Config discovery checks ``tsconfig.json``,
``jsconfig.json``, and solution-style ``references``.
"""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path

from .resolve import _resolve_extends_path
from .workspace import _load_jsonc

_PRAGMA_HEAD_BYTES = 4096
_FACTORY_PRAGMA_RE = re.compile(rb"@jsx\s+([A-Za-z_$][\w$]*)")
_FRAGMENT_PRAGMA_RE = re.compile(rb"@jsxFrag\s+([A-Za-z_$][\w$]*)")
_RUNTIME_PRAGMA_RE = re.compile(rb"@jsxRuntime\s+(classic|automatic)\b")
_IDENTIFIER_RE = re.compile(r"[A-Za-z_$][\w$]*")
_CONFIG_FILENAMES = ("tsconfig.json", "jsconfig.json")
_MAX_EXTENDS_DEPTH = 8
_MAX_REFERENCES = 32
_MAX_CACHE_ENTRIES = 2048
_JSON_CACHE: dict[tuple[str, int, int, int, int], dict] = {}


def _file_fingerprint(path: str) -> tuple[str, int, int, int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (os.path.realpath(path), st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)


def _nearest_tsconfig(directory: str) -> str | None:
    current = directory
    while True:
        for filename in _CONFIG_FILENAMES:
            candidate = os.path.join(current, filename)
            if os.path.isfile(candidate):
                return candidate
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


def _root_identifier(value) -> str | None:
    if not isinstance(value, str):
        return None
    match = _IDENTIFIER_RE.match(value.strip())
    if match is None:
        return None
    return match.group(0)


def _load_tsconfig_data(tsconfig_path: str) -> dict:
    fingerprint = _file_fingerprint(tsconfig_path)
    if fingerprint is None:
        return {}
    cached = _JSON_CACHE.get(fingerprint)
    if cached is not None:
        return cached
    data = _load_jsonc(Path(tsconfig_path))
    parsed = data if isinstance(data, dict) else {}
    if len(_JSON_CACHE) >= _MAX_CACHE_ENTRIES:
        _JSON_CACHE.clear()
    _JSON_CACHE[fingerprint] = parsed
    return parsed


def _compiler_options(
    tsconfig_path: str, depth: int = 0, seen: frozenset[str] = frozenset()
) -> dict:
    real = os.path.realpath(tsconfig_path)
    if real in seen:
        return {}
    data = _load_tsconfig_data(tsconfig_path)
    if not data:
        return {}
    next_seen = seen | {real}
    merged: dict = {}
    extends = data.get("extends")
    if isinstance(extends, str):
        extends = [extends]
    if isinstance(extends, list) and depth < _MAX_EXTENDS_DEPTH:
        for parent in extends:
            if not isinstance(parent, str):
                continue
            parent_path = _resolve_extends_path(os.path.dirname(tsconfig_path), parent)
            if parent_path:
                merged.update(_compiler_options(parent_path, depth + 1, next_seen))
    options = data.get("compilerOptions")
    if isinstance(options, dict):
        merged.update(options)
    return merged


def _factories_from_options(options: dict) -> tuple[str | None, str | None]:
    jsx = options.get("jsx")
    if not isinstance(jsx, str) or jsx != "react":
        return None, None
    factory = _root_identifier(options.get("jsxFactory")) or "React"
    fragment = _root_identifier(options.get("jsxFragmentFactory")) or "React"
    return factory, fragment


def _resolve_reference_path(base_dir: str, raw_path: str) -> str | None:
    candidate = os.path.normpath(os.path.join(base_dir, raw_path))
    if os.path.isfile(candidate):
        return candidate
    if os.path.isdir(candidate):
        for filename in _CONFIG_FILENAMES:
            nested = os.path.join(candidate, filename)
            if os.path.isfile(nested):
                return nested
        return None
    if not candidate.endswith(".json") and os.path.isfile(candidate + ".json"):
        return candidate + ".json"
    return None


def _pattern_matches_relpath(rel_posix: str, pattern: str) -> bool:
    cleaned = pattern.strip().replace("\\", "/").lstrip("./")
    if not cleaned:
        return False
    if not any(ch in cleaned for ch in "*?["):
        trimmed = cleaned.rstrip("/")
        return rel_posix == trimmed or rel_posix.startswith(trimmed + "/")
    if fnmatch.fnmatchcase(rel_posix, cleaned):
        return True
    if "**/" in cleaned and fnmatch.fnmatchcase(rel_posix, cleaned.replace("**/", "")):
        return True
    return False


def _matches_any_pattern(rel_posix: str, patterns) -> bool:
    return isinstance(patterns, list) and any(
        isinstance(pat, str) and _pattern_matches_relpath(rel_posix, pat)
        for pat in patterns
    )


def _matches_files_list(rel_posix: str, files) -> bool:
    return isinstance(files, list) and any(
        isinstance(item, str)
        and item.strip().replace("\\", "/").lstrip("./") == rel_posix
        for item in files
    )


def _config_matches_file(tsconfig_path: str, abs_file: str) -> bool | None:
    data = _load_tsconfig_data(tsconfig_path)
    try:
        rel_posix = os.path.relpath(abs_file, os.path.dirname(tsconfig_path)).replace(
            os.sep, "/"
        )
    except ValueError:
        return False
    if rel_posix.startswith("..") or _matches_any_pattern(rel_posix, data.get("exclude")):
        return False
    files = data.get("files")
    includes = data.get("include")
    if not isinstance(files, list) and not isinstance(includes, list):
        return None
    return _matches_files_list(rel_posix, files) or _matches_any_pattern(
        rel_posix, includes
    )


def _direct_reference_paths(tsconfig_path: str) -> list[str]:
    references = _load_tsconfig_data(tsconfig_path).get("references")
    if not isinstance(references, list):
        return []
    base_dir = os.path.dirname(tsconfig_path)
    resolved_list: list[str] = []
    for entry in references:
        ref_raw = entry.get("path") if isinstance(entry, dict) else None
        if isinstance(ref_raw, str):
            resolved = _resolve_reference_path(base_dir, ref_raw)
            if resolved is not None:
                resolved_list.append(resolved)
    return resolved_list


def _referenced_configs(tsconfig_path: str) -> tuple[str, ...]:
    visited = {os.path.realpath(tsconfig_path)}
    queue = [tsconfig_path]
    found: list[str] = []
    while queue and len(found) < _MAX_REFERENCES:
        for resolved in _direct_reference_paths(queue.pop(0)):
            real = os.path.realpath(resolved)
            if real in visited:
                continue
            visited.add(real)
            found.append(resolved)
            queue.append(resolved)
            if len(found) >= _MAX_REFERENCES:
                break
    return tuple(found)


def _configured_factories(tsconfig_path: str) -> tuple[str | None, str | None]:
    return _factories_from_options(_compiler_options(tsconfig_path))


def _configured_factories_for_file(
    tsconfig_path: str, abs_file: str
) -> tuple[str | None, str | None]:
    options = _compiler_options(tsconfig_path)
    if options.get("jsx") is not None:
        return _factories_from_options(options)
    fallback: tuple[str | None, str | None] | None = None
    for ref_path in _referenced_configs(tsconfig_path):
        ref_options = _compiler_options(ref_path)
        if ref_options.get("jsx") is None:
            continue
        matched = _config_matches_file(ref_path, abs_file)
        if matched is True:
            return _factories_from_options(ref_options)
        if matched is None and fallback is None:
            fallback = _factories_from_options(ref_options)
    return fallback if fallback is not None else (None, None)


def classic_jsx_bindings(
    file_path: str, source: bytes, *, has_fragment: bool
) -> tuple[str, ...]:
    """Identifiers the JSX in ``file_path`` reads under the classic transform."""
    head = source[:_PRAGMA_HEAD_BYTES]
    runtime = _RUNTIME_PRAGMA_RE.search(head)
    factory_pragma = _FACTORY_PRAGMA_RE.search(head)
    fragment_pragma = _FRAGMENT_PRAGMA_RE.search(head)
    if runtime is not None and runtime.group(1) == b"automatic":
        return ()

    factory = None
    fragment = None
    abs_file = os.path.abspath(file_path)
    tsconfig = _nearest_tsconfig(os.path.dirname(abs_file))
    if tsconfig is not None:
        factory, fragment = _configured_factories_for_file(tsconfig, abs_file)
    if factory is None and runtime is not None:
        factory, fragment = "React", "React"
    if factory_pragma is not None:
        factory = factory_pragma.group(1).decode("utf-8", "replace")
        if fragment is None:
            fragment = "React"
    if fragment_pragma is not None and factory is not None:
        fragment = fragment_pragma.group(1).decode("utf-8", "replace")
    if factory is None:
        return ()
    if has_fragment and fragment is not None and fragment != factory:
        return factory, fragment
    return (factory,)
