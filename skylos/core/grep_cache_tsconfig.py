"""Inherited tsconfig/jsconfig discovery for repository grep-cache fingerprinting."""

from __future__ import annotations

import hashlib
import stat
import threading
from collections import deque
from pathlib import Path

_MAX_TSCONFIG_EXTENDS_FILES = 2048
_MAX_TSCONFIG_BYTES = 1_000_000
_TSCONFIG_CACHE_MAX = 4096
_TSCONFIG_EXTENDS_LOCK = threading.Lock()
_TSCONFIG_EXTENDS_CACHE: dict[
    tuple[str, int, int, int, int], tuple[tuple[str, ...], bool]
] = {}


def _is_ts_js_config_filename(name: str) -> bool:
    lower = name.lower()
    if lower in {"tsconfig.json", "jsconfig.json"}:
        return True
    return lower.endswith(".json") and (
        lower.startswith("tsconfig.") or lower.startswith("jsconfig.")
    )


def _extract_extends_specs(raw: object) -> tuple[str, ...]:
    extends = raw.get("extends") if isinstance(raw, dict) else None
    if isinstance(extends, str):
        return (extends,) if extends else ()
    if isinstance(extends, list):
        return tuple(item for item in extends if isinstance(item, str) and item)
    return ()


def _read_tsconfig_extends(config_path: Path) -> tuple[tuple[str, ...], bool]:
    try:
        st = config_path.lstat()
    except OSError:
        return (), True
    if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_TSCONFIG_BYTES:
        return (), True
    cache_key = (
        str(config_path),
        st.st_ino,
        st.st_mtime_ns,
        st.st_ctime_ns,
        st.st_size,
    )
    with _TSCONFIG_EXTENDS_LOCK:
        if (cached := _TSCONFIG_EXTENDS_CACHE.get(cache_key)) is not None:
            return cached
    from skylos.visitors.languages.typescript.workspace import _load_jsonc_optional

    raw = _load_jsonc_optional(config_path)
    result: tuple[tuple[str, ...], bool] = (
        ((), True) if raw is None else (_extract_extends_specs(raw), False)
    )
    with _TSCONFIG_EXTENDS_LOCK:
        if len(_TSCONFIG_EXTENDS_CACHE) >= _TSCONFIG_CACHE_MAX:
            _TSCONFIG_EXTENDS_CACHE.clear()
        _TSCONFIG_EXTENDS_CACHE[cache_key] = result
    return result


def _resolve_extends_target(
    base_dir: Path, spec: str, root: Path
) -> tuple[str, Path] | None:
    from skylos.visitors.languages.typescript.resolve import _resolve_extends_path

    candidate_str = _resolve_extends_path(str(base_dir), spec)
    if candidate_str is None:
        return None
    try:
        resolved = Path(candidate_str).resolve(strict=True)
        st = resolved.lstat()
    except (OSError, RuntimeError):
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    try:
        rel = resolved.relative_to(root)
        return (rel.as_posix(), resolved)
    except ValueError:
        return (f"\0ext:{resolved.as_posix()}", resolved)


def _seed_visited_paths(seed_configs: list[Path]) -> set[Path]:
    visited: set[Path] = set()
    for seed in seed_configs:
        try:
            visited.add(seed.resolve(strict=True))
        except OSError:
            continue
    return visited


def _expand_config_extends(
    curr: Path,
    root: Path,
    visited: set[Path],
    discovered: list[tuple[str, Path]],
    queue: deque[Path],
) -> bool:
    specs, truncated = _read_tsconfig_extends(curr)
    if truncated:
        return True
    for spec in specs:
        target = _resolve_extends_target(curr.parent, spec, root)
        if target is None or target[1] in visited:
            continue
        if len(discovered) >= _MAX_TSCONFIG_EXTENDS_FILES:
            return True
        visited.add(target[1])
        discovered.append(target)
        queue.append(target[1])
    return False


def _collect_inherited_tsconfigs(
    seed_configs: list[Path], root: Path
) -> tuple[list[tuple[str, Path]], bool]:
    queue: deque[Path] = deque(seed_configs)
    visited = _seed_visited_paths(seed_configs)
    discovered: list[tuple[str, Path]] = []
    while queue:
        if _expand_config_extends(queue.popleft(), root, visited, discovered, queue):
            return discovered, True
    return discovered, False


def _append_discovered_stat_entries(
    discovered: list[tuple[str, Path]],
    seen_rel: set[str],
    entries: list[tuple[str, int, int, int, int]],
    content_hashes: list[tuple[str, str]],
) -> bool:
    for rel_path, target_path in discovered:
        if rel_path in seen_rel:
            continue
        seen_rel.add(rel_path)
        st = target_path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_TSCONFIG_BYTES:
            return False
        entries.append(
            (rel_path, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        )
        content_digest = hashlib.sha256(target_path.read_bytes()).hexdigest()
        content_hashes.append((rel_path, content_digest))
    return True
