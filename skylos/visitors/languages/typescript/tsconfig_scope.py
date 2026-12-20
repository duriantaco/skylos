"""Inherited TypeScript compiler-option resolution for module-scope classification."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

_MAX_EXTENDS_DEPTH = 64
_MAX_EXTENDS_FILES = 64
_MAX_TSCONFIG_BYTES = 10_000_000
_CACHE_MAX_SIZE = 4096

_StatKey = tuple[str, int, int, int, int]


def _bounded_put(cache: dict, key, value) -> None:
    if len(cache) >= _CACHE_MAX_SIZE:
        cache.clear()
    cache[key] = value


def _stat_key(path: str) -> _StatKey | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (
        os.path.realpath(path),
        st.st_ino,
        st.st_mtime_ns,
        st.st_ctime_ns,
        st.st_size,
    )


@dataclass
class _TsConfigWalkState:
    active: set[str] = field(default_factory=set)
    memo: dict[str, dict] = field(default_factory=dict)
    recorded: set[str] = field(default_factory=set)
    fingerprints: list = field(default_factory=list)


class _TsConfigResolver:
    """Resolve inherited TypeScript compiler options with full ancestor stats."""

    _jsonc_cache: dict[_StatKey, tuple[dict, bool]] = {}

    @classmethod
    def _load(cls, tsconfig_path: str) -> tuple[dict, _StatKey | None, bool]:
        fingerprint = _stat_key(tsconfig_path)
        if fingerprint is None:
            return {}, None, False
        if fingerprint[4] > _MAX_TSCONFIG_BYTES:
            return {}, fingerprint, True
        cached = cls._jsonc_cache.get(fingerprint)
        if cached is not None:
            return cached[0], fingerprint, cached[1]
        from .workspace import _load_jsonc_optional

        raw = _load_jsonc_optional(Path(tsconfig_path))
        if raw is None:
            _bounded_put(cls._jsonc_cache, fingerprint, ({}, True))
            return {}, fingerprint, True
        _bounded_put(cls._jsonc_cache, fingerprint, (raw, False))
        return raw, fingerprint, False

    @staticmethod
    def _extends_parents(data: dict) -> list[str]:
        extends = data.get("extends")
        if isinstance(extends, str):
            return [extends]
        if isinstance(extends, list):
            return [p for p in extends if isinstance(p, str)]
        return []

    @classmethod
    def _merge_extends(
        cls,
        parents: list[str],
        base_dir: str,
        depth: int,
        state: _TsConfigWalkState,
    ) -> tuple[dict, bool]:
        from .resolve import _resolve_extends_path

        merged: dict = {}
        truncated = False
        for parent_spec in parents:
            parent_path = _resolve_extends_path(base_dir, parent_spec)
            if parent_path is None:
                state.fingerprints.append((base_dir, parent_spec, None))
                continue
            parent_opts, parent_trunc = cls._merge_chain(parent_path, depth + 1, state)
            merged.update(parent_opts)
            truncated = truncated or parent_trunc
            if truncated:
                break
        return merged, truncated

    @classmethod
    def _merge_parents(
        cls, data: dict, tsconfig_path: str, depth: int, state: _TsConfigWalkState
    ) -> tuple[dict, bool]:
        parents = cls._extends_parents(data)
        if not parents:
            return {}, False
        if depth >= _MAX_EXTENDS_DEPTH:
            return {}, True
        return cls._merge_extends(parents, os.path.dirname(tsconfig_path), depth, state)

    @classmethod
    def _merge_active_config(
        cls, tsconfig_path: str, real: str, depth: int, state: _TsConfigWalkState
    ) -> tuple[dict, bool]:
        data, fingerprint, load_truncated = cls._load(tsconfig_path)
        if real not in state.recorded:
            state.recorded.add(real)
            state.fingerprints.append(fingerprint)
        if load_truncated:
            return {}, True
        if not data:
            state.memo[real] = {}
            return {}, False
        merged, truncated = cls._merge_parents(data, tsconfig_path, depth, state)
        opts = data.get("compilerOptions")
        if isinstance(opts, dict):
            merged.update(opts)
        if not truncated:
            state.memo[real] = merged
        return merged, truncated

    @classmethod
    def _merge_chain(
        cls, tsconfig_path: str, depth: int, state: _TsConfigWalkState
    ) -> tuple[dict, bool]:
        real = os.path.realpath(tsconfig_path)
        if real in state.active:
            return {}, True
        if real in state.memo:
            return state.memo[real], False
        if len(state.fingerprints) >= _MAX_EXTENDS_FILES:
            return {}, True
        state.active.add(real)
        try:
            return cls._merge_active_config(tsconfig_path, real, depth, state)
        finally:
            state.active.discard(real)

    @staticmethod
    def _norm_opt(opts: dict, key: str) -> str:
        val = opts.get(key)
        return val.strip().lower() if isinstance(val, str) else ""

    @classmethod
    def _root_module_detection(cls, tsconfig_path: str) -> str:
        data, _, load_truncated = cls._load(tsconfig_path)
        if load_truncated:
            return ""
        opts = data.get("compilerOptions")
        return cls._norm_opt(opts, "moduleDetection") if isinstance(opts, dict) else ""

    @classmethod
    def resolve(cls, tsconfig_path: str | None) -> tuple[tuple[str, str, str], tuple]:
        if not tsconfig_path:
            return ("", "", ""), ()
        state = _TsConfigWalkState()
        opts, truncated = cls._merge_chain(tsconfig_path, 0, state)
        fingerprints = tuple(state.fingerprints)
        if truncated:
            effective_md = cls._root_module_detection(tsconfig_path) or "legacy"
            return (effective_md, "", ""), (*fingerprints, ("__truncated__",))
        return (
            cls._norm_opt(opts, "moduleDetection"),
            cls._norm_opt(opts, "module"),
            cls._norm_opt(opts, "jsx"),
        ), fingerprints
