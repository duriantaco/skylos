"""Inherited TypeScript compiler-option resolution for module-scope classification."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

_MAX_EXTENDS_DEPTH = 128
_MAX_EXTENDS_FILES = 256
_MAX_TSCONFIG_BYTES = 10_000_000
_CACHE_MAX_SIZE = 4096
_SCOPE_OPTION_KEYS = ("moduleDetection", "module", "jsx")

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
    def _own_scope_options(cls, data: dict) -> dict[str, str]:
        raw_opts = data.get("compilerOptions")
        if not isinstance(raw_opts, dict):
            return {}
        resolved: dict[str, str] = {}
        for key in _SCOPE_OPTION_KEYS:
            if norm := cls._norm_opt(raw_opts, key):
                resolved[key] = norm
        return resolved

    @classmethod
    def _merge_extends(
        cls,
        parents: list[str],
        base_dir: str,
        depth: int,
        state: _TsConfigWalkState,
    ) -> tuple[dict[str, str], bool]:
        from .resolve import _resolve_extends_path

        merged: dict[str, str] = {}
        for parent_spec in reversed(parents):
            parent_path = _resolve_extends_path(base_dir, parent_spec)
            if parent_path is None:
                state.fingerprints.append((base_dir, parent_spec, None))
                continue
            parent_opts, parent_trunc = cls._merge_chain(parent_path, depth + 1, state)
            for key, value in parent_opts.items():
                merged.setdefault(key, value)
            if len(merged) == len(_SCOPE_OPTION_KEYS):
                return merged, False
            if parent_trunc:
                return merged, True
        return merged, False

    @classmethod
    def _merge_parents(
        cls, data: dict, tsconfig_path: str, depth: int, state: _TsConfigWalkState
    ) -> tuple[dict[str, str], bool]:
        parents = cls._extends_parents(data)
        if not parents:
            return {}, False
        if depth >= _MAX_EXTENDS_DEPTH:
            return {}, True
        return cls._merge_extends(parents, os.path.dirname(tsconfig_path), depth, state)

    @classmethod
    def _merge_active_config(
        cls, tsconfig_path: str, real: str, depth: int, state: _TsConfigWalkState
    ) -> tuple[dict[str, str], bool]:
        data, fingerprint, load_truncated = cls._load(tsconfig_path)
        if real not in state.recorded:
            state.recorded.add(real)
            state.fingerprints.append(fingerprint)
        if load_truncated:
            return {}, True
        if not data:
            state.memo[real] = {}
            return {}, False
        resolved = cls._own_scope_options(data)
        if len(resolved) == len(_SCOPE_OPTION_KEYS):
            state.memo[real] = resolved
            return resolved, False
        parent_opts, parent_trunc = cls._merge_parents(data, tsconfig_path, depth, state)
        for key, value in parent_opts.items():
            resolved.setdefault(key, value)
        truncated = parent_trunc and len(resolved) < len(_SCOPE_OPTION_KEYS)
        if not truncated:
            state.memo[real] = resolved
        return resolved, truncated

    @classmethod
    def _merge_chain(
        cls, tsconfig_path: str, depth: int, state: _TsConfigWalkState
    ) -> tuple[dict[str, str], bool]:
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
    def resolve(cls, tsconfig_path: str | None) -> tuple[tuple[str, str, str], tuple]:
        if not tsconfig_path:
            return ("", "", ""), ()
        state = _TsConfigWalkState()
        opts, truncated = cls._merge_chain(tsconfig_path, 0, state)
        fingerprints = tuple(state.fingerprints)
        if truncated:
            resolved_md = opts.get("moduleDetection", "")
            resolved_mod = opts.get("module", "")
            if resolved_md == "force":
                return ("force", "", ""), (*fingerprints, ("__truncated__",))
            if resolved_md == "auto" and resolved_mod:
                return ("auto", resolved_mod, ""), (*fingerprints, ("__truncated__",))
            return ("legacy", "", ""), (*fingerprints, ("__truncated__",))
        return (
            opts.get("moduleDetection", ""),
            opts.get("module", ""),
            opts.get("jsx", ""),
        ), fingerprints
