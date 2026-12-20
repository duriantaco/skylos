"""Inherited TypeScript compiler-option resolution for module-scope classification."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

_MAX_EXTENDS_DEPTH = 512
_MAX_EXTENDS_FILES = 1024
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


@dataclass
class _TsConfigFrame:
    real: str
    depth: int
    base_dir: str
    resolved: dict[str, str]
    pending_parents: list[str]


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
    def _load_unchecked_config(
        cls, tsconfig_path: str, real: str, state: _TsConfigWalkState
    ) -> tuple[dict | None, bool]:
        data, fingerprint, load_truncated = cls._load(tsconfig_path)
        if real not in state.recorded:
            state.recorded.add(real)
            state.fingerprints.append(fingerprint)
        if load_truncated:
            return None, True
        return data, False

    @classmethod
    def _enter_config(
        cls, tsconfig_path: str, depth: int, state: _TsConfigWalkState
    ) -> tuple[_TsConfigFrame | None, dict[str, str], bool]:
        real = os.path.realpath(tsconfig_path)
        if real in state.active or len(state.fingerprints) >= _MAX_EXTENDS_FILES:
            return None, {}, True
        if real in state.memo:
            return None, state.memo[real], False
        data, load_truncated = cls._load_unchecked_config(tsconfig_path, real, state)
        if load_truncated:
            return None, {}, True
        resolved = cls._own_scope_options(data) if data else {}
        parents = cls._extends_parents(data) if data else []
        if not parents or len(resolved) == len(_SCOPE_OPTION_KEYS):
            state.memo[real] = resolved
            return None, resolved, False
        if depth >= _MAX_EXTENDS_DEPTH:
            return None, resolved, True
        state.active.add(real)
        frame = _TsConfigFrame(
            real=real,
            depth=depth,
            base_dir=os.path.dirname(tsconfig_path),
            resolved=resolved,
            pending_parents=list(parents),
        )
        return frame, {}, False

    @staticmethod
    def _deliver_result(
        stack: list[_TsConfigFrame],
        state: _TsConfigWalkState,
        opts: dict[str, str],
        truncated: bool,
    ) -> tuple[dict[str, str], bool]:
        while stack:
            parent = stack[-1]
            for key, value in opts.items():
                parent.resolved.setdefault(key, value)
            if len(parent.resolved) == len(_SCOPE_OPTION_KEYS):
                stack.pop()
                state.active.discard(parent.real)
                state.memo[parent.real] = parent.resolved
                opts, truncated = parent.resolved, False
            elif truncated:
                stack.pop()
                state.active.discard(parent.real)
                opts, truncated = parent.resolved, True
            else:
                return {}, False
        return opts, truncated

    @classmethod
    def _merge_chain(
        cls, tsconfig_path: str, state: _TsConfigWalkState
    ) -> tuple[dict[str, str], bool]:
        from .resolve import _resolve_extends_path

        frame, opts, truncated = cls._enter_config(tsconfig_path, 0, state)
        if frame is None:
            return opts, truncated
        stack: list[_TsConfigFrame] = [frame]
        while stack:
            top = stack[-1]
            if not top.pending_parents:
                stack.pop()
                state.active.discard(top.real)
                state.memo[top.real] = top.resolved
                opts, truncated = cls._deliver_result(stack, state, top.resolved, False)
                continue
            parent_spec = top.pending_parents.pop()
            parent_path = _resolve_extends_path(top.base_dir, parent_spec)
            if parent_path is None:
                state.fingerprints.append((top.base_dir, parent_spec, None))
                if len(state.fingerprints) >= _MAX_EXTENDS_FILES:
                    opts, truncated = cls._deliver_result(stack, state, {}, True)
                continue
            child_frame, child_opts, child_trunc = cls._enter_config(
                parent_path, top.depth + 1, state
            )
            if child_frame is not None:
                stack.append(child_frame)
            else:
                opts, truncated = cls._deliver_result(
                    stack, state, child_opts, child_trunc
                )
        return opts, truncated

    @staticmethod
    def _norm_opt(opts: dict, key: str) -> str:
        val = opts.get(key)
        return val.strip().lower() if isinstance(val, str) else ""

    @classmethod
    def resolve(cls, tsconfig_path: str | None) -> tuple[tuple[str, str, str], tuple]:
        if not tsconfig_path:
            return ("", "", ""), ()
        state = _TsConfigWalkState()
        opts, truncated = cls._merge_chain(tsconfig_path, state)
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
