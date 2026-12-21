"""Resolve ``tsconfig`` ``extends`` targets inside a package directory."""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import unquote

_MAX_EXPORT_STEPS = 128
_MAX_EXPORT_DEPTH = 16
_TSCONFIG_EXPORT_CONDITIONS = frozenset({"types", "node", "require", "default"})

_EXPORT_UNMATCHED = "unmatched"
_EXPORT_MATCHED = "matched"
_EXPORT_MISSING = "missing"
_EXPORT_NULL = "null"
_EXPORT_INVALID = "invalid"
_EXPORT_BUDGET = "budget"


def _safe_file_inside(candidate: str, real_pkg_dir: str) -> str | None:
    if not os.path.isfile(candidate):
        return None
    real_cand = os.path.realpath(candidate)
    try:
        if os.path.commonpath((real_cand, real_pkg_dir)) != real_pkg_dir:
            return None
    except ValueError:
        return None
    return real_cand


def _package_json_dict(pkg_dir: str) -> dict:
    pkg_json = os.path.join(pkg_dir, "package.json")
    try:
        data = json.loads(Path(pkg_json).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


class _WorkspaceExportsResolver:
    """Resolve ``tsconfig`` ``extends`` targets through ``package.json`` ``exports``."""

    @staticmethod
    def _is_invalid_segment(segment: str) -> bool:
        if segment in {"", ".", ".."} or segment.lower() == "node_modules":
            return True
        if "%" not in segment:
            return False
        decoded = unquote(segment)
        return (
            decoded.lower() in {".", "..", "node_modules"}
            or "/" in decoded
            or "\\" in decoded
        )

    @classmethod
    def _is_valid_target(cls, target: str) -> bool:
        if not isinstance(target, str) or not target.startswith("./") or "\\" in target:
            return False
        return not any(
            cls._is_invalid_segment(segment) for segment in target[2:].split("/")
        )

    @staticmethod
    def _match_wildcard(export_key: str, exports: dict) -> tuple[str, object] | None:
        matches: list[tuple[int, int, str, object]] = []
        for pattern, target_entry in exports.items():
            if not isinstance(pattern, str) or pattern.count("*") != 1:
                continue
            prefix, suffix = pattern.split("*", 1)
            if len(export_key) < len(prefix) + len(suffix) or not export_key.startswith(
                prefix
            ):
                continue
            if suffix and not export_key.endswith(suffix):
                continue
            end = len(export_key) - len(suffix) if suffix else len(export_key)
            matches.append(
                (len(prefix), len(pattern), export_key[len(prefix) : end], target_entry)
            )
        if not matches:
            return None
        matches.sort(key=lambda item: (item[0], item[1]), reverse=True)
        _, _, matched, target_entry = matches[0]
        return matched, target_entry

    @classmethod
    def _eval_str(
        cls, entry: str, pkg_dir: str, matched_star: str | None
    ) -> tuple[str | None, str]:
        if not cls._is_valid_target(entry):
            return None, _EXPORT_INVALID
        target = entry.replace("*", matched_star) if matched_star is not None else entry
        if matched_star is not None and not cls._is_valid_target(target):
            return None, _EXPORT_INVALID
        found = _safe_file_inside(os.path.join(pkg_dir, target), pkg_dir)
        return (found, _EXPORT_MATCHED) if found is not None else (None, _EXPORT_MISSING)

    @classmethod
    def _eval_alternatives(
        cls,
        entries,
        pkg_dir: str,
        matched_star: str | None,
        budget: list[int],
        depth: int,
    ) -> tuple[str | None, str]:
        last_failure = _EXPORT_UNMATCHED
        saw_null = False
        for item in entries:
            resolved, outcome = cls._eval_target(
                item, pkg_dir, matched_star, budget, depth + 1
            )
            if outcome == _EXPORT_MATCHED and resolved is not None:
                return resolved, _EXPORT_MATCHED
            if outcome == _EXPORT_BUDGET:
                return None, _EXPORT_BUDGET
            if outcome == _EXPORT_NULL:
                saw_null = True
            elif outcome != _EXPORT_UNMATCHED:
                last_failure = outcome
        if last_failure == _EXPORT_UNMATCHED and saw_null:
            return None, _EXPORT_NULL
        return None, last_failure

    @classmethod
    def _eval_list(
        cls,
        items: list,
        pkg_dir: str,
        matched_star: str | None,
        budget: list[int],
        depth: int,
    ) -> tuple[str | None, str]:
        if not items:
            return None, _EXPORT_NULL
        return cls._eval_alternatives(items, pkg_dir, matched_star, budget, depth)

    @classmethod
    def _eval_dict(
        cls,
        mapping: dict,
        pkg_dir: str,
        matched_star: str | None,
        budget: list[int],
        depth: int,
    ) -> tuple[str | None, str]:
        candidates = (
            sub_entry
            for cond, sub_entry in mapping.items()
            if cond in _TSCONFIG_EXPORT_CONDITIONS
        )
        return cls._eval_alternatives(candidates, pkg_dir, matched_star, budget, depth)

    @classmethod
    def _eval_target(
        cls,
        entry: object,
        pkg_dir: str,
        matched_star: str | None,
        budget: list[int],
        depth: int,
    ) -> tuple[str | None, str]:
        if depth > _MAX_EXPORT_DEPTH or budget[0] >= _MAX_EXPORT_STEPS:
            return None, _EXPORT_BUDGET
        budget[0] += 1
        if entry is None:
            return None, _EXPORT_NULL
        if isinstance(entry, str):
            return cls._eval_str(entry, pkg_dir, matched_star)
        if isinstance(entry, list):
            return cls._eval_list(entry, pkg_dir, matched_star, budget, depth)
        if isinstance(entry, dict):
            return cls._eval_dict(entry, pkg_dir, matched_star, budget, depth)
        return None, _EXPORT_INVALID

    @classmethod
    def _lookup_key(
        cls, pkg_dir: str, exports: dict, export_key: str
    ) -> tuple[str | None, str]:
        if export_key in exports:
            return cls._eval_target(exports[export_key], pkg_dir, None, [0], 0)
        matched_entry = cls._match_wildcard(export_key, exports)
        if matched_entry is None:
            return None, _EXPORT_UNMATCHED
        matched_star, target_entry = matched_entry
        return cls._eval_target(target_entry, pkg_dir, matched_star, [0], 0)

    @staticmethod
    def _candidate_keys(subpath: str) -> tuple[str, ...]:
        if not subpath:
            return (".", "./tsconfig.json")
        if subpath.endswith(".json"):
            return (f"./{subpath}",)
        return (f"./{subpath}", f"./{subpath}.json")

    @classmethod
    def _resolve_root_only(
        cls, pkg_dir: str, exports: object, subpath: str
    ) -> tuple[str | None, bool]:
        if subpath:
            return None, True
        resolved, _ = cls._eval_target(exports, pkg_dir, None, [0], 0)
        return resolved, True

    @staticmethod
    def _map_kind(exports: dict) -> str:
        has_dot = False
        has_non_dot = False
        for key in exports:
            if isinstance(key, str) and key.startswith("."):
                has_dot = True
            else:
                has_non_dot = True
        if has_dot and has_non_dot:
            return "mixed"
        return "subpaths" if has_dot else "conditions"

    @classmethod
    def resolve(
        cls, pkg_dir: str, exports: object, subpath: str
    ) -> tuple[str | None, bool]:
        if exports is None:
            return None, False
        if not isinstance(exports, dict):
            return cls._resolve_root_only(pkg_dir, exports, subpath)
        kind = cls._map_kind(exports)
        if kind == "mixed":
            return None, True
        if kind == "conditions":
            return cls._resolve_root_only(pkg_dir, exports, subpath)
        for export_key in cls._candidate_keys(subpath):
            resolved, outcome = cls._lookup_key(pkg_dir, exports, export_key)
            if resolved is not None:
                return resolved, True
            if outcome in {_EXPORT_NULL, _EXPORT_BUDGET}:
                return None, True
        return None, True


def _resolve_exports_subpath(
    pkg_dir: str, exports: object, subpath: str
) -> tuple[str | None, bool]:
    return _WorkspaceExportsResolver.resolve(pkg_dir, exports, subpath)


def _fallback_candidates(pkg_dir: str, subpath: str, data: dict) -> list[str]:
    if subpath:
        base = os.path.join(pkg_dir, subpath)
        candidates = [base]
        if not subpath.endswith(".json"):
            candidates.append(base + ".json")
        if os.path.isdir(base):
            candidates.append(os.path.join(base, "tsconfig.json"))
        return candidates
    candidates = []
    pkg_ts = data.get("tsconfig")
    if isinstance(pkg_ts, str):
        candidates.append(os.path.normpath(os.path.join(pkg_dir, pkg_ts)))
    candidates.append(os.path.join(pkg_dir, "tsconfig.json"))
    return candidates


def resolve_tsconfig_in_package_dir_with_status(
    pkg_dir: str, subpath: str, *, pkg_data: dict | None = None
) -> tuple[str | None, bool]:
    """Resolve a ``tsconfig`` target inside a package directory."""
    data = pkg_data if pkg_data is not None else _package_json_dict(pkg_dir)
    if data.get("exports") is not None:
        resolved, handled = _resolve_exports_subpath(pkg_dir, data["exports"], subpath)
        if handled:
            return resolved, True
    for cand in _fallback_candidates(pkg_dir, subpath, data):
        if (found := _safe_file_inside(cand, pkg_dir)) is not None:
            return found, False
    return None, False


def _resolve_in_workspace_pkg(
    pkg_dir: str, subpath: str, *, pkg_data: dict | None = None
) -> str | None:
    resolved, _ = resolve_tsconfig_in_package_dir_with_status(
        pkg_dir, subpath, pkg_data=pkg_data
    )
    return resolved
