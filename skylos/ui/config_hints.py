"""Suggest exact external entrypoints and group repeated scan findings."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

_DEAD_CODE_CLUSTER_SECTIONS = (
    "unused_functions",
    "unused_classes",
    "unused_variables",
)
_RULE_CLUSTER_SECTIONS = (
    "danger",
    "reliability",
    "quality",
    "ai_defects",
    "unused_files",
)
_MAIN_SOURCE_ROOTS = frozenset({"src", "app", "lib", "pkg", "packages"})


def _toml_str(value: str) -> str:
    return json.dumps(str(value))


def _relative_path(filepath: Any, project_root: Path | None) -> Path | None:
    if not filepath:
        return None
    path = Path(str(filepath))
    if project_root is None:
        return path
    try:
        return path.resolve().relative_to(project_root.resolve())
    except (OSError, ValueError):
        return path


def _relative_dir(filepath: Any, project_root: Path | None) -> str | None:
    rel = _relative_path(filepath, project_root)
    if rel is None:
        return None
    parent = rel.parent.as_posix().strip("./")
    if not parent or parent == ".":
        return None
    return parent


def _is_top_level_source_root(rel_dir: str, project_root: Path | None) -> bool:
    if "/" in rel_dir:
        return False
    lowered = rel_dir.lower()
    if lowered in _MAIN_SOURCE_ROOTS:
        return True
    if project_root is None:
        return False
    repo_slug = project_root.resolve().name.lower().replace("-", "_")
    return lowered == repo_slug


def _table_prefix(standalone: bool) -> str:
    return "" if standalone else "tool.skylos."


def suggestion_file(project_root: Path | None, *, default: str = "pyproject.toml") -> str:
    from skylos.config import CONFIG_FILE_NAMES

    if project_root:
        root = Path(project_root)
        if root.is_file():
            root = root.parent
        for name in CONFIG_FILE_NAMES:
            if (root / name).is_file():
                return name
    return default


def entrypoint_suggestion(
    item: dict[str, Any], *, standalone: bool = False
) -> dict[str, Any] | None:
    if item.get("entrypoint_hint") != "celery":
        return None
    name = item.get("full_name")
    kind = item.get("type")
    if kind not in ("variable", "constant") or not isinstance(name, str):
        return None
    # Entry selectors accept globs. Only emit an exact dotted Python name.
    if not all(part.isidentifier() for part in name.split(".")):
        return None
    return {
        "kind": "entrypoint_variable",
        "count": 1,
        "summary": f"If celery -A loads {name} externally, declare it as an entrypoint.",
        "toml": (
            f"[[{_table_prefix(standalone)}dead_code.entrypoints]]\n"
            f"type = {_toml_str(kind)}\n"
            f'full_name = "{name}"\n'
            'reason = "Loaded by an external celery -A command"'
        ),
        "samples": [],
    }


def _sample_names(items: list[dict[str, Any]], limit: int = 4) -> list[str]:
    names = []
    for item in items:
        label = item.get("name") or item.get("simple_name") or item.get("file") or ""
        if label and label not in names:
            names.append(str(label))
        if len(names) >= limit:
            break
    return names


def _dead_code_items(result: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for section in _DEAD_CODE_CLUSTER_SECTIONS:
        for item in result.get(section) or ():
            if isinstance(item, dict):
                items.append(item)
    return items


def _decorator_clusters(
    items: list[dict[str, Any]], *, min_cluster: int, prefix: str
) -> list[dict[str, Any]]:
    by_decorator: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in items:
        for dec in item.get("decorators") or ():
            text = str(dec).lstrip("@").strip()
            if text:
                by_decorator[text].append(item)

    suggestions = []
    for decorator, group in sorted(
        by_decorator.items(), key=lambda pair: (-len(pair[1]), pair[0])
    ):
        if len(group) < min_cluster:
            continue
        toml = (
            f"[[{prefix}dead_code.entrypoints]]\n"
            f"decorators = [{_toml_str(decorator)}]\n"
            f'reason = "registered via @{decorator}"'
        )
        suggestions.append(
            {
                "kind": "entrypoint_decorator",
                "count": len(group),
                "summary": (
                    f"{len(group)} flagged symbols share decorator @{decorator} "
                    "(entrypoint roots also keep helpers they call alive)"
                ),
                "toml": toml,
                "samples": _sample_names(group),
            }
        )
    return suggestions


def _parent_class_clusters(
    items: list[dict[str, Any]], *, min_cluster: int, prefix: str
) -> list[dict[str, Any]]:
    by_class: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in items:
        if item.get("type") != "method":
            continue
        name = str(item.get("name") or "")
        if "." not in name:
            continue
        owner = name.rsplit(".", 1)[0]
        if owner:
            by_class[owner].append(item)

    suggestions = []
    for owner, group in sorted(
        by_class.items(), key=lambda pair: (-len(pair[1]), pair[0])
    ):
        if len(group) < min_cluster:
            continue
        toml = (
            f"[[{prefix}dead_code.entrypoints]]\n"
            'type = "method"\n'
            f"parent = {{ name = {_toml_str(owner)} }}\n"
            f'reason = "methods dispatched dynamically on {owner}"'
        )
        suggestions.append(
            {
                "kind": "entrypoint_parent",
                "count": len(group),
                "summary": f"{len(group)} flagged methods belong to class {owner}",
                "toml": toml,
                "samples": _sample_names(group),
            }
        )
    return suggestions


def _directory_dead_code_clusters(
    items: list[dict[str, Any]],
    project_root: Path | None,
    *,
    min_cluster: int,
    prefix: str,
) -> list[dict[str, Any]]:
    by_dir: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in items:
        rel_dir = _relative_dir(item.get("file"), project_root)
        if rel_dir and not _is_top_level_source_root(rel_dir, project_root):
            by_dir[rel_dir].append(item)

    suggestions = []
    for rel_dir, group in sorted(
        by_dir.items(), key=lambda pair: (-len(pair[1]), pair[0])
    ):
        if len(group) < min_cluster:
            continue
        glob = f"{rel_dir}/**"
        toml = f"[{prefix}dead_code]\nentrypoint_paths = [{_toml_str(glob)}]"
        suggestions.append(
            {
                "kind": "entrypoint_path",
                "count": len(group),
                "summary": (
                    f"{len(group)} flagged symbols live under {rel_dir}/ "
                    "(keeps helpers they call alive; still catches unused imports)"
                ),
                "toml": toml,
                "samples": _sample_names(group),
            }
        )
    return suggestions


def _collect_dir_rule_groups(
    result: dict[str, Any], project_root: Path | None
) -> dict[tuple[str, str], list[dict[str, Any]]]:
    by_dir_rule: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for section in _RULE_CLUSTER_SECTIONS:
        for item in result.get(section) or ():
            if not isinstance(item, dict):
                continue
            rule_id = str(item.get("rule_id") or item.get("id") or "").strip().upper()
            rel_dir = _relative_dir(
                item.get("file") or item.get("file_path"), project_root
            )
            if rule_id and rel_dir:
                by_dir_rule[(rel_dir, rule_id)].append(item)
    return by_dir_rule


def _directory_rule_clusters(
    result: dict[str, Any],
    project_root: Path | None,
    *,
    min_cluster: int,
    prefix: str,
) -> list[dict[str, Any]]:
    by_dir_rule = _collect_dir_rule_groups(result, project_root)
    suggestions = []
    for (rel_dir, rule_id), group in sorted(
        by_dir_rule.items(), key=lambda pair: (-len(pair[1]), pair[0])
    ):
        if len(group) < min_cluster:
            continue
        glob = f"{rel_dir}/**"
        toml = (
            f"[{prefix}overrides.{_toml_str(glob)}]\n"
            f"ignore = [{_toml_str(rule_id)}]\n"
            'reason = "explain why this folder is exempt"'
        )
        suggestions.append(
            {
                "kind": "path_override",
                "count": len(group),
                "summary": f"{len(group)} {rule_id} findings cluster under {rel_dir}/",
                "toml": toml,
                "samples": _sample_names(group),
            }
        )
    return suggestions


def suggest_config_rules(
    result: dict[str, Any],
    project_root: Path | None = None,
    *,
    min_cluster: int = 3,
    standalone: bool = False,
    limit: int = 8,
    include_singletons: bool = True,
) -> list[dict[str, Any]]:
    """Prefer exact entrypoints before broader convention and folder rules."""
    if not isinstance(result, dict):
        return []
    prefix = _table_prefix(standalone)
    dead_items = _dead_code_items(result)
    exact = [
        entry
        for item in dead_items
        if include_singletons
        and (entry := entrypoint_suggestion(item, standalone=standalone))
    ]
    suggestions = [
        *_decorator_clusters(dead_items, min_cluster=min_cluster, prefix=prefix),
        *_parent_class_clusters(dead_items, min_cluster=min_cluster, prefix=prefix),
        *_directory_dead_code_clusters(
            dead_items, project_root, min_cluster=min_cluster, prefix=prefix
        ),
        *_directory_rule_clusters(
            result, project_root, min_cluster=min_cluster, prefix=prefix
        ),
    ]
    suggestions.sort(key=lambda entry: (-entry["count"], entry["kind"]))
    return (exact + suggestions)[:limit]


def terminal_config_tip(
    result: dict[str, Any], project_root: Path | None = None
) -> str | None:
    """Return a concise terminal hint when clustered findings look repo-specific."""
    if not isinstance(result, dict):
        return None
    # The finding already shows single-symbol guidance. Keep this tip for groups.
    suggestions = suggest_config_rules(
        result, project_root=project_root, limit=1, include_singletons=False
    )
    if suggestions:
        top = suggestions[0]
        return (
            f"Repeated pattern ({top['summary']}). "
            "Run skylos whitelist --suggest to configure 1 rule instead of inline ignores."
        )
    if len(_dead_code_items(result)) >= 8:
        return (
            "Many repo-specific findings? Run skylos whitelist --suggest "
            "for entrypoints/overrides, or skylos baseline . to freeze legacy debt."
        )
    return None
