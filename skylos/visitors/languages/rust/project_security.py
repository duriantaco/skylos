"""Link request handlers to explicitly resolved cross-file and cross-crate Rust helpers.

Supports:
- Free `pub`/`pub(crate)`/`pub(super)` functions within a crate and `pub` functions
  across workspace library crates.
- Inherent `impl Type { pub fn method(&self, ...) }` methods on project structs/enums.
- Up to four cross-file helper calls.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from . import reqwest
from ._project_security_index import (
    ExportEntry,
    ProjectIndex,
    index_project,
    resolve_caller_targets,
)
from .danger import _dedupe_findings, analyze_security_flow, is_async_function

_CROSS_FILE_RULES = frozenset(
    {"SKY-D211", "SKY-D212", "SKY-D215", "SKY-D216", "SKY-D228", "SKY-D230"}
)
_MAX_HELPER_HOPS = 4


@dataclass
class SiblingBindings:
    roots: dict
    helpers: dict


def _reqwest_return(value):
    while value is not None and value.kind == "rust_helper_future":
        if any(
            rule == "SKY-D216" and not reqwest.has_dispatch(via)
            for rule, via, _ in value.pending_sinks
        ):
            return False
        value = value.awaited
    return True


def _filter_helper_sinks(effects, key: int) -> dict[int, set[tuple[str, str]]]:
    sinks: dict[int, set[tuple[str, str]]] = {}
    for param_i, entries in effects.get(key, {}).items():
        kept = {
            (rule, via)
            for rule, via in entries
            if rule in _CROSS_FILE_RULES and (rule != "SKY-D216" or reqwest.has_dispatch(via))
        }
        if kept:
            sinks[param_i] = kept
    return sinks


def _summarized_helper(entry: ExportEntry, summary):
    if summary is None:
        return None
    key = entry.node.start_byte
    returns, effects = summary
    sinks = _filter_helper_sinks(effects, key)
    returned = returns.get(key)
    if not _reqwest_return(returned):
        returned = None
    if not sinks and returned is None:
        return None
    return entry.display_name, key, sinks, returned, is_async_function(entry.node)


def _export_api_paths(entry: ExportEntry, aliases: dict | None) -> tuple[str, ...]:
    paths = aliases.get(entry.item, ()) if aliases else ()
    return (entry.api_path, *paths)


def _build_caller_helpers(
    entries: set[ExportEntry], summaries: dict, reexport_aliases: dict | None = None
) -> dict:
    entry_paths = [
        (entry, _export_api_paths(entry, reexport_aliases)) for entry in entries
    ]
    target_counts = Counter(path for _, paths in entry_paths for path in paths)
    helpers = {}
    for entry, paths in entry_paths:
        payload = _summarized_helper(entry, summaries.get(entry.file))
        if payload is not None:
            helpers.update((path, payload) for path in paths if target_counts[path] == 1)
    return helpers


def _merge_summary(existing, returns, effects):
    if existing is None:
        return dict(returns), {k: {i: set(v) for i, v in m.items()} for k, m in effects.items()}
    merged_ret, merged_eff = existing
    merged_ret.update(returns)
    for key, param_map in effects.items():
        dst = merged_eff.setdefault(key, {})
        for param_i, entries in param_map.items():
            dst.setdefault(param_i, set()).update(entries)
    return merged_ret, merged_eff


def _summarize_direct_files(idx: ProjectIndex, targets: dict[object, set[ExportEntry]]) -> dict:
    summaries: dict = {}
    direct_files = {
        entry.file
        for entries in targets.values()
        for entry in entries
        if entry.file in idx.sink_hint_files
    }
    for fpath in direct_files:
        tree = idx.project.source_tree(fpath)
        flow = analyze_security_flow(
            tree, idx.project.files[fpath], tree.text, siblings=SiblingBindings({}, {})
        )
        summaries[fpath] = _merge_summary(None, flow.http_returns, flow.summaries)
    return summaries


def _extend_helper_summaries(idx: ProjectIndex, targets: dict, summaries: dict) -> None:
    targeted_files = {entry.file for entries in targets.values() for entry in entries}
    callers = {caller: entries for caller, entries in targets.items() if caller.file in targeted_files}
    prior_helpers = {}
    for _ in range(_MAX_HELPER_HOPS - 1):
        propagated = _one_helper_round(idx, callers, summaries, prior_helpers)
        if not propagated:
            break
        for path, returns, effects in propagated:
            summaries[path] = _merge_summary(summaries.get(path), returns, effects)


def _one_helper_round(idx, callers, summaries, prior_helpers):
    propagated = []
    for caller, entries in callers.items():
        helpers = _build_caller_helpers(entries, summaries, idx.reexport_aliases)
        if not helpers or helpers == prior_helpers.get(caller):
            continue
        prior_helpers[caller] = helpers
        tree = idx.project.source_tree(caller.file)
        flow = analyze_security_flow(
            tree,
            idx.project.files[caller.file],
            tree.text,
            siblings=SiblingBindings(idx.roots[caller], helpers),
        )
        propagated.append((caller.file, flow.http_returns, flow.summaries))
    return propagated


def _scan_caller_with_helpers(project, caller, bases, helpers) -> list[dict]:
    helper_prefixes = tuple(f"{entry[0]}()" for entry in helpers.values())
    tree = project.source_tree(caller.file)
    flow = analyze_security_flow(
        tree, project.files[caller.file], tree.text, siblings=SiblingBindings(bases, helpers)
    )
    out: list[dict] = []
    for row in flow.findings:
        rid = row.get("rule_id")
        via = ((row.get("metadata") or {}).get("rust_flow") or {}).get("via") or ""
        if rid == "SKY-D216" or (rid in _CROSS_FILE_RULES and via.startswith(helper_prefixes)):
            out.append(row)
    return out


def sibling_security_findings(project, selected) -> list[dict]:
    """Trace request handlers into resolved cross-file, cross-crate, and `impl` helpers."""
    if project is None or not project.complete:
        return []
    idx = index_project(project, selected)
    if not idx.fn_exports and not idx.type_methods:
        return []
    targets = resolve_caller_targets(idx)
    if not targets:
        return []
    summaries = _summarize_direct_files(idx, targets)
    _extend_helper_summaries(idx, targets, summaries)
    findings: list[dict] = []
    for caller, entries in targets.items():
        helpers = _build_caller_helpers(entries, summaries, idx.reexport_aliases)
        if helpers:
            findings.extend(_scan_caller_with_helpers(project, caller, idx.roots[caller], helpers))
    return _dedupe_findings(findings)


def sibling_http_findings(project, selected) -> list[dict]:
    """Backward-compatible wrapper returning cross-file SKY-D216 SSRF findings."""
    return [row for row in sibling_security_findings(project, selected) if row.get("rule_id") == "SKY-D216"]
