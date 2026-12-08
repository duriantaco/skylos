"""Link request handlers to explicitly resolved cross-file helpers in their crate."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from . import reqwest
from .danger import (
    _INERT_ATTRIBUTES,
    _dedupe_findings,
    _ScopeAttributes,
    analyze_security_flow,
    is_async_function,
)

_SINK_FILE_HINTS = (
    b"reqwest",
    b"sqlx",
    b"diesel",
    b"rusqlite",
    b"postgres",
    b"mysql",
    b"Command",
    b"fs::",
    b"File::",
    b"OpenOptions",
    b"Redirect",
    b"Html",
    b"HttpResponse",
)
_CROSS_FILE_RULES = frozenset(
    {"SKY-D211", "SKY-D212", "SKY-D215", "SKY-D216", "SKY-D228", "SKY-D230"}
)
_EXPORT_VIS = frozenset({b"pub", b"pub(crate)", b"pub(super)"})


def _module_api(path):
    return "::".join(("@crate", *path))


def _reqwest_return(value):
    while value is not None and value.kind == "rust_helper_future":
        if any(
            rule == "SKY-D216" and not reqwest.has_dispatch(via)
            for rule, via, _ in value.pending_sinks
        ):
            return False
        value = value.awaited
    return True


@dataclass
class SiblingBindings:
    roots: dict
    helpers: dict


@dataclass
class _BindingState:
    project: object
    bases: dict
    exports: dict
    pending: list


def _has_non_inert_attr(node, reader: _ScopeAttributes) -> bool:
    prev = node.prev_named_sibling
    while prev and prev.type in {"attribute_item", "line_comment", "block_comment"}:
        if prev.type == "attribute_item":
            attr = next(iter(prev.named_children), None)
            name = next(iter(attr.named_children), None) if attr is not None else None
            if reader.text(name) not in _INERT_ATTRIBUTES:
                return True
        prev = prev.prev_named_sibling
    return False


def _ordinary_items(root):
    """Unconditional source items with no attribute that can replace the item."""
    reader = _ScopeAttributes(root.text)
    for node, conditional, _, _ in reader.scope_entries(root):
        if not conditional and not _has_non_inert_attr(node, reader):
            yield node


def _conditional_root(root) -> bool:
    for child in root.named_children:
        if child.type == "inner_attribute_item" and child.named_children:
            attr = child.named_children[0]
            if attr.named_children and attr.named_children[0].text in {b"cfg_attr", b"cfg"}:
                return True
    return False


def _file_may_contain_sink(source: bytes) -> bool:
    return any(hint in source for hint in _SINK_FILE_HINTS)


def _record_mod_decl(node, item, name: str, module, state: _BindingState) -> None:
    if node.child_by_field_name("body") is not None:
        return
    target = item.target
    possible = {module.directory / f"{name}.rs", module.directory / name / "mod.rs"}
    if target is not None and {p for p in possible if p in state.project.files} == {target.file}:
        state.bases[name] = _module_api(target.path)
        state.pending.append(target)


def _record_exported_fn(node, item, state: _BindingState) -> None:
    visibility = next((c for c in node.named_children if c.type == "visibility_modifier"), None)
    if visibility and b"".join(visibility.text.split()) in _EXPORT_VIS:
        state.exports[item] = node


def _record_module_item(node, module, state: _BindingState, *, may_sink: bool) -> None:
    if node.type not in {"function_item", "mod_item"}:
        return
    name_node = node.child_by_field_name("name")
    if name_node is None:
        return
    name = name_node.text.decode("utf-8", "replace")
    items = module.items.get(name, ())
    if len(items) != 1:
        return
    if node.type == "mod_item":
        _record_mod_decl(node, items[0], name, module, state)
    elif may_sink:
        _record_exported_fn(node, items[0], state)


def _load_clean_module_root(project, module, selected, roots):
    if module is None or project.files[module.file] not in selected or module in roots:
        return None
    root = project.source_tree(module.file)
    if (
        root is None
        or root.has_error
        or module.opaque
        or _conditional_root(root)
        or len(project.modules_by_file[module.file]) != 1
    ):
        return None
    return root


def _module_bindings(project, selected):
    """Use only ordinary mod declarations and already scanned Cargo sources."""
    roots = {}
    exports = {}
    pending = [crate.root for crate in project.crates if crate.kind in {"lib", "bin"}]
    while pending:
        module = pending.pop()
        root = _load_clean_module_root(project, module, selected, roots)
        if root is None:
            continue
        bases = {"crate": "@crate", "self": _module_api(module.path)}
        if module.parent:
            bases["super"] = _module_api(module.parent.path)
        roots[module] = bases
        state = _BindingState(project=project, bases=bases, exports=exports, pending=pending)
        may_sink = _file_may_contain_sink(root.text)
        for node in _ordinary_items(root):
            _record_module_item(node, module, state, may_sink=may_sink)
    return roots, exports


def _resolve_single_target(project, caller, segments, local, exports):
    resolved = project.resolve(caller, segments, local=local)
    if len(resolved) != 1 or resolved[0][0] != "item":
        return None
    target = resolved[0][1]
    if target in exports and caller.file != target.file and caller.crate is target.module.crate:
        return target
    return None


def _iter_caller_refs(project):
    for item in project.uses:
        if item.kind == "use" and not item.cfg:
            yield item.module, item.path, None
    for ref in project.path_refs:
        yield ref.module, ref.segments, ref.local


def _resolve_caller_targets(project, roots, exports):
    names = {item.name for item in exports}
    targets = defaultdict(set)
    for caller, segments, local in _iter_caller_refs(project):
        if caller not in roots or not segments or segments[-1] not in names:
            continue
        target = _resolve_single_target(project, caller, segments, local, exports)
        if target is not None:
            targets[caller].add(target)
    return targets


def _filter_helper_sinks(effects, key: int) -> dict[int, set[tuple[str, str]]]:
    sinks: dict[int, set[tuple[str, str]]] = {}
    for idx, entries in effects.get(key, {}).items():
        kept = {
            (rule, via)
            for rule, via in entries
            if rule in _CROSS_FILE_RULES and (rule != "SKY-D216" or reqwest.has_dispatch(via))
        }
        if kept:
            sinks[idx] = kept
    return sinks


def _build_caller_helpers(items, exports, summaries):
    helpers = {}
    for item in items:
        key = exports[item].start_byte
        returns, effects = summaries[item.file]
        sinks = _filter_helper_sinks(effects, key)
        returned = returns.get(key)
        if not _reqwest_return(returned):
            returned = None
        if not sinks and returned is None:
            continue
        path = (*item.module.path, item.name)
        helpers[_module_api(path)] = (
            "::".join(path),
            key,
            sinks,
            returned,
            is_async_function(exports[item]),
        )
    return helpers


def _summarize_target_files(project, targets):
    summaries = {}
    for target in set().union(*targets.values()):
        if target.file in summaries:
            continue
        tree = project.source_tree(target.file)
        flow = analyze_security_flow(
            tree, project.files[target.file], tree.text, siblings=SiblingBindings({}, {})
        )
        summaries[target.file] = flow.http_returns, flow.summaries
    return summaries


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
    """Trace request handlers into explicitly resolved cross-file helpers in the same crate."""
    if project is None or not project.complete:
        return []
    roots, exports = _module_bindings(project, selected)
    if not exports:
        return []
    targets = _resolve_caller_targets(project, roots, exports)
    if not targets:
        return []
    summaries = _summarize_target_files(project, targets)
    findings: list[dict] = []
    for caller, items in targets.items():
        helpers = _build_caller_helpers(items, exports, summaries)
        if helpers:
            findings.extend(_scan_caller_with_helpers(project, caller, roots[caller], helpers))
    return _dedupe_findings(findings)


def sibling_http_findings(project, selected) -> list[dict]:
    """Backward-compatible wrapper returning cross-file SKY-D216 SSRF findings."""
    return [row for row in sibling_security_findings(project, selected) if row.get("rule_id") == "SKY-D216"]
