"""Bounded cross-file sink summaries for TypeScript/JavaScript request taint.

When a route handler calls an imported project function, namespace function,
or method on a `new ImportedClass()` / imported service object, this module
summarises which positional arguments reach an unguarded sink inside that
helper by reusing `express_taint`'s full taint/sanitizer/sink engine.
"""

from __future__ import annotations

import os
import re
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path

from skylos.core.source_encoding import read_ecmascript_source_no_symlink

from ._helper_targets import (
    export_alias,
    export_route,
    resolve_this_field_binding,
    runtime_export,
)
from .core import TypeScriptCore
from .js_module_names import unwrap
from .project_helpers import _is_project_module, _resolve, nearest_project_root

_MAX_FILE_BYTES = 256 * 1024
_CACHE_LIMIT = 256
_MAX_DEPTH = 4
_BARREL_DEPTH = 3
_BARREL_WORK_LIMIT = 256
_PARAM_PREFIX = "@param#"
_FUNC_TYPES = frozenset(
    {
        "arrow_function",
        "function_declaration",
        "function_expression",
        "function",
        "generator_function",
        "generator_function_declaration",
    }
)
_CLASS_TYPES = frozenset({"class_declaration", "abstract_class_declaration", "class"})
_DEFAULT_EXPORT = "default"
_IDENT = "identifier"
_PARAM_LABEL = re.compile(r"@param#([0-9]+)")


@dataclass(frozen=True, slots=True)
class _Callable:
    module: str
    exported: str
    method: str | None = None
    instance: bool = False


@dataclass(frozen=True, slots=True)
class _ExportBinding:
    path: str
    local: str | None
    exported: str | None = field(compare=False)
    depth: int = field(compare=False)


@dataclass(frozen=True, slots=True)
class HelperSinkSummary:
    param_idx: int
    rule_id: str
    severity: str
    kind: str
    sink: str
    guard: str
    helper_file: str
    helper_line: int
    helper_name: str


def _node_text(source: bytes, node) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _record_object_pattern_seeds(
    pat, idx: int, source: bytes, seeds: dict[str, int]
) -> None:
    for prop in pat.named_children:
        if prop.type == "shorthand_property_identifier_pattern":
            seeds[_node_text(source, prop)] = idx
        elif prop.type == "pair_pattern":
            val = prop.child_by_field_name("value")
            if val is not None and val.type == _IDENT:
                seeds[_node_text(source, val)] = idx


def _extract_param_seeds(fn_node, source: bytes) -> dict[str, int]:
    """Map parameter identifier names (including 1-level destructuring) -> positional index."""
    single = fn_node.child_by_field_name("parameter")
    if single is not None:
        return {_node_text(source, single): 0} if single.type == _IDENT else {}
    params = fn_node.child_by_field_name("parameters")
    if params is None:
        return {}
    seeds: dict[str, int] = {}
    for idx, child in enumerate(params.named_children):
        pat = (
            child.child_by_field_name("pattern")
            if child.type in {"required_parameter", "optional_parameter"}
            else child
        )
        if pat is None:
            continue
        if pat.type == _IDENT:
            seeds[_node_text(source, pat)] = idx
        elif pat.type == "object_pattern":
            _record_object_pattern_seeds(pat, idx, source, seeds)
    return seeds


def _member_callable(member, method_name: str, source: bytes):
    if member.type == "method_definition":
        name = member.child_by_field_name("name")
        return (
            member
            if (name is not None and _node_text(source, name) == method_name)
            else None
        )
    if member.type == "public_field_definition":
        name = member.child_by_field_name("name")
        val = member.child_by_field_name("value")
        is_fn = val is not None and val.type in _FUNC_TYPES
        return (
            val
            if (is_fn and name is not None and _node_text(source, name) == method_name)
            else None
        )
    return None


def _find_class_method(class_node, method_name: str, source: bytes, *, instance: bool):
    body = class_node.child_by_field_name("body")
    if body is None:
        return None
    for member in reversed(body.named_children):
        static = any(child.type == "static" for child in member.children)
        if static == instance:
            continue
        hit = _member_callable(member, method_name, source)
        if hit is not None:
            return hit
    return None


def _find_object_method(obj_node, method_name: str, source: bytes):
    for child in obj_node.named_children:
        if child.type == "method_definition":
            name = child.child_by_field_name("name")
            if name is not None and _node_text(source, name) == method_name:
                return child
        elif child.type == "pair":
            key = child.child_by_field_name("key")
            val = child.child_by_field_name("value")
            if (
                key is not None
                and _node_text(source, key).strip("'\"`") == method_name
                and val is not None
                and val.type in _FUNC_TYPES
            ):
                return val
    return None


def _var_decl_value(decl_node, source: bytes, export_name: str):
    for decl in decl_node.named_children:
        if decl.type != "variable_declarator":
            continue
        name = decl.child_by_field_name("name")
        if name is not None and _node_text(source, name) == export_name:
            return decl.child_by_field_name("value")
    return None


def _unwrap_export_decl(child):
    if child.type != "export_statement":
        return child, False
    is_default = any(tok.type == _DEFAULT_EXPORT for tok in child.children)
    node = child.child_by_field_name("declaration") or child.child_by_field_name(
        "value"
    )
    return node, is_default


def _match_top_level_decl(child, source: bytes, name: str, *, local: bool = False):
    node, is_default = _unwrap_export_decl(child)
    if node is None:
        return None
    if is_default and not local:
        return node if name == _DEFAULT_EXPORT else None
    if node.type in {
        "function_declaration",
        "generator_function_declaration",
        *_CLASS_TYPES,
    }:
        declared = node.child_by_field_name("name")
        return (
            node
            if declared is not None and _node_text(source, declared) == name
            else None
        )
    if node.type in {"lexical_declaration", "variable_declaration"}:
        return _var_decl_value(node, source, name)
    return None


def _exported_decl_node(root, source: bytes, export_name: str):
    """Find a locally defined runtime export, including a local export alias."""
    local = None
    for child in root.named_children:
        if (
            not runtime_export(child, source)
            or child.child_by_field_name("source") is not None
        ):
            continue
        hit = _match_top_level_decl(child, source, export_name)
        if hit is not None and hit.type != _IDENT:
            return hit
        alias = export_alias(child, source, export_name) if hit is None else hit
        if alias is not None:
            local = _node_text(source, alias)
    return _local_declaration(root, source, local) if local is not None else None


def _local_declaration(root, source: bytes, local: str):
    for child in root.named_children:
        hit = _match_top_level_decl(child, source, local, local=True)
        if hit is not None:
            return hit
    return None


def _resolve_target_callable(root, source: bytes, target: _Callable):
    decl = unwrap(_exported_decl_node(root, source, target.exported))
    if decl is None:
        return None
    if target.method is None:
        return decl if decl.type in _FUNC_TYPES else None
    if decl.type in _CLASS_TYPES:
        return _find_class_method(decl, target.method, source, instance=target.instance)
    if decl.type == "object" and not target.instance:
        return _find_object_method(decl, target.method, source)
    return None


class HelperSinkAnalysis:
    """Hold source and summary caches for one request-taint scan."""

    def __init__(self, importer: str):
        self.project_root = nearest_project_root(importer) if importer else None
        self.contexts = OrderedDict()
        self.cache = OrderedDict()
        self.exports = OrderedDict()

    def resolve(self, importer: str, module: str) -> str | None:
        if self.project_root is None or not _is_project_module(module):
            return None
        target = _resolve(self.project_root, importer, module)
        return target if target != os.path.realpath(importer) else None

    def context(self, target_path: str):
        if target_path not in self.contexts:
            self.contexts[target_path] = self._read_context(target_path)
        self.contexts.move_to_end(target_path)
        ctx = self.contexts[target_path]
        if len(self.contexts) > _CACHE_LIMIT:
            self.contexts.popitem(last=False)
        return ctx

    def _read_context(self, target_path: str):
        try:
            text = read_ecmascript_source_no_symlink(
                target_path, max_bytes=_MAX_FILE_BYTES, project_root=self.project_root
            )
        except (OSError, UnicodeError, ValueError):
            return None
        if not text:
            return None
        source = text.encode("utf-8")
        root = TypeScriptCore(target_path, source).root_node
        if root is None or root.has_error:
            return None
        from .express_taint import _FileContext

        ctx = _FileContext(source, root, target_path)
        ctx.helper_sinks = self
        return ctx

    def summaries(self, importer: str, target: _Callable, ancestry: tuple):
        if len(ancestry) >= _MAX_DEPTH:
            return ()
        path = self.resolve(importer, target.module)
        if path is None:
            return ()
        identity = (path, target.exported, target.method, target.instance)
        if identity in ancestry:
            return ()
        chain = (*ancestry, identity)
        if chain not in self.cache:
            self.cache[chain] = self._summaries(path, target, chain)
        self.cache.move_to_end(chain)
        result = self.cache[chain]
        if len(self.cache) > _CACHE_LIMIT:
            self.cache.popitem(last=False)
        return result

    def _export_step(self, path, exported, depth):
        if exported is None:
            return _ExportBinding(path, None, None, depth), ()
        ctx = self.context(path)
        if ctx is None:
            return None, None
        route = export_route(ctx.root, ctx.module_names, exported)
        if route.local is not None:
            return _ExportBinding(path, route.local, exported, depth), ()
        return None, route.hops

    def _enqueue_exports(self, path, hops, depth, seen, pending) -> bool:
        for module, exported in hops:
            resolved = self.resolve(path, module)
            if resolved is None:
                return False
            key = (resolved, exported)
            if key in seen:
                continue
            if depth >= _BARREL_DEPTH:
                return False
            seen.add(key)
            pending.append((*key, depth + 1))
        return True

    def _barrel_binding(self, path, exported, depth):
        # Visit each export at its shortest depth so a diamond is evaluated once.
        seen = {(path, exported)}
        pending = deque([(path, exported, depth)])
        resolved = None
        work = 0
        while pending:
            path, exported, depth = pending.popleft()
            binding, hops = self._export_step(path, exported, depth)
            if binding is not None:
                if resolved is not None and binding != resolved:
                    return None
                resolved = binding
            if hops is None:
                return None
            work += len(hops)
            if work > _BARREL_WORK_LIMIT or not self._enqueue_exports(
                path, hops, depth, seen, pending
            ):
                return None
        return resolved

    def _cached_export(self, path, exported, depth=0):
        key = (path, exported, depth)
        if key not in self.exports:
            self.exports[key] = self._barrel_binding(*key)
        self.exports.move_to_end(key)
        if len(self.exports) > _CACHE_LIMIT:
            self.exports.popitem(last=False)
        return self.exports[key]

    def _resolve_across_barrels(self, path: str, target: _Callable):
        binding = self._cached_export(path, target.exported)
        if binding is not None and binding.local is None and target.method is not None:
            binding = self._cached_export(binding.path, target.method, binding.depth)
            target = _Callable(target.module, target.method)
        if binding is None or binding.exported is None:
            return None, None
        ctx = self.context(binding.path)
        if ctx is None:
            return None, None
        resolved = _Callable(
            target.module, binding.exported, target.method, target.instance
        )
        return ctx, _resolve_target_callable(ctx.root, ctx.source, resolved)

    def _summaries(self, path: str, target: _Callable, ancestry: tuple):
        ctx, fn = self._resolve_across_barrels(path, target)
        if ctx is None or fn is None:
            return ()
        label = (
            f"{target.exported}.{target.method}" if target.method else target.exported
        )
        return _summarize_callable(ctx, fn, label, ancestry)


def _summarize_callable(
    ctx, fn_node, helper_label: str, ancestry: tuple
) -> tuple[HelperSinkSummary, ...]:
    seeds = _extract_param_seeds(fn_node, ctx.source)
    if not seeds:
        return ()
    from .express_taint import TEXT, _HandlerSpec, _HandlerTaint, _SinkChecker, _Taint

    spec = _HandlerSpec(
        func=fn_node,
        framework="helper",
        seeded={
            name: _Taint(f"{_PARAM_PREFIX}{idx}", TEXT) for name, idx in seeds.items()
        },
    )
    taint = _HandlerTaint(ctx, spec)
    recorded: list[HelperSinkSummary] = []

    class _SummaryChecker(_SinkChecker):
        def _report(self, *report_args):
            node, rule_id, severity, _msg, _expr, label, kind, sink, guard = report_args
            idx = _param_index_from_label(label)
            if idx is not None:
                recorded.append(
                    HelperSinkSummary(
                        param_idx=idx,
                        rule_id=rule_id,
                        severity=severity,
                        kind=kind,
                        sink=sink,
                        guard=guard,
                        helper_file=ctx.file_path,
                        helper_line=node.start_point[0] + 1,
                        helper_name=helper_label,
                    )
                )

    _SummaryChecker(ctx, taint, ctx.file_path, helper_ancestry=ancestry).run()
    return tuple(recorded)


def _param_index_from_label(label: str) -> int | None:
    match = _PARAM_LABEL.search(label) if label else None
    return int(match[1]) if match is not None else None


def _resolve_ctor_member(names, obj, method: str) -> _Callable | None:
    bound = unwrap(names.bound_value(obj)) if obj.type == _IDENT else obj
    if bound is None or bound.type != "new_expression":
        return None
    ctor = unwrap(bound.child_by_field_name("constructor"))
    if ctor is None:
        return None
    imported = (
        names.import_binding(ctor)
        if ctor.type == _IDENT
        else names.invoked_member(ctor)
    )
    return _Callable(*imported, method, instance=True) if imported is not None else None


def _resolve_member_callee(checker, names, callee) -> _Callable | None:
    obj = unwrap(callee.child_by_field_name("object"))
    prop = callee.child_by_field_name("property")
    if obj is None or prop is None:
        return None
    method = _node_text(checker.source, prop)
    binding = names.import_binding(obj) if obj.type == _IDENT else None
    if binding is not None:
        return (
            _Callable(binding[0], method)
            if binding[1] == "*"
            else _Callable(*binding, method)
        )
    di_binding = resolve_this_field_binding(names, obj, checker.source)
    if di_binding is not None:
        return _Callable(*di_binding, method, instance=True)
    return _resolve_ctor_member(names, obj, method)


def _resolve_callee_target(checker, callee) -> _Callable | None:
    names = checker.ctx.module_names
    if callee.type == _IDENT:
        binding = names.import_binding(callee)
        return _Callable(*binding) if binding is not None else None
    if callee.type == "member_expression":
        return _resolve_member_callee(checker, names, callee)
    return None


def check_project_helper_sink(checker, node, callee, args) -> None:
    """Propagate request taint through imported project functions and class methods."""
    importer = checker.file_path
    if not importer or not checker.ctx.imports:
        return
    resolved = _resolve_callee_target(checker, callee)
    if resolved is None or not _is_project_module(resolved.module):
        return
    summaries = checker.ctx.helper_sinks.summaries(
        importer, resolved, checker.helper_ancestry
    )
    for item in summaries:
        if item.param_idx >= len(args):
            continue
        arg = args[item.param_idx]
        found = checker._unguarded(arg, item.kind, node)
        if found is None:
            continue
        helper_base = Path(item.helper_file).name
        msg = (
            f"Request data reaches {item.sink} via "
            f"{helper_base}:{item.helper_name}() (line {item.helper_line})."
        )
        checker._report(
            node,
            item.rule_id,
            item.severity,
            msg,
            arg,
            found.label,
            item.kind,
            f"{helper_base}:{item.helper_name}() -> {item.sink}",
            item.guard,
        )
