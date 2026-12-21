"""AST property-mutation recording, alias propagation, and builtin helper provenance."""

from __future__ import annotations

from collections import defaultdict

from skylos.core.js_ast import call_arguments, string_literal_value

from .require_provenance_ast import (
    _NODE_MODULE_SPECS,
    _NODE_PATH_SPECS,
    _NODE_URL_SPECS,
    _PATH_HELPER_NAMES,
    _TRACKED_MUTATED_PROPS,
    _URL_HELPER_NAMES,
    BindingInfo,
    BindingKey,
    RequireScopeCollector,
    ident_text,
    resolve_scope_name,
    static_prop,
    unwrap_expr,
)
from .require_provenance_order import (
    AwaitOrderIndex,
    bfs_reachable,
)
from .require_provenance_timing import (
    PropMutationTiming,
    _MutationIndex,
)

__all__ = [
    "AwaitOrderIndex",
    "BuiltinHelperProvenance",
    "PropMutationRecorder",
    "build_mutated_obj_mutations",
]

_KEYED_MUTATOR_PAIRS = frozenset(
    {
        ("Object", "defineProperty"),
        ("Reflect", "set"),
        ("Reflect", "defineProperty"),
        ("Reflect", "deleteProperty"),
    }
)
_ASSIGN_MUTATOR_PAIRS = frozenset({("Object", "assign"), ("Object", "defineProperties")})
_BUILTIN_SPEC_TAGS = {
    **{spec: "module" for spec in _NODE_MODULE_SPECS},
    **{spec: "path" for spec in _NODE_PATH_SPECS},
    **{spec: "url" for spec in _NODE_URL_SPECS},
}


class PropMutationRecorder:
    """Record AST property mutations targeting module/path/url bindings."""

    def __init__(self, collector: RequireScopeCollector) -> None:
        self.c = collector
        self.core = collector.core

    def _unwrap_target_obj(self, obj_expr):
        obj = unwrap_expr(obj_expr)
        if (
            obj is not None
            and obj.type in {"member_expression", "subscript_expression"}
            and static_prop(self.core, obj) in {"posix", "win32"}
        ):
            return unwrap_expr(obj.child_by_field_name("object"))
        return obj

    def _mark_obj_prop(self, obj_expr, prop: str | None, stmt_node) -> None:
        obj = self._unwrap_target_obj(obj_expr)
        if obj is None:
            return
        if obj.type == "identifier":
            key = resolve_scope_name(self.c.node_scopes.get(obj.id), self.core._get_text(obj))
            if key is not None and (info := self.c.bindings.get(key)) is not None:
                info.prop_mutations.append((prop, stmt_node))
            return
        if obj.type != "call_expression":
            return
        args = call_arguments(obj.child_by_field_name("arguments"))
        if len(args) == 1:
            spec = string_literal_value(self.core.source, unwrap_expr(args[0]))
            if (tag := _BUILTIN_SPEC_TAGS.get(spec)) is not None:
                callee = obj.child_by_field_name("function")
                if callee is not None:
                    self.c.direct_module_mutations[tag].append((callee, prop, stmt_node))

    def _record_member(self, target, stmt_node) -> None:
        expr = unwrap_expr(target)
        if expr is None or expr.type not in {"member_expression", "subscript_expression"}:
            return
        prop = static_prop(self.core, expr)
        if prop is None or prop in _TRACKED_MUTATED_PROPS:
            self._mark_obj_prop(expr.child_by_field_name("object"), prop, stmt_node)

    def _obj_prop_static_name(self, child) -> str | None:
        if child.type == "shorthand_property_identifier":
            return ident_text(self.core, child)
        if child.type not in {"pair", "method_definition"}:
            return None
        key_node = child.child_by_field_name("key" if child.type == "pair" else "name")
        if key_node is None:
            return None
        if key_node.type == "property_identifier":
            return ident_text(self.core, key_node)
        return self.core._static_string_literal(key_node)

    def _record_obj_literal(self, target_expr, obj, call_node) -> None:
        if obj is None or obj.type != "object":
            self._mark_obj_prop(target_expr, None, call_node)
            return
        tracked: list[str] = []
        for child in obj.named_children:
            kname = self._obj_prop_static_name(child)
            if kname is None:
                self._mark_obj_prop(target_expr, None, call_node)
                return
            if kname in _TRACKED_MUTATED_PROPS:
                tracked.append(kname)
        for kname in tracked:
            self._mark_obj_prop(target_expr, kname, call_node)

    def _call_owner_pair(self, call_node) -> tuple[str, str] | None:
        fn = unwrap_expr(call_node.child_by_field_name("function"))
        if fn is None or fn.type != "member_expression":
            return None
        owner = unwrap_expr(fn.child_by_field_name("object"))
        prop = fn.child_by_field_name("property")
        if owner is None or prop is None or owner.type != "identifier":
            return None
        return self.core._get_text(owner), self.core._get_text(prop)

    def _record_call(self, call_node) -> None:
        pair = self._call_owner_pair(call_node)
        if pair is None:
            return
        args = call_arguments(call_node.child_by_field_name("arguments"))
        if len(args) < 2:
            return
        if pair in _KEYED_MUTATOR_PAIRS:
            key_str = self.core._static_string_literal(unwrap_expr(args[1]))
            if key_str is None or key_str in _TRACKED_MUTATED_PROPS:
                self._mark_obj_prop(args[0], key_str, call_node)
        elif pair in _ASSIGN_MUTATOR_PAIRS:
            if len(args) == 2:
                self._record_obj_literal(args[0], unwrap_expr(args[1]), call_node)
            else:
                self._mark_obj_prop(args[0], None, call_node)

    def record(self, node) -> None:
        ntype = node.type
        if ntype in {"assignment_expression", "augmented_assignment_expression"}:
            self._record_member(node.child_by_field_name("left"), node)
        elif ntype == "unary_expression":
            op = node.child_by_field_name("operator")
            if op is not None and self.core._get_text(op) == "delete":
                self._record_member(node.child_by_field_name("argument"), node)
        elif ntype == "call_expression":
            self._record_call(node)


def _alias_target_key(
    core, collector: RequireScopeCollector, key: BindingKey, info: BindingInfo
) -> BindingKey | None:
    if info.reassigned or info.kind != "var" or info.init_expr is None:
        return None
    expr = unwrap_expr(info.init_expr)
    if expr is None or expr.type != "identifier":
        return None
    rhs_key = resolve_scope_name(collector.node_scopes.get(expr.id), core._get_text(expr))
    return rhs_key if rhs_key is not None and rhs_key != key else None


def _build_alias_adj(
    core, collector: RequireScopeCollector
) -> dict[BindingKey, list[BindingKey]]:
    adj: dict[BindingKey, list[BindingKey]] = defaultdict(list)
    for key, info in collector.bindings.items():
        if (rhs_key := _alias_target_key(core, collector, key, info)) is not None:
            adj[key].append(rhs_key)
            adj[rhs_key].append(key)
    return adj


def build_mutated_obj_mutations(
    core, collector: RequireScopeCollector
) -> dict[BindingKey, list[tuple[str | None, object]]]:
    """Propagate property mutation events across undirected variable alias components."""
    mutated_keys = [k for k, info in collector.bindings.items() if info.prop_mutations]
    if not mutated_keys:
        return {}
    adj = _build_alias_adj(core, collector)
    out: dict[BindingKey, list[tuple[str | None, object]]] = {}
    visited: set[BindingKey] = set()
    for seed in mutated_keys:
        if seed in visited:
            continue
        comp = bfs_reachable({seed}, adj)
        visited.update(comp)
        events = [ev for k in comp for ev in collector.bindings[k].prop_mutations]
        for k in comp:
            out[k] = events
    return out


class BuiltinHelperProvenance:
    """Strict provenance tracking for Node ``path`` and ``url`` base helpers."""

    def __init__(self, analyzer) -> None:
        self.a = analyzer
        self.core = analyzer.core
        self.c = analyzer.c
        self.path_mod: set[BindingKey] = set()
        self.path_fn: dict[BindingKey, str] = {}
        self.url_mod: set[BindingKey] = set()
        self.url_passthrough: set[BindingKey] = set()
        self.obj_mutations: dict[BindingKey, list[tuple[str | None, object]]] = {}
        self.singleton_mutations: dict[str, list[tuple[str | None, object]]] = {}
        self._singleton_seen: dict[str, set[tuple[str | None, int]]] = {}
        self._singleton_indices: dict[str, _MutationIndex] = {}
        self._obj_indices: dict[int, _MutationIndex] = {}
        self._synced_obj_events: set[tuple[str, int]] = set()
        self._synced_direct_mutations: set[tuple[str, int]] = set()
        self.mut_timing = PropMutationTiming(analyzer.c)

    def init_mutations(self) -> None:
        self.obj_mutations = build_mutated_obj_mutations(self.core, self.c)
        self._obj_indices.clear()
        self._synced_obj_events.clear()
        self._synced_direct_mutations.clear()

    def add_singleton_events(
        self, tag: str, events: list[tuple[str | None, object]]
    ) -> bool:
        added = False
        seen = self._singleton_seen.setdefault(tag, set())
        target = self.singleton_mutations.setdefault(tag, [])
        index = self._singleton_indices.setdefault(tag, _MutationIndex(self.mut_timing))
        for mprop, mut_node in events:
            marker = (mprop, mut_node.id)
            if marker not in seen:
                seen.add(marker)
                target.append((mprop, mut_node))
                index.add(mprop, mut_node)
                added = True
        return added

    def _sync_direct_module_mutations(self) -> bool:
        added = False
        chain_cache: dict[tuple[str, int], bool] = {}
        for tag, entries in self.c.direct_module_mutations.items():
            for idx, (callee, prop, stmt_node) in enumerate(entries):
                sync_key = (tag, idx)
                if sync_key in self._synced_direct_mutations:
                    continue
                if self.a._eval_provenance("loader", callee, cache=chain_cache):
                    self._synced_direct_mutations.add(sync_key)
                    added = self.add_singleton_events(tag, [(prop, stmt_node)]) or added
        return added

    def _sync_obj_mutations(self, tag: str, keys: set[BindingKey]) -> bool:
        added = False
        for key in keys:
            events = self.obj_mutations.get(key)
            if not events:
                continue
            ev_key = (tag, id(events))
            if ev_key in self._synced_obj_events:
                continue
            self._synced_obj_events.add(ev_key)
            added = self.add_singleton_events(tag, events) or added
        return added

    def sync_singleton_mutations(self, node_mod_keys: set[BindingKey]) -> bool:
        mod_added = self._sync_obj_mutations("module", node_mod_keys)
        path_added = self._sync_obj_mutations("path", self.path_mod)
        url_added = self._sync_obj_mutations("url", self.url_mod)
        if mod_added:
            return True
        return self._sync_direct_module_mutations() or path_added or url_added

    def _obj_mutation_index(self, events: list[tuple[str | None, object]]) -> _MutationIndex:
        key = id(events)
        index = self._obj_indices.get(key)
        if index is None:
            index = _MutationIndex(self.mut_timing)
            for mprop, mut_node in events:
                index.add(mprop, mut_node)
            self._obj_indices[key] = index
        return index

    def _unwrap_path_subobj(self, mod_tag: str, obj_expr):
        obj = unwrap_expr(obj_expr)
        if (
            mod_tag == "path"
            and obj is not None
            and obj.type in {"member_expression", "subscript_expression"}
            and static_prop(self.core, obj) in {"posix", "win32"}
        ):
            return unwrap_expr(obj.child_by_field_name("object"))
        return obj

    def is_prop_mutated_before(self, mod_tag: str, obj_expr, prop: str, read_node) -> bool:
        s_idx = self._singleton_indices.get(mod_tag)
        if s_idx is not None and s_idx.has_preceding(prop, read_node):
            return True
        obj = self._unwrap_path_subobj(mod_tag, obj_expr)
        if obj is None or obj.type != "identifier":
            return False
        key = resolve_scope_name(self.c.node_scopes.get(obj.id), self.core._get_text(obj))
        events = self.obj_mutations.get(key) if key is not None else None
        return bool(events) and self._obj_mutation_index(events).has_preceding(prop, read_node)

    def clear(self) -> None:
        self.path_mod.clear()
        self.path_fn.clear()
        self.url_mod.clear()
        self.url_passthrough.clear()

    def seed_import(self, key: BindingKey, kind: str) -> None:
        if kind == "import_node_path":
            self.path_mod.add(key)
        elif kind == "import_path_join":
            self.path_fn[key] = "join"
        elif kind == "import_path_resolve":
            self.path_fn[key] = "resolve"
        elif kind == "import_node_url":
            self.url_mod.add(key)
        elif kind == "import_url_passthrough":
            self.url_passthrough.add(key)

    def expr_is_node_path(self, expr, exclude_key: BindingKey | None = None) -> bool:
        unwrapped = unwrap_expr(expr)
        if (
            unwrapped is not None
            and unwrapped.type in {"member_expression", "subscript_expression"}
            and (sub := static_prop(self.core, unwrapped)) in {"posix", "win32"}
        ):
            owner = unwrapped.child_by_field_name("object")
            if self.is_prop_mutated_before("path", owner, sub, unwrapped):
                return False
            return self.a._expr_is_builtin_mod(owner, _NODE_PATH_SPECS, self.path_mod, exclude_key)
        return self.a._expr_is_builtin_mod(unwrapped, _NODE_PATH_SPECS, self.path_mod, exclude_key)

    def can_read_path_prop(
        self, obj_expr, prop: str, read_node, exclude_key: BindingKey | None = None
    ) -> bool:
        if self.is_prop_mutated_before("path", obj_expr, prop, read_node):
            return False
        return self.expr_is_node_path(obj_expr, exclude_key)

    def can_read_url_prop(
        self, obj_expr, prop: str, read_node, exclude_key: BindingKey | None = None
    ) -> bool:
        if self.is_prop_mutated_before("url", obj_expr, prop, read_node):
            return False
        return self.a._expr_is_builtin_mod(obj_expr, _NODE_URL_SPECS, self.url_mod, exclude_key)

    def expr_path_fn_kind(self, expr, exclude_key: BindingKey | None = None) -> str | None:
        expr = unwrap_expr(expr)
        if expr is None:
            return None
        if expr.type == "identifier":
            key = resolve_scope_name(self.c.node_scopes.get(expr.id), ident_text(self.core, expr))
            return self.path_fn.get(key) if (key is not None and key != exclude_key) else None
        if expr.type in {"member_expression", "subscript_expression"}:
            prop = static_prop(self.core, expr)
            if prop in _PATH_HELPER_NAMES and self.can_read_path_prop(
                expr.child_by_field_name("object"), prop, expr, exclude_key
            ):
                return prop
        return None

    def expr_is_url_passthrough(self, expr, exclude_key: BindingKey | None = None) -> bool:
        expr = unwrap_expr(expr)
        if expr is None:
            return False
        if expr.type == "identifier":
            key = resolve_scope_name(self.c.node_scopes.get(expr.id), ident_text(self.core, expr))
            return key is not None and key != exclude_key and key in self.url_passthrough
        if expr.type in {"member_expression", "subscript_expression"}:
            prop = static_prop(self.core, expr)
            return prop in _URL_HELPER_NAMES and self.can_read_url_prop(
                expr.child_by_field_name("object"), prop, expr, exclude_key
            )
        return False

    def is_proven_url_passthrough(self, fn_expr, _call_node) -> bool:
        expr = unwrap_expr(fn_expr)
        if expr is None:
            return False
        if self.core._is_string_converter(expr):
            if expr.type == "identifier":
                return resolve_scope_name(self.c.node_scopes.get(expr.id), "String") is None
            return True
        return self.expr_is_url_passthrough(expr)

    def step_destructured(self, key: BindingKey, rhs, prop: str) -> bool:
        if prop in _PATH_HELPER_NAMES and key not in self.path_fn:
            if self.can_read_path_prop(rhs, prop, rhs, key):
                self.path_fn[key] = prop
                return True
        if prop in {"posix", "win32"} and key not in self.path_mod:
            if self.can_read_path_prop(rhs, prop, rhs, key):
                self.path_mod.add(key)
                return True
        if prop in _URL_HELPER_NAMES and key not in self.url_passthrough:
            if self.can_read_url_prop(rhs, prop, rhs, key):
                self.url_passthrough.add(key)
                return True
        return False

    def step_var(self, key: BindingKey, init_expr) -> bool:
        changed = False
        if key not in self.path_mod and self.expr_is_node_path(init_expr, key):
            self.path_mod.add(key)
            changed = True
        if key not in self.url_mod and self.a._expr_is_builtin_mod(
            init_expr, _NODE_URL_SPECS, self.url_mod, key
        ):
            self.url_mod.add(key)
            changed = True
        if key not in self.url_passthrough and self.expr_is_url_passthrough(init_expr, key):
            self.url_passthrough.add(key)
            changed = True
        if key not in self.path_fn and (pfn := self.expr_path_fn_kind(init_expr, key)) is not None:
            self.path_fn[key] = pfn
            changed = True
        return changed
