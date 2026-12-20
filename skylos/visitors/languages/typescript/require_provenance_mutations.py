"""AST property-mutation recording and alias-component propagation for require provenance."""

from __future__ import annotations

from collections import defaultdict, deque
import heapq

from skylos.core.js_ast import call_arguments, string_literal_value

from .require_provenance_ast import (
    _NODE_MODULE_SPECS,
    _NODE_PATH_SPECS,
    _NODE_URL_SPECS,
    _TRACKED_MUTATED_PROPS,
    BindingInfo,
    BindingKey,
    RequireScopeCollector,
    ident_text,
    resolve_scope_name,
    static_prop,
    unwrap_expr,
)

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


_MAX_TS_DEPTH = 32
Timestamp = tuple[int, ...]


def append_ts(ts: Timestamp, byte_pos: int) -> Timestamp:
    return ts + (byte_pos,) if len(ts) < _MAX_TS_DEPTH else ts


def ts_precedes(mut_ts: Timestamp, read_ts: Timestamp) -> bool:
    if mut_ts < read_ts:
        return True
    return len(mut_ts) == _MAX_TS_DEPTH and read_ts[:_MAX_TS_DEPTH] == mut_ts


def seed_min_ts(table: dict[int, Timestamp], key: int, byte_pos: int) -> None:
    cand = (byte_pos,)
    prev = table.get(key)
    if prev is None or cand < prev:
        table[key] = cand


def add_min_edge(
    edges: dict[int, dict[int, int]], src: int, dst: int, call_byte: int
) -> None:
    nbrs = edges.setdefault(src, {})
    prev = nbrs.get(dst)
    if prev is None or call_byte < prev:
        nbrs[dst] = call_byte


def relax_min_ts(
    seeds: dict[int, Timestamp],
    edges: dict[int, dict[int, int]],
    blocked: set[int] | frozenset[int] = frozenset(),
) -> dict[int, Timestamp]:
    best = {fid: ts for fid, ts in seeds.items() if fid not in blocked}
    heap: list[tuple[Timestamp, int]] = [(ts, fid) for fid, ts in best.items()]
    heapq.heapify(heap)
    while heap:
        src_ts, src_id = heapq.heappop(heap)
        if src_ts != best.get(src_id):
            continue
        for dst_id, call_byte in edges.get(src_id, {}).items():
            if dst_id in blocked:
                continue
            cand = append_ts(src_ts, call_byte)
            prev = best.get(dst_id)
            if prev is None or cand < prev:
                best[dst_id] = cand
                heapq.heappush(heap, (cand, dst_id))
    return best


def bfs_reachable(seeds: set, adj: dict) -> set:
    """Return all nodes reachable from ``seeds`` along directed edges ``adj``."""
    seen = set(seeds)
    queue = deque(seeds)
    while queue:
        curr = queue.popleft()
        for nxt in adj.get(curr, ()):
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return seen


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
