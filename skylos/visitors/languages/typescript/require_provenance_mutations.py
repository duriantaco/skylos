"""AST property-mutation recording and alias-component propagation for require provenance."""

from __future__ import annotations

from collections import defaultdict, deque
import heapq

from skylos.core.js_ast import call_arguments, string_literal_value

from .require_provenance_ast import (
    _FUNCTION_SCOPES,
    _NODE_MODULE_SPECS,
    _NODE_PATH_SPECS,
    _NODE_URL_SPECS,
    _TRACKED_MUTATED_PROPS,
    BindingInfo,
    BindingKey,
    RequireScopeCollector,
    enclosing_direct_call,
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
EdgeMap = dict[int, dict[int, tuple[int | None, int | None]]]

_EXPR_WRAPPERS = frozenset(
    {
        "parenthesized_expression", "non_null_expression", "as_expression",
        "satisfies_expression", "type_assertion",
    }
)
_GENERATOR_FN_TYPES = frozenset({"generator_function", "generator_function_declaration"})
_EFFECT_PARAM_NODES = frozenset(
    {
        "assignment_expression", "augmented_assignment_expression", "call_expression",
        "new_expression", "tagged_template_expression", "unary_expression", "update_expression",
    }
)
_SEQ_AWAIT_PARENTS = frozenset(
    {
        "program", "statement_block", "sequence_expression", "arguments",
        "array", "lexical_declaration", "variable_declaration",
    }
)
_PASS_THROUGH_AWAIT = frozenset(
    {
        "expression_statement", "return_statement", "throw_statement",
        "parenthesized_expression", "unary_expression", "non_null_expression",
        "as_expression", "satisfies_expression", "type_assertion",
        "spread_element", "template_string", "template_substitution",
        "yield_expression", "new_expression", "member_expression",
        "assignment_expression", "sequence_expression", "arguments",
        "array", "object", "pair", "computed_property_name",
        "lexical_declaration", "variable_declaration", "export_statement",
    }
)
_FIELDS_AWAIT = {
    "variable_declarator": ("value",), "ternary_expression": ("condition",),
    "if_statement": ("condition",), "while_statement": ("condition",),
    "switch_statement": ("value",), "for_statement": ("initializer", "condition"),
    "for_in_statement": ("right",),
}
_GUARD_AWAIT_FIELD = {
    "ternary_expression": "condition", "if_statement": "condition",
    "while_statement": "condition", "switch_statement": "value",
}
_ORDERED_PAIR_FIELDS = {
    "binary_expression": ("left", "right"), "assignment_expression": ("left", "right"),
    "augmented_assignment_expression": ("left", "right"),
    "call_expression": ("function", "arguments"), "subscript_expression": ("object", "index"),
}
_SHORT_CIRCUIT_BIN_OPS = frozenset({"&&", "||", "??"})
_SHORT_CIRCUIT_AUG_OPS = frozenset({"&&=", "||=", "??="})


def append_ts(ts: Timestamp, byte_pos: int, epoch: int = 0) -> Timestamp:
    next_epoch = 1 if (ts[0] or epoch) else 0
    if len(ts) < _MAX_TS_DEPTH:
        return (next_epoch, *ts[1:], byte_pos)
    return (next_epoch, *ts[1:])


def ts_precedes(mut_ts: Timestamp, read_ts: Timestamp) -> bool:
    if mut_ts < read_ts:
        return True
    return len(mut_ts) == _MAX_TS_DEPTH and read_ts[:_MAX_TS_DEPTH] == mut_ts


def seed_min_ts(
    table: dict[int, Timestamp], key: int, byte_pos: int, epoch: int = 0
) -> None:
    cand = (epoch, byte_pos)
    prev = table.get(key)
    if prev is None or cand < prev:
        table[key] = cand


def add_min_edge(
    edges: EdgeMap, src: int, dst: int, call_byte: int, epoch: int = 0
) -> None:
    nbrs = edges.setdefault(src, {})
    sync_b, async_b = nbrs.get(dst, (None, None))
    if epoch == 0:
        if sync_b is None or call_byte < sync_b:
            nbrs[dst] = (call_byte, async_b)
    elif async_b is None or call_byte < async_b:
        nbrs[dst] = (sync_b, call_byte)


def _relax_edge_pair(
    heap: list[tuple[Timestamp, int]],
    best: dict[int, Timestamp],
    src_ts: Timestamp,
    dst_id: int,
    pair: tuple[int | None, int | None],
) -> None:
    for edge_epoch, call_byte in enumerate(pair):
        if call_byte is None:
            continue
        cand = append_ts(src_ts, call_byte, edge_epoch)
        prev = best.get(dst_id)
        if prev is None or cand < prev:
            best[dst_id] = cand
            heapq.heappush(heap, (cand, dst_id))


def relax_min_ts(
    seeds: dict[int, Timestamp],
    edges: EdgeMap,
    blocked: set[int] | frozenset[int] = frozenset(),
) -> dict[int, Timestamp]:
    best = {fid: ts for fid, ts in seeds.items() if fid not in blocked}
    heap: list[tuple[Timestamp, int]] = [(ts, fid) for fid, ts in best.items()]
    heapq.heapify(heap)
    while heap:
        src_ts, src_id = heapq.heappop(heap)
        if src_ts != best.get(src_id):
            continue
        for dst_id, pair in edges.get(src_id, {}).items():
            if dst_id not in blocked:
                _relax_edge_pair(heap, best, src_ts, dst_id, pair)
    return best


def _unwrap_parent(node):
    curr = node
    while curr.parent is not None and curr.parent.type in _EXPR_WRAPPERS:
        curr = curr.parent
    return curr, curr.parent


def alias_var_key(collector: RequireScopeCollector, expr_node) -> BindingKey | None:
    _, parent = _unwrap_parent(expr_node)
    if (
        parent is None
        or parent.type != "variable_declarator"
        or unwrap_expr(parent.child_by_field_name("value")) != expr_node
    ):
        return None
    name_node = parent.child_by_field_name("name")
    if name_node is None or name_node.type != "identifier":
        return None
    alias_key = resolve_scope_name(
        collector.node_scopes.get(name_node.id), collector.core._get_text(name_node)
    )
    info = collector.bindings.get(alias_key) if alias_key is not None else None
    return (
        alias_key
        if (info is not None and (info.kind, info.exported, info.reassigned) == ("var", False, False))
        else None
    )


def is_discarded_expr(collector: RequireScopeCollector, expr_node) -> bool:
    curr, parent = _unwrap_parent(expr_node)
    if parent is None or parent.type == "expression_statement":
        return True
    if parent.type == "unary_expression":
        op = parent.child_by_field_name("operator")
        return op is not None and collector.core._get_text(op) == "void"
    if parent.type == "sequence_expression":
        children = [c for c in parent.named_children if c.type != "comment"]
        return bool(children) and curr != children[-1]
    return False


def is_awaited_call(call_node) -> bool:
    _, parent = _unwrap_parent(call_node)
    return parent is not None and parent.type == "await_expression"


def is_lazy_generator(fn_node) -> bool:
    if fn_node.type not in _GENERATOR_FN_TYPES:
        return False
    params = fn_node.child_by_field_name("parameters")
    if params is None:
        return True
    stack = list(params.named_children)
    while stack:
        node = stack.pop()
        if node.type in _EFFECT_PARAM_NODES:
            return False
        if node.type not in _FUNCTION_SCOPES:
            stack.extend(node.named_children)
    return True


def iter_binding_alias_reads(
    collector: RequireScopeCollector, start_key: BindingKey
) -> list:
    """Return non-alias reads reachable from ``start_key`` through local var aliases."""
    out: list = []
    visited: set[BindingKey] = {start_key}
    queue: deque[BindingKey] = deque([start_key])
    while queue:
        key = queue.popleft()
        for read in collector.reads_by_key.get(key, ()):
            if enclosing_direct_call(read) is None and (
                alias_key := alias_var_key(collector, read)
            ) is not None:
                if alias_key not in visited:
                    visited.add(alias_key)
                    queue.append(alias_key)
                continue
            out.append(read)
    return out


def generator_advance_sites(
    collector: RequireScopeCollector, call_node
) -> list[tuple[object, int]]:
    """Return ``(site_node, byte_pos)`` points where a generator call's iterator may advance."""
    if is_discarded_expr(collector, call_node):
        return []
    alias_key = alias_var_key(collector, call_node)
    if alias_key is None:
        return [(call_node, call_node.end_byte)]
    reads = iter_binding_alias_reads(collector, alias_key)
    return [(r, r.start_byte) for r in reads if not is_discarded_expr(collector, r)]


class AwaitOrderIndex:
    """Amortized O(1) check for whether an AST node is unconditionally post-``await``."""

    def __init__(self, core) -> None:
        self.core = core
        self._has_await = b"await" in core.source
        self._must_await_cache: dict[int, bool] = {}
        self._first_child_await: dict[int, int | None] = {}

    @staticmethod
    def _chain_is_optional(node) -> bool:
        curr = node
        while curr is not None and curr.type in {
            "call_expression",
            "member_expression",
            "subscript_expression",
        }:
            if any(c.type in {"optional_chain", "?."} for c in curr.children):
                return True
            field = "function" if curr.type == "call_expression" else "object"
            curr = curr.child_by_field_name(field)
        return False

    def _binary_or_assign_children(self, node) -> tuple:
        op = node.child_by_field_name("operator")
        op_text = self.core._get_text(op) if op is not None else ""
        short = _SHORT_CIRCUIT_BIN_OPS if node.type == "binary_expression" else _SHORT_CIRCUIT_AUG_OPS
        left = node.child_by_field_name("left")
        if op_text in short:
            return (left,) if left is not None else ()
        right = node.child_by_field_name("right")
        return tuple(c for c in (left, right) if c is not None)

    def _uncond_await_children(self, node) -> tuple:
        ntype = node.type
        if ntype in _PASS_THROUGH_AWAIT:
            return tuple(node.named_children)
        if (fields := _FIELDS_AWAIT.get(ntype)) is not None:
            return tuple(c for f in fields if (c := node.child_by_field_name(f)) is not None)
        if ntype in {"binary_expression", "augmented_assignment_expression"}:
            return self._binary_or_assign_children(node)
        if ntype in {"call_expression", "subscript_expression"}:
            if self._chain_is_optional(node):
                head = node.child_by_field_name("function" if ntype == "call_expression" else "object")
                return (head,) if head is not None else ()
            return tuple(node.named_children)
        return ()

    @staticmethod
    def _is_direct_await(node) -> bool:
        if node.type == "await_expression":
            return True
        return node.type == "for_in_statement" and any(c.type == "await" for c in node.children)

    def node_must_await(self, root) -> bool:
        if root is None or not self._has_await:
            return False
        if (cached := self._must_await_cache.get(root.id)) is not None:
            return cached
        stack = [root]
        result = False
        while stack:
            node = stack.pop()
            if self._is_direct_await(node):
                result = True
                break
            if node.type in _FUNCTION_SCOPES or self.core._in_dead_branch(node):
                continue
            stack.extend(self._uncond_await_children(node))
        self._must_await_cache[root.id] = result
        return result

    def _first_seq_await_end(self, parent) -> int | None:
        if parent.id in self._first_child_await:
            return self._first_child_await[parent.id]
        found: int | None = None
        for child in parent.named_children:
            if child.type == "comment" or self.core._in_dead_branch(child):
                continue
            if self.node_must_await(child):
                found = child.end_byte
                break
        self._first_child_await[parent.id] = found
        return found

    def _for_precedes_await(self, parent, curr) -> bool:
        if parent.type == "for_in_statement":
            return curr == parent.child_by_field_name("body") and (
                any(c.type == "await" for c in parent.children)
                or self.node_must_await(parent.child_by_field_name("right"))
            )
        init = parent.child_by_field_name("initializer")
        if curr == init:
            return False
        if self.node_must_await(init):
            return True
        cond = parent.child_by_field_name("condition")
        return curr != cond and self.node_must_await(cond)

    def _parent_precedes_with_await(self, parent, curr) -> bool:
        ptype = parent.type
        if ptype in _SEQ_AWAIT_PARENTS:
            first_end = self._first_seq_await_end(parent)
            return first_end is not None and first_end <= curr.start_byte
        if (field := _GUARD_AWAIT_FIELD.get(ptype)) is not None:
            guard = parent.child_by_field_name(field)
            return curr != guard and self.node_must_await(guard)
        if (pair := _ORDERED_PAIR_FIELDS.get(ptype)) is not None:
            return curr == parent.child_by_field_name(pair[1]) and self.node_must_await(
                parent.child_by_field_name(pair[0])
            )
        if ptype in {"for_in_statement", "for_statement"}:
            return self._for_precedes_await(parent, curr)
        return False

    def is_post_await(self, container_fn, node) -> bool:
        if not self._has_await:
            return False
        if container_fn is not None and not any(c.type == "async" for c in container_fn.children):
            return False
        stop_id = container_fn.id if container_fn is not None else None
        curr = node
        while curr is not None and curr.id != stop_id:
            parent = curr.parent
            if parent is None:
                break
            if self._parent_precedes_with_await(parent, curr):
                return True
            curr = parent
        return False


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
