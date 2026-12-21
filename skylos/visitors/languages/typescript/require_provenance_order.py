"""Execution-order timestamps, ``await`` ordering, and generator-advance helpers."""

from __future__ import annotations

from collections import deque
import heapq

from .require_provenance_ast import (
    _FUNCTION_SCOPES,
    BindingKey,
    RequireScopeCollector,
    enclosing_direct_call,
    resolve_scope_name,
    static_prop,
    unwrap_expr,
)

_MAX_TS_DEPTH = 32
Timestamp = tuple[int, ...]
EdgeMap = dict[int, dict[int, tuple[int | None, int | None]]]

_EXPR_WRAPPERS = frozenset(
    {
        "parenthesized_expression",
        "non_null_expression",
        "as_expression",
        "satisfies_expression",
        "type_assertion",
    }
)
_GENERATOR_FN_TYPES = frozenset({"generator_function", "generator_function_declaration"})
_CHAIN_NODE_TYPES = frozenset({"call_expression", "member_expression", "subscript_expression"})
_LOOP_NODE_TYPES = frozenset(
    {"for_statement", "for_in_statement", "while_statement", "do_statement"}
)
_EFFECT_PARAM_NODES = frozenset(
    {
        "assignment_expression",
        "augmented_assignment_expression",
        "call_expression",
        "new_expression",
        "tagged_template_expression",
        "unary_expression",
        "update_expression",
    }
)
_SEQ_AWAIT_PARENTS = frozenset(
    {
        "program",
        "statement_block",
        "sequence_expression",
        "arguments",
        "array",
        "lexical_declaration",
        "variable_declaration",
    }
)
_PASS_THROUGH_AWAIT = frozenset(
    {
        "expression_statement",
        "return_statement",
        "throw_statement",
        "parenthesized_expression",
        "unary_expression",
        "non_null_expression",
        "as_expression",
        "satisfies_expression",
        "type_assertion",
        "spread_element",
        "template_string",
        "template_substitution",
        "yield_expression",
        "new_expression",
        "member_expression",
        "assignment_expression",
        "sequence_expression",
        "arguments",
        "array",
        "object",
        "pair",
        "computed_property_name",
        "lexical_declaration",
        "variable_declaration",
        "export_statement",
    }
)
_FIELDS_AWAIT = {
    "variable_declarator": ("value",),
    "ternary_expression": ("condition",),
    "if_statement": ("condition",),
    "while_statement": ("condition",),
    "switch_statement": ("value",),
    "for_statement": ("initializer", "condition"),
    "for_in_statement": ("right",),
}
_GUARD_AWAIT_FIELD = {
    "ternary_expression": "condition",
    "if_statement": "condition",
    "while_statement": "condition",
    "switch_statement": "value",
}
_ORDERED_PAIR_FIELDS = {
    "binary_expression": ("left", "right"),
    "assignment_expression": ("left", "right"),
    "augmented_assignment_expression": ("left", "right"),
    "call_expression": ("function", "arguments"),
    "subscript_expression": ("object", "index"),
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


def _is_nonempty_array_pattern(node) -> bool:
    return node is not None and node.type == "array_pattern" and any(
        c.type != "comment" for c in node.named_children
    )


def _destructuring_advance(curr, parent) -> tuple[object, int, bool, bool] | None:
    if parent.type == "variable_declarator" and parent.child_by_field_name("value") == curr:
        if _is_nonempty_array_pattern(parent.child_by_field_name("name")):
            return parent, curr.end_byte, False, False
    if parent.type == "assignment_expression" and parent.child_by_field_name("right") == curr:
        if _is_nonempty_array_pattern(parent.child_by_field_name("left")):
            return parent, curr.end_byte, False, False
    return None


def _next_call_advance(core, curr, parent) -> tuple[object, int, bool, bool] | None:
    if parent.child_by_field_name("object") != curr or static_prop(core, parent) != "next":
        return None
    next_call = enclosing_direct_call(parent)
    if next_call is None:
        return None
    return next_call, next_call.end_byte, is_awaited_call(next_call), False


def _for_of_advance(curr, parent) -> tuple[object, int, bool, bool] | None:
    if parent.child_by_field_name("right") != curr:
        return None
    if not any(c.type == "of" for c in parent.children):
        return None
    return curr, curr.end_byte, any(c.type == "await" for c in parent.children), False


def _iter_consumer_advance(curr, parent) -> tuple[object, int, bool, bool] | None:
    ptype = parent.type
    if ptype == "for_in_statement":
        return _for_of_advance(curr, parent)
    if ptype == "spread_element":
        grand = parent.parent
        return (
            (parent, parent.end_byte, False, True)
            if (grand is not None and grand.type in {"array", "arguments"})
            else None
        )
    if ptype == "yield_expression" and any(c.type == "*" for c in parent.children):
        return parent, parent.end_byte, True, False
    return _destructuring_advance(curr, parent)


def direct_generator_advance(core, expr) -> tuple[object, int, bool, bool] | None:
    """Return ``(site, byte_pos, awaited, full_sync_drain)`` if ``expr`` directly advances."""
    curr, parent = _unwrap_parent(expr)
    if parent is None:
        return None
    if parent.type in {"member_expression", "subscript_expression"}:
        return _next_call_advance(core, curr, parent)
    return _iter_consumer_advance(curr, parent)


def generator_read_advance_sites(
    collector: RequireScopeCollector, call_node
) -> tuple[bool, list[tuple[object, int, bool, bool]]]:
    """Return ``(escaped, advance_sites)`` for a direct generator call ``call_node``."""
    if is_discarded_expr(collector, call_node):
        return False, []
    if (adv := direct_generator_advance(collector.core, call_node)) is not None:
        return False, [adv]
    alias_key = alias_var_key(collector, call_node)
    if alias_key is None:
        return True, []
    sites: list[tuple[object, int, bool, bool]] = []
    for read in iter_binding_alias_reads(collector, alias_key):
        if is_discarded_expr(collector, read):
            continue
        adv = direct_generator_advance(collector.core, read)
        if adv is None:
            return True, []
        sites.append(adv)
    return False, sites


def _mark_enclosing_loops(node, fn_id: int, yield_loops: set[int]) -> None:
    curr = node.parent
    while curr is not None and curr.id != fn_id:
        if curr.type in _LOOP_NODE_TYPES:
            if curr.id in yield_loops:
                return
            yield_loops.add(curr.id)
        curr = curr.parent


def collect_fn_yield_info(core, fn_node) -> tuple[int | None, frozenset[int]]:
    """Return ``(min_yield_end_byte, loop_ids_with_yield)`` directly inside ``fn_node``."""
    body = fn_node.child_by_field_name("body")
    if body is None or b"yield" not in core.source:
        return None, frozenset()
    min_end: int | None = None
    yield_loops: set[int] = set()
    stack = [body]
    while stack:
        node = stack.pop()
        if core._in_dead_branch(node):
            continue
        if node.type == "yield_expression":
            if min_end is None or node.end_byte < min_end:
                min_end = node.end_byte
            _mark_enclosing_loops(node, fn_node.id, yield_loops)
        if node.type not in _FUNCTION_SCOPES:
            stack.extend(node.named_children)
    return min_end, frozenset(yield_loops)


class AwaitOrderIndex:
    """Amortized O(1) check for whether an AST node is unconditionally post-``await``."""

    def __init__(self, core) -> None:
        self.core = core
        self._has_await = b"await" in core.source
        self._must_await_cache: dict[int, bool] = {}
        self._first_child_await: dict[int, int | None] = {}
        self._chain_opt_cache: dict[int, bool] = {}
        self._post_await_cache: dict[tuple[int | None, int], bool] = {}

    def _chain_is_optional(self, node) -> bool:
        trail: list[int] = []
        curr = node
        result = False
        while curr is not None and curr.type in _CHAIN_NODE_TYPES:
            if (cached := self._chain_opt_cache.get(curr.id)) is not None:
                result = cached
                break
            trail.append(curr.id)
            if any(c.type in {"optional_chain", "?."} for c in curr.children):
                result = True
                break
            field = "function" if curr.type == "call_expression" else "object"
            curr = curr.child_by_field_name(field)
        for nid in trail:
            self._chain_opt_cache[nid] = result
        return result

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

    def _expand_must_await(
        self, node, stack: list[tuple[object, tuple | None]]
    ) -> None:
        nid = node.id
        if self._is_direct_await(node):
            self._must_await_cache[nid] = True
            return
        if node.type in _FUNCTION_SCOPES or self.core._in_dead_branch(node):
            self._must_await_cache[nid] = False
            return
        kids = self._uncond_await_children(node)
        if not kids:
            self._must_await_cache[nid] = False
            return
        stack.append((node, kids))
        for child in kids:
            if child.id not in self._must_await_cache:
                stack.append((child, None))

    def node_must_await(self, root) -> bool:
        if root is None or not self._has_await:
            return False
        if (cached := self._must_await_cache.get(root.id)) is not None:
            return cached
        cache = self._must_await_cache
        stack: list[tuple[object, tuple | None]] = [(root, None)]
        while stack:
            node, children = stack.pop()
            if node.id in cache:
                continue
            if children is None:
                self._expand_must_await(node, stack)
            else:
                cache[node.id] = any(cache.get(c.id, False) for c in children)
        return cache.get(root.id, False)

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

    def _walk_post_await(
        self, stop_id: int | None, node
    ) -> tuple[bool, list[tuple[int | None, int]]]:
        cache = self._post_await_cache
        trail: list[tuple[int | None, int]] = []
        curr = node
        while curr is not None and curr.id != stop_id:
            key = (stop_id, curr.id)
            if (cached := cache.get(key)) is not None:
                return cached, trail
            parent = curr.parent
            if parent is None:
                return False, trail
            trail.append(key)
            if self._parent_precedes_with_await(parent, curr):
                return True, trail
            curr = parent
        return False, trail

    def is_post_await(self, container_fn, node) -> bool:
        if not self._has_await:
            return False
        if container_fn is not None and not any(c.type == "async" for c in container_fn.children):
            return False
        stop_id = container_fn.id if container_fn is not None else None
        result, trail = self._walk_post_await(stop_id, node)
        for key in trail:
            self._post_await_cache[key] = result
        return result
