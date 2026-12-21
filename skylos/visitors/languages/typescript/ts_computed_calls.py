"""Linear-time TS computed-callable tracking across aliases and containers."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field

from .require_provenance_ast import enclosing_direct_call
from .ts_computed_call_defaults import (
    DefaultParamSuppressor,
    FlowContext,
    ident_text,
    in_suppressed_default,
)
from .ts_computed_call_flow import (
    _FUNCTION_SCOPES,
    FlowTarget,
    analyze_expr_flow,
    is_direct_callable_use_expr,
    member_assignment_target,
    object_destructure_entries,
    rhs_pattern_for_obj,
    static_member_prop,
    unwrap_object_spreads,
    unwrap_upward_wrappers,
)
from .ts_computed_call_markers import collect_computed_callable_markers
from .ts_private_graph import BindingKey, TsFileClassContext, _LexScope

__all__ = ["collect_computed_callable_markers", "get_computed_callable_index"]

FlowState = tuple[str, BindingKey] | tuple[str, BindingKey, str]
_DECL_NAME_PARENTS = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "generator_function",
        "class",
        "class_declaration",
        "abstract_class_declaration",
        "enum_declaration",
        "internal_module",
        "catch_clause",
    }
)
_NON_READ_PARENTS = frozenset(
    {
        "rest_pattern",
        "array_pattern",
        "object_pattern",
        "pair_pattern",
        "import_specifier",
        "namespace_import",
        "import_clause",
        "import_require_clause",
        "import_alias",
        "export_specifier",
        "labeled_statement",
        "break_statement",
        "continue_statement",
    }
)
_BLOCK_SCOPES = frozenset(
    {
        "statement_block",
        "for_statement",
        "for_in_statement",
        "catch_clause",
        "switch_body",
        "class",
        "class_declaration",
        "abstract_class_declaration",
    }
)
_OUTER_DECL_NODES = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "class_declaration",
        "abstract_class_declaration",
        "enum_declaration",
        "internal_module",
    }
)
_LOCAL_FN_EXPR_TYPES = frozenset({"arrow_function", "function_expression", "generator_function"})


_LHS_BINDING_FIELDS = {
    "variable_declarator": "name",
    "assignment_expression": "left",
    "augmented_assignment_expression": "left",
    "required_parameter": "pattern",
    "optional_parameter": "pattern",
    "assignment_pattern": "left",
    "object_assignment_pattern": "left",
}


def _is_binding_lhs(node, parent) -> bool:
    field_name = _LHS_BINDING_FIELDS.get(parent.type)
    return field_name is not None and parent.child_by_field_name(field_name) == node


def _is_identifier_read(node) -> bool:
    if node.type == "shorthand_property_identifier":
        return True
    parent = node.parent
    if parent is None or parent.type in _NON_READ_PARENTS or _is_binding_lhs(node, parent):
        return False
    ptype = parent.type
    if ptype in _DECL_NAME_PARENTS and parent.child_by_field_name("name") == node:
        return False
    if ptype == "for_in_statement" and parent.child_by_field_name("left") == node:
        return parent.child_by_field_name("kind") is None
    return not (ptype == "member_expression" and parent.child_by_field_name("property") == node)


def _hoist_var_scope(scope: _LexScope) -> _LexScope:
    curr = scope
    while curr.parent is not None and not curr.is_function:
        curr = curr.parent
    return curr


@dataclass
class _FlowGraph:
    callable_states: set[FlowState] = field(default_factory=set)
    rev_alias: dict[FlowState, set[FlowState]] = field(default_factory=lambda: defaultdict(set))
    obj_alias: dict[BindingKey, set[BindingKey]] = field(default_factory=lambda: defaultdict(set))
    prop_sub_links: dict[BindingKey, set[FlowState]] = field(default_factory=lambda: defaultdict(set))

    def wire_extracted(self, dst_key: BindingKey, src_state: FlowState) -> None:
        for tag in ("val", "box", "any_prop"):
            dst_state: FlowState = (tag, dst_key)
            if dst_state != src_state:
                self.rev_alias[dst_state].add(src_state)
        self.prop_sub_links[dst_key].add(src_state)

    def wire_target(
        self, dst_tag: str, dst_key: BindingKey, dst_prop: str | None, src_state: FlowState
    ) -> None:
        if dst_tag == "prop" and dst_prop is not None:
            for dst_state in (("prop", dst_key, dst_prop), ("any_prop", dst_key)):
                if dst_state != src_state:
                    self.rev_alias[dst_state].add(src_state)
            return
        dst_state = (dst_tag, dst_key)
        if dst_state != src_state:
            self.rev_alias[dst_state].add(src_state)


@dataclass
class _ComputedCallableIndex:
    node_scopes: dict[int, _LexScope] = field(default_factory=dict)
    callable_states: frozenset[FlowState] = frozenset()
    single_init: dict[BindingKey, object | None] = field(default_factory=dict)
    uncalled_fn_ids: frozenset[int] = frozenset()
    suppressed_param_ids: frozenset[int] = frozenset()

    def resolve_ident(self, core, ident) -> BindingKey | None:
        if ident is None or ident.type not in {
            "identifier",
            "shorthand_property_identifier",
            "shorthand_property_identifier_pattern",
        }:
            return None
        scope = self.node_scopes.get(ident.id)
        name = ident_text(core, ident)
        return TsFileClassContext.resolve_name(scope, name) if name else None

    def _target_is_callable(self, tag: str, key: BindingKey, prop: str | None) -> bool:
        if tag == "prop" and prop is not None:
            return ("prop", key, prop) in self.callable_states or (
                "any_prop",
                key,
            ) in self.callable_states
        return (tag, key) in self.callable_states

    def is_callable_subscript(self, core, sub_node, non_object_scopes) -> bool:
        from .core_scopes import _is_known_non_object_receiver

        if _is_known_non_object_receiver(
            core, sub_node.child_by_field_name("object"), non_object_scopes
        ):
            return False
        if in_suppressed_default(sub_node, self.suppressed_param_ids):
            return False
        flow_ctx = FlowContext(
            self.uncalled_fn_ids, self.suppressed_param_ids, self.node_scopes
        )
        is_direct, targets = analyze_expr_flow(
            core, sub_node, is_box=False, flow_ctx=flow_ctx
        )
        if is_direct:
            return True
        for tag, ident, prop in targets:
            key = self.resolve_ident(core, ident)
            if key is not None and self._target_is_callable(tag, key, prop):
                return True
        return False


class _CallableIndexBuilder:
    def __init__(self, core) -> None:
        self.core = core
        self.next_id = 0
        self.node_scopes: dict[int, _LexScope] = {}
        self.node_enclosing_fn: dict[int, int | None] = {}
        self.single_init: dict[BindingKey, object | None] = {}
        self.reassigned_keys: set[BindingKey] = set()
        self.decl_kinds: dict[BindingKey, str] = {}
        self.local_fn_by_node: dict[int, BindingKey] = {}
        self.fn_nodes_by_id: dict[int, object] = {}
        self.iife_fn_nodes: list = []
        self.reads_by_key: dict[BindingKey, list] = defaultdict(list)
        self.bare_unused_fn_ids: set[int] = set()
        self.exported_keys: set[BindingKey] = set()
        self.nodes: list = []

    def _new_scope(self, parent: _LexScope | None, *, is_function: bool) -> _LexScope:
        scope = _LexScope(self.next_id, parent, is_function)
        self.next_id += 1
        return scope

    def _resolve_ident(self, ident) -> BindingKey | None:
        if ident is None:
            return None
        return TsFileClassContext.resolve_name(
            self.node_scopes.get(ident.id), ident_text(self.core, ident)
        )

    def _bind_name(
        self, scope: _LexScope, name: str, init_val=None, *, decl_kind: str = "other"
    ) -> BindingKey:
        existing = scope.bindings.get(name)
        if existing is not None:
            self.single_init[existing] = None
            self.reassigned_keys.add(existing)
            return existing
        key = (scope.scope_id, name)
        scope.bindings[name] = key
        self.single_init[key] = init_val
        self.decl_kinds[key] = decl_kind
        return key

    def _bind_pattern(self, scope: _LexScope, pattern) -> None:
        from .core import _pattern_bound_identifiers

        if pattern is None:
            return
        for ident in _pattern_bound_identifiers(pattern):
            self._bind_name(scope, ident_text(self.core, ident), None)

    def _enter_function_scope(self, node, outer: _LexScope) -> _LexScope:
        fn_scope = self._new_scope(outer, is_function=True)
        if node.type in {"function_expression", "generator_function"}:
            if (name_node := node.child_by_field_name("name")) is not None:
                self._bind_name(fn_scope, ident_text(self.core, name_node), None, decl_kind="fn")
        params = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
        self._bind_pattern(fn_scope, params)
        return fn_scope

    def _enter_block_scope(self, node, outer: _LexScope) -> _LexScope:
        parent = node.parent
        fn_body = bool(
            parent is not None
            and parent.type in _FUNCTION_SCOPES
            and parent.child_by_field_name("body") == node
        )
        blk = self._new_scope(outer, is_function=fn_body)
        if node.type == "class" and (name_node := node.child_by_field_name("name")) is not None:
            self._bind_name(blk, ident_text(self.core, name_node), None, decl_kind="class")
        elif node.type == "catch_clause":
            self._bind_pattern(blk, node.child_by_field_name("parameter"))
        return blk

    def _enter_scope(self, node, outer: _LexScope) -> _LexScope:
        if node.type in _FUNCTION_SCOPES:
            return self._enter_function_scope(node, outer)
        if node.type in _BLOCK_SCOPES:
            return self._enter_block_scope(node, outer)
        return outer

    def _record_var_decl(self, node, scope: _LexScope) -> None:
        from .core import _unwrap_expr_wrappers

        parent = node.parent
        is_var = parent is not None and parent.type == "variable_declaration"
        target = _hoist_var_scope(scope) if is_var else scope
        pattern = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if pattern is None or pattern.type != "identifier":
            self._bind_pattern(target, pattern)
            return
        key = self._bind_name(target, ident_text(self.core, pattern), value, decl_kind="var")
        if parent is not None and parent.parent is not None and parent.parent.type == "export_statement":
            self.exported_keys.add(key)
        unwrapped = _unwrap_expr_wrappers(value)
        if unwrapped is not None and unwrapped.type in _LOCAL_FN_EXPR_TYPES:
            self.local_fn_by_node[unwrapped.id] = key
            self.fn_nodes_by_id[unwrapped.id] = unwrapped

    def _record_outer_decl(self, node, outer: _LexScope) -> None:
        name_node = node.child_by_field_name("name")
        if name_node is None:
            return
        is_fn = node.type in {"function_declaration", "generator_function_declaration"}
        is_cls = node.type in {"class_declaration", "abstract_class_declaration"}
        dkind = "fn" if is_fn else ("class" if is_cls else "other")
        key = self._bind_name(outer, ident_text(self.core, name_node), None, decl_kind=dkind)
        if node.parent is not None and node.parent.type == "export_statement":
            self.exported_keys.add(key)
        if is_fn:
            self.local_fn_by_node[node.id] = key
            self.fn_nodes_by_id[node.id] = node

    def _record_decl(self, node, outer: _LexScope, scope: _LexScope) -> None:
        ntype = node.type
        if ntype in _OUTER_DECL_NODES:
            self._record_outer_decl(node, outer)
        elif ntype == "variable_declarator":
            self._record_var_decl(node, scope)
        elif ntype == "for_in_statement" and (kind := node.child_by_field_name("kind")) is not None:
            target = _hoist_var_scope(scope) if kind.type == "var" else scope
            self._bind_pattern(target, node.child_by_field_name("left"))
        elif ntype in _LOCAL_FN_EXPR_TYPES:
            wrapped = unwrap_upward_wrappers(node)
            if wrapped.parent is not None and wrapped.parent.type == "expression_statement":
                self.bare_unused_fn_ids.add(node.id)
            elif enclosing_direct_call(node) is not None:
                self.iife_fn_nodes.append(node)

    def _collect_scopes(self) -> None:
        if self.core.root_node is None:
            return
        stack: list[tuple[object, _LexScope, int | None]] = [
            (self.core.root_node, self._new_scope(None, is_function=True), None)
        ]
        while stack:
            node, outer, enc_fn = stack.pop()
            if self.core._in_dead_branch(node):
                continue
            scope = self._enter_scope(node, outer)
            self.node_scopes[node.id] = scope
            self.node_enclosing_fn[node.id] = enc_fn
            self.nodes.append(node)
            self._record_decl(node, outer, scope)
            next_fn = node.id if node.id in self.local_fn_by_node else enc_fn
            stack.extend((child, scope, next_fn) for child in reversed(node.named_children))

    def _mark_reassignments(self) -> None:
        from .core import _pattern_bound_identifiers
        from .core_scopes import _reassignment_target

        for node in self.nodes:
            target = _reassignment_target(node)
            if target is None:
                continue
            for ident in _pattern_bound_identifiers(target):
                if (key := self._resolve_ident(ident)) is not None:
                    self.single_init[key] = None
                    self.reassigned_keys.add(key)

    def _record_fn_ref_node(
        self, node, live_roots: set[BindingKey], fn_calls: dict[BindingKey, set[BindingKey]]
    ) -> None:
        if node.type == "export_specifier":
            if (ekey := self._resolve_ident(node.child_by_field_name("name"))) is not None:
                live_roots.add(ekey)
                self.exported_keys.add(ekey)
            return
        if node.type not in {"identifier", "shorthand_property_identifier"} or not _is_identifier_read(node):
            return
        if (key := self._resolve_ident(node)) is None:
            return
        self.reads_by_key[key].append(node)
        enc_id = self.node_enclosing_fn.get(node.id)
        enc_key = self.local_fn_by_node.get(enc_id) if enc_id is not None else None
        if enc_key is None:
            live_roots.add(key)
        elif enc_key != key:
            fn_calls[enc_key].add(key)

    @staticmethod
    def _bfs_live_keys(
        live_roots: set[BindingKey], fn_calls: dict[BindingKey, set[BindingKey]]
    ) -> set[BindingKey]:
        live = set(live_roots)
        queue = deque(live_roots)
        while queue:
            curr = queue.popleft()
            for nxt in fn_calls.get(curr, ()):
                if nxt not in live:
                    live.add(nxt)
                    queue.append(nxt)
        return live

    def _compute_uncalled_fn_ids(self) -> frozenset[int]:
        if not self.local_fn_by_node and not self.bare_unused_fn_ids and not self.iife_fn_nodes:
            return frozenset()
        live_roots: set[BindingKey] = set(self.exported_keys)
        fn_calls: dict[BindingKey, set[BindingKey]] = defaultdict(set)
        for node in self.nodes:
            self._record_fn_ref_node(node, live_roots, fn_calls)
        live = self._bfs_live_keys(live_roots, fn_calls)
        uncalled = set(self.bare_unused_fn_ids)
        uncalled.update(fid for fid, fkey in self.local_fn_by_node.items() if fkey not in live)
        return frozenset(uncalled)

    def _wire_targets(
        self, targets: list[FlowTarget], src_state: FlowState, graph: _FlowGraph, *, extracted: bool = False
    ) -> None:
        for dst_tag, dst_ident, dst_prop in targets:
            dst_key = self._resolve_ident(dst_ident)
            if dst_key is None:
                continue
            if extracted and dst_tag == "val":
                graph.wire_extracted(dst_key, src_state)
            else:
                graph.wire_target(dst_tag, dst_key, dst_prop, src_state)

    def _record_obj_member_read(
        self, parent, src_key: BindingKey, graph: _FlowGraph, flow_ctx: FlowContext
    ) -> None:
        prop = static_member_prop(self.core, parent)
        src_state: FlowState = ("prop", src_key, prop) if prop is not None else ("any_prop", src_key)
        for is_box in (False, True):
            is_direct, targets = analyze_expr_flow(
                self.core, parent, is_box=is_box, flow_ctx=flow_ctx
            )
            if is_direct:
                graph.callable_states.add(src_state)
            else:
                self._wire_targets(targets, src_state, graph, extracted=not is_box)

    def _bind_object_destructure(self, pat, src_key: BindingKey, graph: _FlowGraph) -> None:
        pairs, rests = object_destructure_entries(self.core, pat)
        for kname, ident in pairs:
            if (dst_key := self._resolve_ident(ident)) is None:
                continue
            src_state: FlowState = (
                ("prop", src_key, kname) if kname is not None else ("any_prop", src_key)
            )
            graph.wire_extracted(dst_key, src_state)
        for ident in rests:
            dst_key = self._resolve_ident(ident)
            if dst_key is not None and dst_key != src_key:
                graph.obj_alias[dst_key].add(src_key)

    def _record_obj_pattern_bind(self, pat, src_key: BindingKey, graph: _FlowGraph) -> None:
        if pat.type in {"identifier", "shorthand_property_identifier_pattern"}:
            dst_key = self._resolve_ident(pat)
            if dst_key is not None and dst_key != src_key:
                graph.obj_alias[dst_key].add(src_key)
            return
        if pat.type == "object_pattern":
            self._bind_object_destructure(pat, src_key, graph)
            return
        if pat.type in {"member_expression", "subscript_expression"}:
            targets = member_assignment_target(self.core, pat, in_box=False)
            self._wire_targets(targets, ("any_prop", src_key), graph)

    def _record_obj_flow_for_read(
        self, node, src_key: BindingKey, graph: _FlowGraph, flow_ctx: FlowContext
    ) -> None:
        expr = unwrap_object_spreads(self.core, node)
        parent = expr.parent
        if (
            parent is not None
            and parent.type in {"member_expression", "subscript_expression"}
            and parent.child_by_field_name("object") == expr
        ):
            self._record_obj_member_read(parent, src_key, graph, flow_ctx)
            return
        if is_direct_callable_use_expr(self.core, expr):
            graph.callable_states.add(("any_prop", src_key))
            return
        if (pat := rhs_pattern_for_obj(expr, flow_ctx)) is not None:
            self._record_obj_pattern_bind(pat, src_key, graph)
            return
        is_direct, targets = analyze_expr_flow(
            self.core, expr, is_box=False, flow_ctx=flow_ctx
        )
        if is_direct:
            graph.callable_states.add(("any_prop", src_key))
        else:
            self._wire_targets(targets, ("any_prop", src_key), graph)

    def _record_flow_for_read(
        self, node, src_key: BindingKey, graph: _FlowGraph, flow_ctx: FlowContext
    ) -> None:
        for is_box in (False, True):
            src_state: FlowState = ("box" if is_box else "val", src_key)
            is_direct, targets = analyze_expr_flow(
                self.core, node, is_box=is_box, flow_ctx=flow_ctx
            )
            if is_direct:
                graph.callable_states.add(src_state)
            else:
                self._wire_targets(targets, src_state, graph)
        self._record_obj_flow_for_read(node, src_key, graph, flow_ctx)

    def _collect_alias_graph(self, flow_ctx: FlowContext) -> _FlowGraph:
        graph = _FlowGraph()
        for node in self.nodes:
            if node.type not in {"identifier", "shorthand_property_identifier"} or not _is_identifier_read(node):
                continue
            if (src_key := self._resolve_ident(node)) is not None:
                self._record_flow_for_read(node, src_key, graph, flow_ctx)
        return graph

    @staticmethod
    def _expand_obj_state(graph: _FlowGraph, curr: FlowState, enqueue) -> None:
        tag = curr[0]
        if tag not in {"prop", "any_prop"}:
            return
        dst_key = curr[1]
        for src_key in graph.obj_alias.get(dst_key, ()):
            nxt: FlowState = ("prop", src_key, curr[2]) if tag == "prop" else ("any_prop", src_key)
            enqueue(nxt)
        for parent_state in graph.prop_sub_links.get(dst_key, ()):
            enqueue(parent_state)

    @classmethod
    def _propagate_graph(cls, graph: _FlowGraph) -> frozenset[FlowState]:
        reached = set(graph.callable_states)
        queue = deque(graph.callable_states)

        def enqueue(state: FlowState) -> None:
            if state not in reached:
                reached.add(state)
                queue.append(state)

        while queue:
            curr = queue.popleft()
            for prev in graph.rev_alias.get(curr, ()):
                enqueue(prev)
            cls._expand_obj_state(graph, curr, enqueue)
        return frozenset(reached)

    def build(self) -> _ComputedCallableIndex:
        self._collect_scopes()
        self._mark_reassignments()
        uncalled_fn_ids = self._compute_uncalled_fn_ids()
        suppressed_param_ids = DefaultParamSuppressor(self).compute(uncalled_fn_ids)
        flow_ctx = FlowContext(uncalled_fn_ids, suppressed_param_ids, self.node_scopes)
        graph = self._collect_alias_graph(flow_ctx)
        reached = self._propagate_graph(graph)
        return _ComputedCallableIndex(
            self.node_scopes, reached, self.single_init, uncalled_fn_ids, suppressed_param_ids
        )


def get_computed_callable_index(core) -> _ComputedCallableIndex:
    cached = getattr(core, "_computed_callable_index", None)
    if cached is None:
        cached = _CallableIndexBuilder(core).build()
        core._computed_callable_index = cached
    return cached
