"""Linear-time TS computed-callable tracking across aliases and containers."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field

from skylos.core.js_ast import first_call_argument

from .ts_computed_call_markers import collect_computed_callable_markers
from .ts_private_graph import BindingKey, TsFileClassContext, _LexScope

__all__ = ["collect_computed_callable_markers", "get_computed_callable_index"]

FlowState = tuple[str, BindingKey]
_CALLABLE_METHODS = frozenset({"call", "apply", "bind"})
_ESCAPING_VALUE_PARENTS = frozenset(
    {"arguments", "return_statement", "yield_expression", "await_expression"}
)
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
_FUNCTION_SCOPES = frozenset(
    {
        "arrow_function",
        "function_declaration",
        "function_expression",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
        "class_static_block",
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


def _unwrap_upward_wrappers(node):
    from .core import _CALL_CALLEE_WRAPPERS

    expr = node
    while expr.parent is not None and expr.parent.type in _CALL_CALLEE_WRAPPERS:
        expr = expr.parent
    return expr


def _is_combinator_parent(core, parent, expr) -> bool:
    if parent.type == "binary_expression":
        op = parent.child_by_field_name("operator")
        op_text = core._get_text(op) if op is not None else ""
        return op_text in {"||", "??"} or (
            op_text == "&&" and parent.child_by_field_name("right") == expr
        )
    if parent.type == "ternary_expression":
        return parent.child_by_field_name("condition") != expr
    return (
        parent.type == "sequence_expression"
        and bool(parent.named_children)
        and parent.named_children[-1] == expr
    )


def _unwrap_value_combinators(core, node):
    expr = _unwrap_upward_wrappers(node)
    while expr.parent is not None and _is_combinator_parent(core, expr.parent, expr):
        expr = _unwrap_upward_wrappers(expr.parent)
    return expr


def _is_reflect_apply_first_arg(core, expr, parent) -> bool:
    if parent.type != "arguments" or parent.parent is None:
        return False
    call = parent.parent
    if call.type != "call_expression" or first_call_argument(parent) != expr:
        return False
    fn = call.child_by_field_name("function")
    if fn is None or fn.type != "member_expression":
        return False
    obj = fn.child_by_field_name("object")
    prop = fn.child_by_field_name("property")
    return (
        obj is not None
        and prop is not None
        and core._get_text(obj) == "Reflect"
        and core._get_text(prop) == "apply"
    )


def _is_callable_method_access(core, expr, parent) -> bool:
    if parent.child_by_field_name("object") != expr:
        return False
    if parent.type == "member_expression":
        prop = parent.child_by_field_name("property")
        return prop is not None and core._get_text(prop) in _CALLABLE_METHODS
    if parent.type == "subscript_expression":
        return core._static_subscript_string(parent.child_by_field_name("index")) in _CALLABLE_METHODS
    return False


def _is_direct_callable_use_expr(core, expr) -> bool:
    parent = expr.parent
    if parent is None:
        return False
    ptype = parent.type
    if ptype in _ESCAPING_VALUE_PARENTS:
        return True
    field_matches = {
        "arrow_function": "body",
        "call_expression": "function",
        "new_expression": "constructor",
    }
    if (field_name := field_matches.get(ptype)) is not None:
        return parent.child_by_field_name(field_name) == expr
    return _is_callable_method_access(core, expr, parent) or _is_reflect_apply_first_arg(
        core, expr, parent
    )


def _grand_container(expr, parent):
    grand = parent.parent
    if grand is None:
        return None
    if parent.type == "spread_element" and grand.type in {"array", "object"}:
        return grand
    if parent.type == "pair" and grand.type == "object" and parent.child_by_field_name("value") == expr:
        return grand
    return None


def _step_enclosing_container(expr):
    parent = expr.parent
    if parent is None:
        return None
    if parent.type == "array":
        return parent
    if expr.type == "shorthand_property_identifier" and parent.type == "object":
        return parent
    return _grand_container(expr, parent)


def _root_member_ident(node):
    from .core import _unwrap_expr_wrappers

    curr = _unwrap_expr_wrappers(node)
    for _ in range(16):
        if curr is None:
            return None
        if curr.type == "identifier":
            return curr
        if curr.type in {"member_expression", "subscript_expression"}:
            curr = _unwrap_expr_wrappers(curr.child_by_field_name("object"))
            continue
        return None
    return None


def _rhs_target_pattern(expr, parent):
    ptype = parent.type
    if ptype == "variable_declarator" and parent.child_by_field_name("value") == expr:
        return parent.child_by_field_name("name")
    if ptype in {"required_parameter", "optional_parameter"} and parent.child_by_field_name("value") == expr:
        return parent.child_by_field_name("pattern")
    if ptype in {"assignment_pattern", "object_assignment_pattern"} and parent.child_by_field_name("right") == expr:
        return parent.child_by_field_name("left")
    return None


def _assignment_targets(parent, tags: tuple[str, ...], *, in_box: bool, pat_fn) -> list[tuple[str, object]]:
    left = parent.child_by_field_name("left")
    if left is not None and left.type in {"member_expression", "subscript_expression"}:
        base = _root_member_ident(left)
        return [("box", base)] if base is not None else []
    return _targets_for_pattern(left, tags, in_box=in_box, pat_fn=pat_fn)


def _for_in_box_targets(parent, pat_fn) -> list[tuple[str, object]]:
    left = parent.child_by_field_name("left")
    return [(t, ident) for ident in pat_fn(left) for t in ("val", "box")]


def _assigned_targets(expr, *, in_box: bool, extracted: bool) -> list[tuple[str, object]]:
    from .core import _pattern_bound_identifiers

    parent = expr.parent
    if parent is None:
        return []
    tags = ("val", "box") if extracted else (("box",) if in_box else ("val",))
    if (pat := _rhs_target_pattern(expr, parent)) is not None:
        return _targets_for_pattern(pat, tags, in_box=in_box, pat_fn=_pattern_bound_identifiers)
    if parent.type == "assignment_expression" and parent.child_by_field_name("right") == expr:
        return _assignment_targets(parent, tags, in_box=in_box, pat_fn=_pattern_bound_identifiers)
    if in_box and parent.type == "for_in_statement" and parent.child_by_field_name("right") == expr:
        return _for_in_box_targets(parent, _pattern_bound_identifiers)
    return []


def _targets_for_pattern(pat, tags: tuple[str, ...], *, in_box: bool, pat_fn) -> list[tuple[str, object]]:
    if pat is None:
        return []
    if pat.type in {"identifier", "shorthand_property_identifier_pattern"}:
        return [(t, pat) for t in tags]
    if in_box and pat.type in {"object_pattern", "array_pattern"}:
        return [(t, ident) for ident in pat_fn(pat) for t in ("val", "box")]
    return []


def _step_box_member(expr):
    parent = expr.parent
    if parent is None or parent.type not in {"member_expression", "subscript_expression"}:
        return None, False
    if parent.child_by_field_name("object") != expr:
        return None, False
    member = _unwrap_upward_wrappers(parent)
    called = (
        member.parent is not None
        and member.parent.type == "call_expression"
        and member.parent.child_by_field_name("function") == member
    )
    return member, called


def _analyze_expr_flow(core, start_node, *, is_box: bool) -> tuple[bool, list[tuple[str, object]]]:
    expr = start_node
    in_box = is_box
    extracted = False
    for _ in range(32):
        expr = _unwrap_value_combinators(core, expr)
        if (box := _step_enclosing_container(expr)) is not None:
            expr, in_box, extracted = box, True, False
            continue
        if in_box:
            member, called = _step_box_member(expr)
            if called:
                return True, []
            if member is not None:
                expr, extracted = member, True
                continue
        break
    if _is_direct_callable_use_expr(core, expr):
        return True, []
    return False, _assigned_targets(expr, in_box=in_box, extracted=extracted)


def _is_binding_lhs(node, parent) -> bool:
    ptype = parent.type
    if ptype == "variable_declarator":
        return parent.child_by_field_name("name") == node
    if ptype in {"assignment_expression", "augmented_assignment_expression"}:
        return parent.child_by_field_name("left") == node
    if ptype in {"required_parameter", "optional_parameter"}:
        return parent.child_by_field_name("pattern") == node
    if ptype in {"assignment_pattern", "object_assignment_pattern"}:
        return parent.child_by_field_name("left") == node
    return False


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
class _ComputedCallableIndex:
    node_scopes: dict[int, _LexScope] = field(default_factory=dict)
    callable_states: frozenset[FlowState] = frozenset()
    single_init: dict[BindingKey, object | None] = field(default_factory=dict)

    def resolve_ident(self, core, ident) -> BindingKey | None:
        if ident is None or ident.type not in {"identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"}:
            return None
        scope = self.node_scopes.get(ident.id)
        name = core._get_text(ident)
        return TsFileClassContext.resolve_name(scope, name) if name else None

    def is_callable_subscript(self, core, sub_node, non_object_scopes) -> bool:
        from .core_scopes import _is_known_non_object_receiver

        if _is_known_non_object_receiver(
            core, sub_node.child_by_field_name("object"), non_object_scopes
        ):
            return False
        is_direct, targets = _analyze_expr_flow(core, sub_node, is_box=False)
        if is_direct:
            return True
        for tag, ident in targets:
            key = self.resolve_ident(core, ident)
            if key is not None and (tag, key) in self.callable_states:
                return True
        return False


class _CallableIndexBuilder:
    def __init__(self, core) -> None:
        self.core = core
        self.next_id = 0
        self.node_scopes: dict[int, _LexScope] = {}
        self.single_init: dict[BindingKey, object | None] = {}
        self.nodes: list = []

    def _new_scope(self, parent: _LexScope | None, *, is_function: bool) -> _LexScope:
        scope = _LexScope(self.next_id, parent, is_function)
        self.next_id += 1
        return scope

    def _bind_name(self, scope: _LexScope, name: str, init_val=None) -> BindingKey:
        existing = scope.bindings.get(name)
        if existing is not None:
            self.single_init[existing] = None
            return existing
        key = (scope.scope_id, name)
        scope.bindings[name] = key
        self.single_init[key] = init_val
        return key

    def _bind_pattern(self, scope: _LexScope, pattern) -> None:
        from .core import _pattern_bound_identifiers

        if pattern is None:
            return
        for ident in _pattern_bound_identifiers(pattern):
            self._bind_name(scope, self.core._get_text(ident), None)

    def _enter_function_scope(self, node, outer: _LexScope) -> _LexScope:
        fn_scope = self._new_scope(outer, is_function=True)
        if node.type in {"function_expression", "generator_function"}:
            if (name_node := node.child_by_field_name("name")) is not None:
                self._bind_name(fn_scope, self.core._get_text(name_node), None)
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
            self._bind_name(blk, self.core._get_text(name_node), None)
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
        parent = node.parent
        is_var = parent is not None and parent.type == "variable_declaration"
        target = _hoist_var_scope(scope) if is_var else scope
        pattern = node.child_by_field_name("name")
        if pattern is not None and pattern.type == "identifier":
            self._bind_name(target, self.core._get_text(pattern), node.child_by_field_name("value"))
        else:
            self._bind_pattern(target, pattern)

    def _record_decl(self, node, outer: _LexScope, scope: _LexScope) -> None:
        ntype = node.type
        if ntype in _OUTER_DECL_NODES and (name_node := node.child_by_field_name("name")) is not None:
            self._bind_name(outer, self.core._get_text(name_node), None)
        elif ntype == "variable_declarator":
            self._record_var_decl(node, scope)
        elif ntype == "for_in_statement" and (kind := node.child_by_field_name("kind")) is not None:
            target = _hoist_var_scope(scope) if kind.type == "var" else scope
            self._bind_pattern(target, node.child_by_field_name("left"))

    def _collect_scopes(self) -> None:
        if self.core.root_node is None:
            return
        stack = [(self.core.root_node, self._new_scope(None, is_function=True))]
        while stack:
            node, outer = stack.pop()
            if self.core._in_dead_branch(node):
                continue
            scope = self._enter_scope(node, outer)
            self.node_scopes[node.id] = scope
            self.nodes.append(node)
            self._record_decl(node, outer, scope)
            stack.extend((child, scope) for child in reversed(node.named_children))

    def _mark_reassignments(self) -> None:
        from .core import _pattern_bound_identifiers
        from .core_scopes import _reassignment_target

        for node in self.nodes:
            target = _reassignment_target(node)
            if target is None:
                continue
            for ident in _pattern_bound_identifiers(target):
                scope = self.node_scopes.get(ident.id)
                key = TsFileClassContext.resolve_name(scope, self.core._get_text(ident))
                if key is not None:
                    self.single_init[key] = None

    def _record_flow_for_read(
        self, node, src_key: BindingKey, callable_states: set[FlowState], rev_alias: dict[FlowState, set[FlowState]]
    ) -> None:
        for is_box in (False, True):
            src_state: FlowState = ("box" if is_box else "val", src_key)
            is_direct, targets = _analyze_expr_flow(self.core, node, is_box=is_box)
            if is_direct:
                callable_states.add(src_state)
                continue
            for dst_tag, dst_ident in targets:
                dst_key = TsFileClassContext.resolve_name(
                    self.node_scopes.get(dst_ident.id), self.core._get_text(dst_ident)
                )
                if dst_key is not None and (dst_tag, dst_key) != src_state:
                    rev_alias[(dst_tag, dst_key)].add(src_state)

    def _collect_alias_graph(self) -> tuple[set[FlowState], dict[FlowState, set[FlowState]]]:
        callable_states: set[FlowState] = set()
        rev_alias: dict[FlowState, set[FlowState]] = defaultdict(set)
        for node in self.nodes:
            if node.type not in {"identifier", "shorthand_property_identifier"} or not _is_identifier_read(node):
                continue
            src_key = TsFileClassContext.resolve_name(
                self.node_scopes.get(node.id), self.core._get_text(node)
            )
            if src_key is not None:
                self._record_flow_for_read(node, src_key, callable_states, rev_alias)
        return callable_states, rev_alias

    def build(self) -> _ComputedCallableIndex:
        self._collect_scopes()
        self._mark_reassignments()
        callable_states, rev_alias = self._collect_alias_graph()
        reached = set(callable_states)
        queue = deque(callable_states)
        while queue:
            curr = queue.popleft()
            for prev in rev_alias.get(curr, ()):
                if prev not in reached:
                    reached.add(prev)
                    queue.append(prev)
        return _ComputedCallableIndex(self.node_scopes, frozenset(reached), self.single_init)


def get_computed_callable_index(core) -> _ComputedCallableIndex:
    cached = getattr(core, "_computed_callable_index", None)
    if cached is None:
        cached = _CallableIndexBuilder(core).build()
        core._computed_callable_index = cached
    return cached
