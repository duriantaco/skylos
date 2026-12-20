"""Linear-time TS computed-callable tracking and receiver-origin classification."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field

from skylos.core.js_ast import first_call_argument

from ._pattern_imports import node_text as _text
from .ts_computed_call_targets import (
    COMPUTED_CALL_MARKER,
    IMP_CALL_PREFIX,
    IMP_CLS_PREFIX,
    LOCAL_CLS_PREFIX,
)
from .ts_private_context import build_ts_file_class_context
from .ts_private_exports import encode_imp_obs
from .ts_private_graph import (
    _MAX_EXPR_STEPS,
    BindingKey,
    ClassRef,
    TsFileClassContext,
    _expand_compound_expr,
    _LexScope,
    _unwrap_expr,
)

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


def _is_direct_callable_use_expr(core, expr) -> bool:
    parent = expr.parent
    if parent is None:
        return False
    if parent.type in _ESCAPING_VALUE_PARENTS:
        return True
    if parent.type == "arrow_function":
        return parent.child_by_field_name("body") == expr
    if parent.type == "call_expression":
        return parent.child_by_field_name("function") == expr
    if parent.type == "new_expression":
        return parent.child_by_field_name("constructor") == expr
    if parent.type == "member_expression" and parent.child_by_field_name("object") == expr:
        prop = parent.child_by_field_name("property")
        return prop is not None and core._get_text(prop) in _CALLABLE_METHODS
    return _is_reflect_apply_first_arg(core, expr, parent)


def _assigned_target_ident(expr):
    parent = expr.parent
    if parent is None:
        return None
    target = None
    if parent.type == "variable_declarator" and parent.child_by_field_name("value") == expr:
        target = parent.child_by_field_name("name")
    elif parent.type == "assignment_expression" and parent.child_by_field_name("right") == expr:
        target = parent.child_by_field_name("left")
    return target if target is not None and target.type == "identifier" else None


def _is_binding_lhs(node, parent) -> bool:
    ptype = parent.type
    if ptype == "variable_declarator":
        return parent.child_by_field_name("name") == node
    if ptype in {"assignment_expression", "augmented_assignment_expression"}:
        return parent.child_by_field_name("left") == node
    if ptype in {"required_parameter", "optional_parameter"}:
        return parent.child_by_field_name("pattern") == node
    return False


def _is_identifier_read(node) -> bool:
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
    callable_keys: frozenset[BindingKey] = frozenset()
    single_init: dict[BindingKey, object | None] = field(default_factory=dict)

    def resolve_ident(self, core, ident) -> BindingKey | None:
        if ident is None or ident.type != "identifier":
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
        expr = _unwrap_value_combinators(core, sub_node)
        if _is_direct_callable_use_expr(core, expr):
            return True
        target = _assigned_target_ident(expr)
        if target is None:
            return False
        key = self.resolve_ident(core, target)
        return key is not None and key in self.callable_keys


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

    def _collect_alias_graph(self) -> tuple[set[BindingKey], dict[BindingKey, set[BindingKey]]]:
        callable_keys: set[BindingKey] = set()
        rev_alias: dict[BindingKey, set[BindingKey]] = defaultdict(set)
        for node in self.nodes:
            if node.type != "identifier" or not _is_identifier_read(node):
                continue
            src_key = TsFileClassContext.resolve_name(
                self.node_scopes.get(node.id), self.core._get_text(node)
            )
            if src_key is None:
                continue
            expr = _unwrap_value_combinators(self.core, node)
            if _is_direct_callable_use_expr(self.core, expr):
                callable_keys.add(src_key)
            elif (dst := _assigned_target_ident(expr)) is not None:
                dst_key = TsFileClassContext.resolve_name(
                    self.node_scopes.get(dst.id), self.core._get_text(dst)
                )
                if dst_key is not None and dst_key != src_key:
                    rev_alias[dst_key].add(src_key)
        return callable_keys, rev_alias

    def build(self) -> _ComputedCallableIndex:
        self._collect_scopes()
        self._mark_reassignments()
        callable_keys, rev_alias = self._collect_alias_graph()
        reached = set(callable_keys)
        queue = deque(callable_keys)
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


def _encode_class_refs(refs: frozenset[ClassRef]) -> set[str] | None:
    out: set[str] = set()
    for ref in refs:
        if ref[0] == "local" and ref[3]:
            out.add(LOCAL_CLS_PREFIX + ref[3])
        elif ref[0] == "imp":
            out.add(encode_imp_obs(IMP_CLS_PREFIX, ref[1], ref[2]))
        else:
            return None
    return out if out else None


def _resolve_ident_call_markers(
    callee, scope, class_ctx: TsFileClassContext
) -> set[str] | None:
    name = _text(callee, class_ctx.source)
    key = class_ctx.resolve_name(scope, name) if name else None
    if key is None:
        return None
    if (imp := class_ctx.imported_bindings.get(key)) is not None:
        return {encode_imp_obs(IMP_CALL_PREFIX, imp[0], imp[1])}
    if key in class_ctx.unknown_returns:
        return None
    refs = class_ctx.binding_returns.get(key)
    return _encode_class_refs(refs) if refs else None


def _resolve_call_origin_markers(expr, class_ctx: TsFileClassContext) -> set[str] | None:
    scope = class_ctx.node_scopes.get(expr.id)
    callee = _unwrap_expr(expr.child_by_field_name("function"))
    if callee is None:
        return None
    if callee.type == "identifier":
        return _resolve_ident_call_markers(callee, scope, class_ctx)
    if callee.type == "member_expression":
        imp_ref = class_ctx._resolve_namespace_member(callee, scope)
        if imp_ref is not None and imp_ref[0] == "imp":
            return {encode_imp_obs(IMP_CALL_PREFIX, imp_ref[1], imp_ref[2])}
    return None


def _resolve_ident_receiver(
    core,
    expr,
    call_index: _ComputedCallableIndex,
    class_ctx: TsFileClassContext,
    pending: list,
    seen_keys: set[BindingKey],
) -> set[str] | None:
    scope = class_ctx.node_scopes.get(expr.id)
    key = class_ctx.resolve_name(scope, _text(expr, class_ctx.source))
    if key is not None and key not in class_ctx.unknown_bindings:
        if refs := class_ctx.binding_classes.get(key):
            return _encode_class_refs(refs)
    idx_key = call_index.resolve_ident(core, expr)
    init_expr = call_index.single_init.get(idx_key) if idx_key is not None else None
    if init_expr is not None and idx_key not in seen_keys:
        seen_keys.add(idx_key)
        pending.append(init_expr)
        return set()
    return None


def _resolve_receiver_leaf(
    core,
    expr,
    call_index: _ComputedCallableIndex,
    class_ctx: TsFileClassContext,
    pending: list,
    seen_keys: set[BindingKey],
) -> set[str] | None:
    if expr.type in {"null", "undefined"}:
        return set()
    if expr.type == "new_expression":
        refs, unk = class_ctx._resolve_new_expr(expr, class_ctx.node_scopes.get(expr.id))
        return None if unk else _encode_class_refs(refs)
    if expr.type == "call_expression":
        return _resolve_call_origin_markers(expr, class_ctx)
    if expr.type == "identifier":
        return _resolve_ident_receiver(core, expr, call_index, class_ctx, pending, seen_keys)
    return None


def _resolve_receiver_markers(
    core, receiver, call_index: _ComputedCallableIndex, class_ctx: TsFileClassContext
) -> set[str] | None:
    markers: set[str] = set()
    pending = [receiver]
    seen_keys: set[BindingKey] = set()
    steps = 0
    while pending:
        steps += 1
        expr = _unwrap_expr(pending.pop())
        if steps > _MAX_EXPR_STEPS or expr is None:
            return None
        children, expanded = _expand_compound_expr(expr, class_ctx.source)
        if expanded:
            pending.extend(children)
            continue
        part = _resolve_receiver_leaf(core, expr, call_index, class_ctx, pending, seen_keys)
        if part is None:
            return None
        markers.update(part)
    return markers if markers else None


def collect_computed_callable_markers(
    core, candidate_subscripts: list, non_object_scopes
) -> set[str]:
    """Return deduplicated dynamic computed-call markers for ``candidate_subscripts``."""
    if not candidate_subscripts:
        return set()
    call_index = get_computed_callable_index(core)
    callable_subs = [
        sub
        for sub in candidate_subscripts
        if call_index.is_callable_subscript(core, sub, non_object_scopes)
    ]
    if not callable_subs:
        return set()
    class_ctx = build_ts_file_class_context(core.root_node, core.source)
    markers: set[str] = set()
    for sub in callable_subs:
        resolved = _resolve_receiver_markers(
            core, sub.child_by_field_name("object"), call_index, class_ctx
        )
        if resolved is None:
            return {COMPUTED_CALL_MARKER}
        markers.update(resolved)
    return markers
