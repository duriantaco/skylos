"""Lexical scope helpers and narrow computed-call detection for TypeScriptCore."""

from __future__ import annotations

from skylos.core.js_ast import first_call_argument

_SCOPE_BOUNDARIES = frozenset(
    {
        "program",
        "statement_block",
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "generator_function",
        "arrow_function",
        "method_definition",
        "for_statement",
        "for_in_statement",
        "catch_clause",
        "switch_body",
        "class",
        "class_declaration",
        "abstract_class_declaration",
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
_NON_OBJECT_LITERAL_TYPES = frozenset({"array", "string", "template_string", "number"})
_ARRAY_CTORS = frozenset(
    {
        "Array",
        "Int8Array",
        "Uint8Array",
        "Uint8ClampedArray",
        "Int16Array",
        "Uint16Array",
        "Int32Array",
        "Uint32Array",
        "Float32Array",
        "Float64Array",
        "BigInt64Array",
        "BigUint64Array",
    }
)
_STATIC_ARRAY_FACTORIES = frozenset(
    {
        ("Array", "from"),
        ("Array", "of"),
        ("Buffer", "from"),
        ("Buffer", "alloc"),
        ("Buffer", "allocUnsafe"),
    }
)
_CALLABLE_METHODS = frozenset({"call", "apply", "bind"})
_TRANSPARENT_BIN_OPS = frozenset({"||", "??", "&&"})


def is_js_identifier(name: str) -> bool:
    """Whether ``name`` is a valid ECMAScript identifier (including Unicode and ``$``)."""
    if not name or name[0] in {"\u200c", "\u200d"}:
        return False
    return (
        name.replace("$", "_")
        .replace("\u200c", "_")
        .replace("\u200d", "_")
        .isidentifier()
    )


def _add_pattern_names(core, scopes: dict[int, set[str]], scope_id: int, pattern) -> None:
    from .core import _pattern_bound_identifiers

    if pattern is None:
        return
    bucket = scopes.setdefault(scope_id, set())
    for ident in _pattern_bound_identifiers(pattern):
        bucket.add(core._get_text(ident))


def _add_named_field(core, scopes: dict[int, set[str]], scope_id: int, node) -> None:
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        scopes.setdefault(scope_id, set()).add(core._get_text(name_node))


def _record_function_or_block_binding(
    core, scopes: dict[int, set[str]], node, root_id: int, scope_ids: tuple[int, int, int]
) -> None:
    _block_id, next_block, func_id = scope_ids
    if node.type in _FUNCTION_SCOPES:
        if node.type in {"function_expression", "generator_function"}:
            _add_named_field(core, scopes, next_block, node)
        params = node.child_by_field_name("parameters") or node.child_by_field_name(
            "parameter"
        )
        _add_pattern_names(core, scopes, next_block, params)
    elif node.type == "class":
        _add_named_field(core, scopes, next_block, node)
    elif node.type == "catch_clause":
        _add_pattern_names(core, scopes, next_block, node.child_by_field_name("parameter"))
    elif node.type == "for_in_statement":
        kind = node.child_by_field_name("kind")
        if kind is not None:
            owner = func_id if kind.type == "var" and func_id != root_id else next_block
            _add_pattern_names(core, scopes, owner, node.child_by_field_name("left"))


def _record_local_binding_node(
    core,
    scopes: dict[int, set[str]],
    node,
    root_id: int,
    scope_ids: tuple[int, int, int],
) -> None:
    block_id, _next_block, func_id = scope_ids
    if node.type in _OUTER_DECL_NODES and block_id != root_id:
        _add_named_field(core, scopes, block_id, node)
    if node.type == "variable_declarator":
        parent = node.parent
        is_var = parent is not None and parent.type == "variable_declaration"
        owner = func_id if is_var and func_id != root_id else block_id
        if owner != root_id:
            _add_pattern_names(core, scopes, owner, node.child_by_field_name("name"))
        return
    _record_function_or_block_binding(core, scopes, node, root_id, scope_ids)


def build_local_binding_scopes(core) -> dict[int, set[str]]:
    """Map non-module lexical scope node IDs to locally declared binding names."""
    scopes: dict[int, set[str]] = {}
    if core.root_node is None:
        return scopes
    root_id = core.root_node.id
    stack = [(core.root_node, root_id, root_id)]
    while stack:
        node, block_id, func_id = stack.pop()
        next_block = node.id if node.type in _SCOPE_BOUNDARIES else block_id
        next_func = node.id if node.type in _FUNCTION_SCOPES else func_id
        _record_local_binding_node(
            core, scopes, node, root_id, (block_id, next_block, func_id)
        )
        stack.extend(
            (child, next_block, next_func) for child in reversed(node.named_children)
        )
    return scopes


def is_import_shadowed_at(
    scopes: dict[int, set[str]], root_id: int, node, name: str
) -> bool:
    """Whether ``name`` at ``node`` is shadowed by a lexical declaration below module scope."""
    current = node.parent
    while current is not None and current.id != root_id:
        bucket = scopes.get(current.id)
        if bucket is not None and name in bucket:
            return True
        current = current.parent
    return False


# ------------------------------------------------------------------- Computed calls


def _is_non_object_call(core, expr) -> bool:
    from .core import _unwrap_expr_wrappers

    fn = _unwrap_expr_wrappers(expr.child_by_field_name("function"))
    if fn is None:
        return False
    if fn.type == "identifier":
        return core._get_text(fn) == "Array"
    if fn.type != "member_expression":
        return False
    obj = _unwrap_expr_wrappers(fn.child_by_field_name("object"))
    prop = fn.child_by_field_name("property")
    if obj is None or prop is None or obj.type != "identifier":
        return False
    return (core._get_text(obj), core._get_text(prop)) in _STATIC_ARRAY_FACTORIES


def _is_non_object_expr(core, node) -> bool:
    from .core import _unwrap_expr_wrappers

    expr = _unwrap_expr_wrappers(node)
    if expr is None:
        return False
    if expr.type in _NON_OBJECT_LITERAL_TYPES:
        return True
    if expr.type == "new_expression":
        ctor = _unwrap_expr_wrappers(expr.child_by_field_name("constructor"))
        return (
            ctor is not None
            and ctor.type == "identifier"
            and core._get_text(ctor) in _ARRAY_CTORS
        )
    return expr.type == "call_expression" and _is_non_object_call(core, expr)


def _shadow_pattern_for_node(node):
    if node.type in _FUNCTION_SCOPES:
        return node.child_by_field_name("parameters") or node.child_by_field_name(
            "parameter"
        )
    if node.type == "catch_clause":
        return node.child_by_field_name("parameter")
    if node.type == "for_in_statement" and node.child_by_field_name("kind") is not None:
        return node.child_by_field_name("left")
    return None


def _record_non_object_node(
    core, scopes, node, scope_ids: tuple[int, int, int]
) -> None:
    from .core import _pattern_bound_identifiers

    block_id, next_block, func_id = scope_ids
    if node.type == "variable_declarator":
        parent = node.parent
        owner = (
            func_id
            if parent is not None and parent.type == "variable_declaration"
            else block_id
        )
        pattern = node.child_by_field_name("name")
        non_obj = (
            pattern is not None
            and pattern.type == "identifier"
            and _is_non_object_expr(core, node.child_by_field_name("value"))
        )
        bucket = scopes.setdefault(owner, {})
        for ident in _pattern_bound_identifiers(pattern):
            name = core._get_text(ident)
            bucket[name] = False if name in bucket else non_obj
        return
    pattern = _shadow_pattern_for_node(node)
    if pattern is not None:
        bucket = scopes.setdefault(next_block, {})
        for ident in _pattern_bound_identifiers(pattern):
            bucket[core._get_text(ident)] = False


def _reassignment_target(node):
    if node.type in {"assignment_expression", "augmented_assignment_expression"}:
        return node.child_by_field_name("left")
    if node.type == "for_in_statement" and node.child_by_field_name("kind") is None:
        return node.child_by_field_name("left")
    if node.type == "update_expression":
        return node.child_by_field_name("argument")
    return None


def _clear_scoped_non_object(core, scopes, ident) -> None:
    from .core import _CONST_SCOPE_NODES

    name = core._get_text(ident)
    curr = ident.parent
    while curr is not None:
        if curr.type in _CONST_SCOPE_NODES:
            bucket = scopes.get(curr.id)
            if bucket is not None and name in bucket:
                bucket[name] = False
                return
        curr = curr.parent


def build_non_object_binding_scopes(core) -> dict[int, dict[str, bool]]:
    """Track non-reassigned lexical bindings initialized to array/scalar literals."""
    from .core import _CONST_SCOPE_NODES, _pattern_bound_identifiers

    scopes: dict[int, dict[str, bool]] = {}
    if core.root_node is None:
        return scopes
    nodes = []
    root_id = core.root_node.id
    stack = [(core.root_node, root_id, root_id)]
    while stack:
        node, block_id, func_id = stack.pop()
        nodes.append(node)
        next_block = node.id if node.type in _CONST_SCOPE_NODES else block_id
        next_func = node.id if node.type in _FUNCTION_SCOPES else func_id
        _record_non_object_node(core, scopes, node, (block_id, next_block, func_id))
        stack.extend(
            (child, next_block, next_func) for child in reversed(node.named_children)
        )
    for node in nodes:
        targets = _reassignment_target(node)
        if targets is not None:
            for ident in _pattern_bound_identifiers(targets):
                _clear_scoped_non_object(core, scopes, ident)
    return scopes


def _is_known_non_object_receiver(core, obj_node, non_object_scopes) -> bool:
    from .core import _CONST_SCOPE_NODES, _unwrap_expr_wrappers

    obj = _unwrap_expr_wrappers(obj_node)
    if obj is None:
        return False
    if _is_non_object_expr(core, obj):
        return True
    if obj.type != "identifier":
        return False
    name = core._get_text(obj)
    curr = obj.parent
    while curr is not None:
        if curr.type in _CONST_SCOPE_NODES:
            bucket = non_object_scopes.get(curr.id)
            if bucket is not None and name in bucket:
                return bucket[name]
        curr = curr.parent
    return False


def _unwrap_upward_wrappers(node):
    from .core import _CALL_CALLEE_WRAPPERS

    expr = node
    while expr.parent is not None and expr.parent.type in _CALL_CALLEE_WRAPPERS:
        expr = expr.parent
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


_ESCAPING_VALUE_PARENTS = frozenset(
    {"arguments", "return_statement", "yield_expression", "await_expression"}
)


def _is_direct_callable_use(core, node) -> bool:
    expr = _unwrap_upward_wrappers(node)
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


def _enclosing_binding_scope(node, *, is_var: bool):
    from .core import _CONST_SCOPE_NODES

    curr = node.parent
    while curr is not None:
        if is_var and (curr.type in _FUNCTION_SCOPES or curr.type == "program"):
            return curr
        if not is_var and curr.type in _CONST_SCOPE_NODES:
            return curr
        curr = curr.parent
    return None


def _unwrap_value_combinators(core, node):
    expr = _unwrap_upward_wrappers(node)
    while expr.parent is not None:
        parent = expr.parent
        if parent.type == "binary_expression":
            op = parent.child_by_field_name("operator")
            if op is not None and core._get_text(op) in _TRANSPARENT_BIN_OPS:
                expr = _unwrap_upward_wrappers(parent)
                continue
        elif parent.type == "ternary_expression" and parent.child_by_field_name("condition") != expr:
            expr = _unwrap_upward_wrappers(parent)
            continue
        break
    return expr


def _assigned_callable_target(core, sub_node):
    expr = _unwrap_value_combinators(core, sub_node)
    parent = expr.parent
    if parent is None:
        return None
    target = None
    is_var = False
    if parent.type == "variable_declarator" and parent.child_by_field_name("value") == expr:
        target = parent.child_by_field_name("name")
        decl = parent.parent
        is_var = decl is not None and decl.type == "variable_declaration"
    elif parent.type == "assignment_expression" and parent.child_by_field_name("right") == expr:
        target = parent.child_by_field_name("left")
    if target is None or target.type != "identifier":
        return None
    return core._get_text(target), target.id, _enclosing_binding_scope(parent, is_var=is_var)


def _is_shadowing_scope(curr, scope_node, name: str, local_scopes) -> bool:
    return (
        curr is not scope_node
        and curr.type in _SCOPE_BOUNDARIES
        and name in local_scopes.get(curr.id, ())
    )


def _ident_invoked_in_scope(
    core, name: str, decl_id: int, scope_node, local_scopes: dict[int, set[str]]
) -> bool:
    if scope_node is None:
        return False
    stack = [scope_node]
    while stack:
        curr = stack.pop()
        if core._in_dead_branch(curr) or _is_shadowing_scope(
            curr, scope_node, name, local_scopes
        ):
            continue
        if (
            curr.type == "identifier"
            and curr.id != decl_id
            and core._get_text(curr) == name
            and _is_direct_callable_use(core, curr)
        ):
            return True
        stack.extend(reversed(curr.named_children))
    return False


def is_computed_callable_subscript(
    core, sub_node, non_object_scopes, local_scopes: dict[int, set[str]]
) -> bool:
    """Whether a dynamic subscript ``obj[k]`` is invoked as a callable."""
    if _is_known_non_object_receiver(
        core, sub_node.child_by_field_name("object"), non_object_scopes
    ):
        return False
    if _is_direct_callable_use(core, sub_node):
        return True
    assigned = _assigned_callable_target(core, sub_node)
    if assigned is None:
        return False
    name, decl_id, scope_node = assigned
    return _ident_invoked_in_scope(core, name, decl_id, scope_node, local_scopes)
