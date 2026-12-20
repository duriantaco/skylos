"""Scope, shadowing, and generator-iteration AST helpers for esbuild discovery."""

from __future__ import annotations

from skylos.core.js_ast import (
    first_call_argument,
    is_type_only,
    iter_import_clause_bindings,
)

from .esbuild_static import (
    _unwrap,
    decode_js_ident,
    decode_js_ident_or_raw as _decode_ident,
    decoded_ident as _ident,
)

_BUILD_METHODS = frozenset({"build", "buildSync", "context"})
_MEMBER_ACCESS = frozenset({"member_expression", "subscript_expression"})
_STR_FRAGS = frozenset({"string_fragment", "escape_sequence"})
_CALLABLE_FUNCS = frozenset(
    {"arrow_function", "function_expression", "function", "function_declaration"}
)
_GENERATORS = frozenset({"generator_function", "generator_function_declaration"})
_FUNCS = _CALLABLE_FUNCS | _GENERATORS
_FUNC_DECLS = frozenset({"function_declaration", "generator_function_declaration"})
_DECL_STMTS = frozenset({"lexical_declaration", "variable_declaration"})
_ASSIGNS = frozenset({"assignment_expression", "augmented_assignment_expression"})
_SELF_NAMED_EXPRS = frozenset({"function_expression", "generator_function", "class"})
_ITERABLE_CALL_METHODS = {
    "Array": frozenset({"from", "fromAsync"}),
    "Promise": frozenset({"all", "allSettled", "race", "any"}),
}
_ITERABLE_CTORS = frozenset({"Set", "Map"})
_NODE_MODULE_SPECS = frozenset({"module", "node:module"})
_ESBUILD_SPEC = frozenset({"esbuild"})
_LOOP_NODE_TYPES = frozenset(
    {"for_statement", "for_in_statement", "while_statement", "do_statement"}
)
_PATTERN_FIELD = {
    "pair_pattern": "value",
    "assignment_pattern": "left",
    "object_assignment_pattern": "left",
}
_PATTERN_CONTAINERS = frozenset({"object_pattern", "array_pattern", "rest_pattern"})


def _text(source: bytes, node) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _unwrap_export(stmt):
    if stmt.type == "export_statement":
        return stmt.child_by_field_name("declaration") or stmt
    return stmt


def _str_val(source: bytes, node, *, reject_escapes: bool = False) -> str | None:
    node = _unwrap(node)
    if node is None or node.type != "string":
        return None
    if reject_escapes:
        val = _text(source, node)[1:-1]
        return val if "\\" not in val else None
    parts = [_text(source, c) for c in node.children if c.type in _STR_FRAGS]
    return "".join(parts) if parts else _text(source, node).strip("'\"")


def _prop_name(source: bytes, node) -> str | None:
    if node.type == "member_expression":
        prop = node.child_by_field_name("property")
        return decode_js_ident(_text(source, prop)) if prop and prop.type == "property_identifier" else None
    if node.type == "subscript_expression":
        return _str_val(source, node.child_by_field_name("index"), reject_escapes=True)
    return None


def _pattern_methods(source: bytes, pattern, allowed: frozenset[str] = _BUILD_METHODS) -> list[str]:
    names: list[str] = []
    for prop in pattern.named_children:
        if prop.type == "shorthand_property_identifier_pattern":
            ident = decode_js_ident(_text(source, prop))
            if ident in allowed:
                names.append(ident)
        elif prop.type == "pair_pattern":
            key, val = prop.child_by_field_name("key"), prop.child_by_field_name("value")
            key_name = (
                decode_js_ident(_text(source, key))
                if key and key.type in {"property_identifier", "identifier"}
                else _str_val(source, key, reject_escapes=True)
            )
            if val and val.type == "identifier" and key_name in allowed:
                names.append(_ident(source, val))
    return names


def _top_declarators(root) -> list:
    return [
        child
        for stmt in root.named_children
        if (node := _unwrap_export(stmt)).type in _DECL_STMTS
        for child in node.named_children
        if child.type == "variable_declarator"
    ]


def _top_import_names(source: bytes, root) -> set[str]:
    names: set[str] = set()
    for stmt in root.named_children:
        if stmt.type != "import_statement" or is_type_only(stmt):
            continue
        for clause in stmt.named_children:
            if clause.type == "import_clause":
                names.update(
                    _decode_ident(b.local) for b in iter_import_clause_bindings(source, clause) if not b.type_only
                )
    return names


def _pattern_idents(source: bytes, root_pattern) -> set[str]:
    names: set[str] = set()
    pending = [root_pattern]
    for _ in range(2048):
        if not pending:
            break
        node = pending.pop()
        if node is None:
            continue
        if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
            names.add(_ident(source, node))
        elif node.type in {"required_parameter", "optional_parameter"}:
            pending.append(node.child_by_field_name("pattern"))
        elif field := _PATTERN_FIELD.get(node.type):
            pending.append(node.child_by_field_name(field))
        elif node.type in _PATTERN_CONTAINERS or node.type == "formal_parameters":
            pending.extend(node.named_children)
    return names


def _stmt_declares_name(source: bytes, stmt, target: str) -> bool:
    node = _unwrap_export(stmt)
    if node.type in _DECL_STMTS:
        return any(
            child.type == "variable_declarator"
            and target in _pattern_idents(source, child.child_by_field_name("name"))
            for child in node.named_children
        )
    if node.type in (*_FUNC_DECLS, "class_declaration"):
        name = node.child_by_field_name("name")
        return name is not None and _ident(source, name) == target
    return False


def _top_level_shadows_name(source: bytes, root, target: str) -> bool:
    if target in _top_import_names(source, root):
        return True
    return any(_stmt_declares_name(source, stmt, target) for stmt in root.named_children)


def _node_shadows_name_in_expr_ancestor(source: bytes, node, target: str) -> bool:
    curr = node.parent if node is not None else None
    while curr is not None:
        if curr.type in _SELF_NAMED_EXPRS:
            name = curr.child_by_field_name("name")
            if name is not None and _ident(source, name) == target:
                return True
        curr = curr.parent
    return False


def _ancestor_binds_name(source: bytes, curr, target: str) -> bool:
    params = curr.child_by_field_name("parameters") or curr.child_by_field_name("parameter")
    if params is not None and target in _pattern_idents(source, params):
        return True
    if curr.type in _SELF_NAMED_EXPRS:
        name = curr.child_by_field_name("name")
        return name is not None and _ident(source, name) == target
    if curr.type == "statement_block":
        return any(_stmt_declares_name(source, stmt, target) for stmt in curr.named_children)
    return False


def _is_name_shadowed_at(source: bytes, node, root, target: str) -> bool:
    if _top_level_shadows_name(source, root, target):
        return True
    curr = node.parent if node is not None else None
    while curr is not None and curr != root:
        if _ancestor_binds_name(source, curr, target):
            return True
        curr = curr.parent
    return False


def _is_require_esbuild(source: bytes, node) -> bool:
    node = _unwrap(node)
    if node is None or node.type != "call_expression":
        return False
    fn = _unwrap(node.child_by_field_name("function"))
    if fn is None or fn.type != "identifier" or _ident(source, fn) != "require":
        return False
    first = first_call_argument(node.child_by_field_name("arguments"))
    return first is not None and _str_val(source, first) == "esbuild"


def _esbuild_import_clauses(source: bytes, root_node) -> list:
    clauses = []
    for stmt in root_node.named_children:
        if stmt.type != "import_statement" or is_type_only(stmt):
            continue
        if _str_val(source, stmt.child_by_field_name("source")) == "esbuild":
            clauses.extend(c for c in stmt.named_children if c.type == "import_clause")
    return clauses


def esbuild_import_bindings(source: bytes, root_node) -> tuple[set[str], set[str]]:
    """Return named-call, default, and namespace bindings imported from esbuild."""
    direct, namespaces = set(), set()
    for clause in _esbuild_import_clauses(source, root_node):
        for binding in iter_import_clause_bindings(source, clause):
            if binding.type_only:
                continue
            local = _decode_ident(binding.local)
            if binding.kind in {"namespace", "default"}:
                namespaces.add(local)
            elif binding.kind == "named" and decode_js_ident(binding.imported) in _BUILD_METHODS:
                direct.add(local)
    return direct, namespaces


def _duplicate_top_names(source: bytes, root) -> set[str]:
    seen, dupes = set(), set()
    pending = [d.child_by_field_name("name") for d in _top_declarators(root)]
    pending.extend(
        _unwrap_export(stmt).child_by_field_name("name")
        for stmt in root.named_children
        if _unwrap_export(stmt).type in _FUNC_DECLS
    )
    for _ in range(2048):
        if not pending:
            break
        node = pending.pop()
        if node is None:
            continue
        if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
            name = _ident(source, node)
            dupes.update({name} & seen)
            seen.add(name)
        elif field := _PATTERN_FIELD.get(node.type):
            pending.append(node.child_by_field_name(field))
        elif node.type in _PATTERN_CONTAINERS:
            pending.extend(node.named_children)
    return dupes


def _apply_cjs_decl(source: bytes, decl, direct: set[str], namespaces: set[str]) -> None:
    name, val = decl.child_by_field_name("name"), _unwrap(decl.child_by_field_name("value"))
    if name is None or val is None:
        return
    if name.type == "object_pattern":
        if _is_require_esbuild(source, val):
            direct.update(_pattern_methods(source, name))
        return
    if name.type != "identifier":
        return
    if _is_require_esbuild(source, val):
        namespaces.add(_ident(source, name))
    elif (
        val.type in _MEMBER_ACCESS
        and _prop_name(source, val) in _BUILD_METHODS
        and _is_require_esbuild(source, val.child_by_field_name("object"))
    ):
        direct.add(_ident(source, name))


def _cjs_bindings(source: bytes, root) -> tuple[set[str], set[str]]:
    if _top_level_shadows_name(source, root, "require"):
        return set(), set()
    direct, namespaces = set(), set()
    dupes = _duplicate_top_names(source, root)
    for decl in _top_declarators(root):
        _apply_cjs_decl(source, decl, direct, namespaces)
    return direct - dupes, namespaces - dupes


def _mutated_target(source: bytes, node):
    if node.type in _ASSIGNS:
        target = node.child_by_field_name("left")
        unwrapped = _unwrap(target)
        return target, unwrapped is not None and unwrapped.type == "identifier"
    if node.type == "update_expression":
        return node.child_by_field_name("argument"), False
    if node.type == "unary_expression" and _text(source, node.child_by_field_name("operator")) == "delete":
        return node.child_by_field_name("argument"), False
    return None, False


def _iterated_call_expr(source: bytes, node, is_unshadowed):
    callee = _unwrap(node.child_by_field_name("function"))
    if callee is None or callee.type not in _MEMBER_ACCESS:
        return None
    prop = _prop_name(source, callee)
    obj = _unwrap(callee.child_by_field_name("object"))
    if prop == "next":
        return (obj, 1) if obj is not None else None
    if obj is None or obj.type != "identifier":
        return None
    obj_name = _ident(source, obj)
    if prop in _ITERABLE_CALL_METHODS.get(obj_name, ()) and is_unshadowed(obj, obj_name):
        arg = first_call_argument(node.child_by_field_name("arguments"))
        return (arg, None) if arg is not None else None
    return None


def _iterated_new_expr(source: bytes, node, is_unshadowed):
    ctor = _unwrap(node.child_by_field_name("constructor"))
    if ctor is None or ctor.type != "identifier":
        return None
    name = _ident(source, ctor)
    if name in _ITERABLE_CTORS and is_unshadowed(ctor, name):
        arg = first_call_argument(node.child_by_field_name("arguments"))
        return (arg, None) if arg is not None else None
    return None


def _iterated_for_of(_source: bytes, node, _is_unshadowed):
    if not any(c.type == "of" for c in node.children):
        return None
    right = node.child_by_field_name("right")
    return (right, None) if right is not None else None


def _iterated_spread_or_yield(_source: bytes, node, _is_unshadowed):
    if node.type == "spread_element":
        allowed = node.parent is not None and node.parent.type in {"array", "arguments"}
    else:
        allowed = any(c.type == "*" for c in node.children)
    if not allowed:
        return None
    for child in node.named_children:
        if child.type != "comment":
            return (child, None)
    return None


_ITERATED_HANDLERS = {
    "call_expression": _iterated_call_expr,
    "new_expression": _iterated_new_expr,
    "for_in_statement": _iterated_for_of,
    "spread_element": _iterated_spread_or_yield,
    "yield_expression": _iterated_spread_or_yield,
}


def iterated_consumption_for_node(source: bytes, node, is_unshadowed) -> tuple[object, int | None] | None:
    """Return ``(iterable_expr, step_count_or_None)`` consumed by ``node``, if any."""
    handler = _ITERATED_HANDLERS.get(node.type)
    return handler(source, node, is_unshadowed) if handler is not None else None
