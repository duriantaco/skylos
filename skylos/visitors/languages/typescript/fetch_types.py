"""Resolve TypeScript ``typeof fetch`` annotations for SSRF sink detection.

Recognizes callees strictly from explicit TypeScript AST type annotations
(parameters, local bindings, destructured fields, inline object types, local
or imported interfaces/type aliases, and class fields) — never from variable
or property names.
"""

from __future__ import annotations

from .js_module_names import unwrap
from .member_lookup import CALLED_TYPES, node_text
from .project_helpers import _is_project_module

_MAX_TYPE_DEPTH = 4
_GLOBAL_FETCH_HOSTS = frozenset({"globalThis", "window"})
_FETCH_IMPORT_MODULES = frozenset({"node-fetch", "cross-fetch", "isomorphic-fetch"})
_NULLISH_NAMES = frozenset({"undefined", "null"})
_WRAPPED_UTILITY_TYPES = frozenset({"Partial", "Required", "Readonly", "NonNullable"})
_SCOPE_TYPES = CALLED_TYPES | {"statement_block", "program", "for_statement", "for_in_statement"}
_FIELD_DECL_TYPES = frozenset({"public_field_definition", "field_definition"})


def _first_named(node):
    return next((c for c in node.named_children if c.type != "comment"), None)


def _last_named(node):
    for child in reversed(node.named_children):
        if child.type != "comment":
            return child
    return None


def _strip_quotes(text: str) -> str:
    return text.strip("'\"`")


def _unwrap_type(node):
    for _ in range(8):
        if node is None:
            return None
        if node.type == "type_annotation":
            node = _last_named(node)
        elif node.type == "parenthesized_type":
            node = _first_named(node)
        else:
            return node
    return node


def _is_nullish_type(source: bytes, node) -> bool:
    node = _unwrap_type(node)
    if node is None:
        return False
    if node.type in {"predefined_type", "undefined", "null"}:
        return node_text(source, node) in _NULLISH_NAMES
    if node.type == "literal_type":
        inner = _first_named(node)
        return inner is not None and node_text(source, inner) in _NULLISH_NAMES
    return False


def _flatten_union(node, depth: int = 0) -> list:
    node = _unwrap_type(node)
    if node is None or depth > 6:
        return []
    if node.type != "union_type":
        return [node]
    parts: list = []
    for child in node.named_children:
        if child.type != "comment":
            parts.extend(_flatten_union(child, depth + 1))
    return parts


def _is_global_or_imported_fetch(ctx, ident) -> bool:
    if node_text(ctx.source, ident) != "fetch":
        return False
    if ctx.is_global(ident):
        return True
    binding = ctx.named_import(ident)
    if binding is None:
        return False
    module, exported = binding
    if module in _FETCH_IMPORT_MODULES and exported in {"default", "*", "fetch"}:
        return True
    return module == "undici" and exported == "fetch"


def _is_global_host_fetch(ctx, operand) -> bool:
    obj = operand.child_by_field_name("object") or _first_named(operand)
    prop = operand.child_by_field_name("property") or _last_named(operand)
    if obj is None or prop is None or obj.id == prop.id:
        return False
    return (
        node_text(ctx.source, obj) in _GLOBAL_FETCH_HOSTS
        and ctx.is_global(obj)
        and node_text(ctx.source, prop) == "fetch"
    )


def _is_type_query_fetch(ctx, query_node) -> bool:
    operand = _first_named(query_node)
    if operand is None:
        return False
    if operand.type == "identifier":
        return _is_global_or_imported_fetch(ctx, operand)
    if operand.type in {"member_expression", "nested_identifier"}:
        return _is_global_host_fetch(ctx, operand)
    return False


def _non_nullish_union(source: bytes, node) -> list:
    return [m for m in _flatten_union(node) if not _is_nullish_type(source, m)]


def _named_type_is_fetch(ctx, type_name: str, depth: int) -> bool:
    alias = _find_type_alias(ctx, type_name)
    if alias is not None:
        return is_typeof_fetch_type(ctx, alias, depth + 1)
    return _imported_type_is_fetch(ctx, type_name, depth)


def is_typeof_fetch_type(ctx, type_node, depth: int = 0) -> bool:
    """True when ``type_node`` denotes ``typeof fetch`` (optionally nullish)."""
    node = _unwrap_type(type_node)
    if node is None or depth > _MAX_TYPE_DEPTH:
        return False
    if node.type == "type_query":
        return _is_type_query_fetch(ctx, node)
    if node.type == "union_type":
        members = _non_nullish_union(ctx.source, node)
        return bool(members) and all(
            is_typeof_fetch_type(ctx, m, depth + 1) for m in members
        )
    if node.type == "type_identifier":
        return _named_type_is_fetch(ctx, node_text(ctx.source, node), depth)
    return False


def _imported_type_is_fetch(ctx, type_name: str, depth: int) -> bool:
    target = _resolve_imported_type_decl(ctx, type_name, depth)
    if target is None:
        return False
    target_ctx, decl = target
    if decl.type == "type_alias_declaration":
        return is_typeof_fetch_type(
            target_ctx, decl.child_by_field_name("value"), depth + 1
        )
    return False


def _find_type_alias(ctx, type_name: str):
    decl = _find_local_type_decl(ctx, type_name)
    if decl is not None and decl.type == "type_alias_declaration":
        return decl.child_by_field_name("value")
    return None


def _find_local_type_decl(ctx, type_name: str):
    for stmt in ctx.root.named_children:
        node = stmt.child_by_field_name("declaration") if stmt.type == "export_statement" else stmt
        if node is None or node.type not in {"interface_declaration", "type_alias_declaration"}:
            continue
        name = node.child_by_field_name("name")
        if name is not None and node_text(ctx.source, name) == type_name:
            return node
    return None


def _resolve_imported_type_decl(ctx, type_name: str, depth: int):
    if depth >= _MAX_TYPE_DEPTH or not ctx.file_path:
        return None
    binding = ctx.imports.get(type_name)
    if binding is None:
        return None
    module, exported = binding
    if exported in {"*", "default"} or not _is_project_module(module):
        return None
    path = ctx.helper_sinks.resolve(ctx.file_path, module)
    if path is None:
        return None
    target_ctx = ctx.helper_sinks.context(path)
    if target_ctx is None:
        return None
    decl = _find_local_type_decl(target_ctx, exported)
    if decl is not None:
        return target_ctx, decl
    return _resolve_imported_type_decl(target_ctx, exported, depth + 1)


def _object_type_field_is_fetch(ctx, body, field_name: str, depth: int) -> bool:
    for member in body.named_children:
        if member.type != "property_signature":
            continue
        name = member.child_by_field_name("name")
        if name is None or _strip_quotes(node_text(ctx.source, name)) != field_name:
            continue
        return is_typeof_fetch_type(ctx, member.child_by_field_name("type"), depth + 1)
    return False


def _interface_field_is_fetch(ctx, iface, field_name: str, depth: int) -> bool:
    body = iface.child_by_field_name("body")
    if body is not None and _object_type_field_is_fetch(ctx, body, field_name, depth):
        return True
    for child in iface.named_children:
        if child.type != "extends_type_clause":
            continue
        for base in child.named_children:
            if type_field_is_typeof_fetch(ctx, base, field_name, depth + 1):
                return True
    return False


def _named_type_field_is_fetch(ctx, type_name: str, field_name: str, depth: int) -> bool:
    decl = _find_local_type_decl(ctx, type_name)
    target_ctx = ctx
    if decl is None:
        imported = _resolve_imported_type_decl(ctx, type_name, depth)
        if imported is None:
            return False
        target_ctx, decl = imported
    if decl.type == "interface_declaration":
        return _interface_field_is_fetch(target_ctx, decl, field_name, depth + 1)
    if decl.type == "type_alias_declaration":
        return type_field_is_typeof_fetch(
            target_ctx, decl.child_by_field_name("value"), field_name, depth + 1
        )
    return False


def _composite_field_is_fetch(ctx, node, field_name: str, depth: int) -> bool:
    if node.type == "intersection_type":
        return any(
            type_field_is_typeof_fetch(ctx, c, field_name, depth + 1)
            for c in node.named_children
            if c.type != "comment"
        )
    members = _non_nullish_union(ctx.source, node)
    return bool(members) and all(
        type_field_is_typeof_fetch(ctx, m, field_name, depth + 1) for m in members
    )


def type_field_is_typeof_fetch(ctx, type_node, field_name: str, depth: int = 0) -> bool:
    """True when property ``field_name`` on ``type_node`` is typed ``typeof fetch``."""
    node = _unwrap_type(type_node)
    if node is None or depth > _MAX_TYPE_DEPTH:
        return False
    if node.type in {"object_type", "interface_body"}:
        return _object_type_field_is_fetch(ctx, node, field_name, depth)
    if node.type == "type_identifier":
        return _named_type_field_is_fetch(ctx, node_text(ctx.source, node), field_name, depth)
    if node.type == "generic_type":
        return _generic_field_is_fetch(ctx, node, field_name, depth)
    if node.type in {"intersection_type", "union_type"}:
        return _composite_field_is_fetch(ctx, node, field_name, depth)
    return False


def _generic_field_is_fetch(ctx, node, field_name: str, depth: int) -> bool:
    name_node = node.child_by_field_name("name")
    if name_node is None:
        return False
    name = node_text(ctx.source, name_node)
    if name in _WRAPPED_UTILITY_TYPES:
        type_args = node.child_by_field_name("type_arguments")
        first = _first_named(type_args) if type_args is not None else None
        return type_field_is_typeof_fetch(ctx, first, field_name, depth + 1)
    if name_node.type == "type_identifier":
        return _named_type_field_is_fetch(ctx, name, field_name, depth)
    return False


def _pair_pattern_field(source: bytes, pair, local_name: str) -> str | None:
    key = pair.child_by_field_name("key")
    val = pair.child_by_field_name("value")
    if val is not None and val.type == "assignment_pattern":
        val = val.child_by_field_name("left")
    if key is None or val is None or val.type != "identifier":
        return None
    if node_text(source, val) != local_name:
        return None
    return _strip_quotes(node_text(source, key))


def _pattern_entry_field(source: bytes, child, local_name: str) -> str | None:
    if child.type == "shorthand_property_identifier_pattern":
        return local_name if node_text(source, child) == local_name else None
    if child.type == "object_assignment_pattern":
        left = child.child_by_field_name("left")
        return local_name if left is not None and node_text(source, left) == local_name else None
    if child.type == "pair_pattern":
        return _pair_pattern_field(source, child, local_name)
    return None


def _pattern_field_for(source: bytes, pattern, local_name: str) -> str | None:
    if pattern is None or pattern.type != "object_pattern":
        return None
    for child in pattern.named_children:
        field = _pattern_entry_field(source, child, local_name)
        if field is not None:
            return field
    return None


def _binding_in_param(source: bytes, param, name: str):
    if param.type == "identifier":
        return ("direct", None, None) if node_text(source, param) == name else None
    if param.type not in {"required_parameter", "optional_parameter"}:
        return None
    pattern = param.child_by_field_name("pattern")
    type_node = param.child_by_field_name("type")
    if pattern is None:
        return None
    if pattern.type == "identifier" and node_text(source, pattern) == name:
        return ("direct", type_node, None)
    field = _pattern_field_for(source, pattern, name)
    if field is not None:
        return ("field", type_node, field)
    return None


def _binding_in_var_decl(source: bytes, decl, name: str):
    pattern = decl.child_by_field_name("name")
    if pattern is None:
        return None
    type_node = decl.child_by_field_name("type")
    value = unwrap(decl.child_by_field_name("value"))
    if pattern.type == "identifier" and node_text(source, pattern) == name:
        return ("direct", type_node, value)
    field = _pattern_field_for(source, pattern, name)
    if field is not None:
        return ("destructured", type_node, (field, value))
    return None


def _scan_callable_params(source: bytes, func, name: str):
    single = func.child_by_field_name("parameter")
    if single is not None:
        return _binding_in_param(source, single, name)
    params = func.child_by_field_name("parameters")
    if params is None:
        return None
    for param in params.named_children:
        hit = _binding_in_param(source, param, name)
        if hit is not None:
            return hit
    return None


def _find_visible_typed_binding(ctx, use_node, name: str):
    """Find the innermost parameter or variable declarator for ``name`` visible at ``use_node``."""
    source = ctx.source
    cur = use_node.parent
    while cur is not None:
        hit = _scan_callable_params(source, cur, name) if cur.type in CALLED_TYPES else None
        if hit is not None:
            return hit
        if cur.type in _SCOPE_TYPES:
            hit = _scan_block_declarators(source, cur, use_node.start_byte, name)
            if hit is not None:
                return hit
        cur = cur.parent
    return None


def _scan_decl_statement(source: bytes, stmt, before_byte: int, is_program: bool, name: str):
    decl_stmt = stmt.child_by_field_name("declaration") if stmt.type == "export_statement" else stmt
    if decl_stmt is None or decl_stmt.type not in {"lexical_declaration", "variable_declaration"}:
        return None
    for decl in decl_stmt.named_children:
        if decl.type != "variable_declarator":
            continue
        if not is_program and decl.start_byte > before_byte:
            continue
        hit = _binding_in_var_decl(source, decl, name)
        if hit is not None:
            return hit
    return None


def _scan_block_declarators(source: bytes, scope, before_byte: int, name: str):
    is_program = scope.type == "program"
    for stmt in scope.named_children:
        if not is_program and stmt.start_byte > before_byte:
            break
        hit = _scan_decl_statement(source, stmt, before_byte, is_program, name)
        if hit is not None:
            return hit
    return None


def _enclosing_class_body(node):
    cur = node.parent
    while cur is not None:
        if cur.type == "class_body":
            return cur
        cur = cur.parent
    return None


def _member_decl_is_typeof_fetch(ctx, member, field_name: str) -> bool:
    name = member.child_by_field_name("name")
    if name is None:
        return False
    member_name = node_text(ctx.source, name)
    if member.type in _FIELD_DECL_TYPES and member_name == field_name:
        return is_typeof_fetch_type(ctx, member.child_by_field_name("type"))
    if member.type == "method_definition" and member_name == "constructor":
        return _ctor_prop_is_typeof_fetch(ctx, member, field_name)
    return False


def _this_field_is_typeof_fetch(ctx, node, field_name: str) -> bool:
    body = _enclosing_class_body(node)
    if body is None:
        return False
    return any(
        _member_decl_is_typeof_fetch(ctx, member, field_name)
        for member in body.named_children
    )


def _ctor_prop_is_typeof_fetch(ctx, ctor, field_name: str) -> bool:
    params = ctor.child_by_field_name("parameters")
    if params is None:
        return False
    for param in params.named_children:
        if param.type not in {"required_parameter", "optional_parameter"}:
            continue
        has_prop_mod = any(
            c.type in {"accessibility_modifier", "readonly"} for c in param.children
        )
        pattern = param.child_by_field_name("pattern")
        if (
            has_prop_mod
            and pattern is not None
            and node_text(ctx.source, pattern) == field_name
        ):
            return is_typeof_fetch_type(ctx, param.child_by_field_name("type"))
    return False


def _direct_binding_is_fetch(ctx, type_node, value, depth: int) -> bool:
    if type_node is not None and is_typeof_fetch_type(ctx, type_node):
        return True
    if value is not None and value.type == "member_expression":
        return _member_is_typeof_fetch(ctx, value, depth + 1)
    return False


def _destructured_binding_is_fetch(ctx, type_node, extra, depth: int) -> bool:
    field, value = extra
    if type_node is not None and type_field_is_typeof_fetch(ctx, type_node, field):
        return True
    if value is not None and value.type == "identifier":
        return _ident_field_is_typeof_fetch(ctx, value, field, depth + 1)
    return False


def _ident_is_typeof_fetch(ctx, ident, depth: int = 0) -> bool:
    if depth > _MAX_TYPE_DEPTH:
        return False
    found = _find_visible_typed_binding(ctx, ident, node_text(ctx.source, ident))
    if found is None:
        return False
    kind, type_node, extra = found
    if kind == "direct":
        return _direct_binding_is_fetch(ctx, type_node, extra, depth)
    if kind == "field":
        return type_node is not None and type_field_is_typeof_fetch(ctx, type_node, extra)
    if kind == "destructured":
        return _destructured_binding_is_fetch(ctx, type_node, extra, depth)
    return False


def _ident_field_is_typeof_fetch(ctx, obj_ident, field_name: str, depth: int = 0) -> bool:
    if depth > _MAX_TYPE_DEPTH:
        return False
    name = node_text(ctx.source, obj_ident)
    found = _find_visible_typed_binding(ctx, obj_ident, name)
    if found is None:
        return False
    kind, type_node, _extra = found
    if kind == "direct" and type_node is not None:
        return type_field_is_typeof_fetch(ctx, type_node, field_name)
    return False


def _member_is_typeof_fetch(ctx, member_node, depth: int = 0) -> bool:
    obj = unwrap(member_node.child_by_field_name("object"))
    prop = member_node.child_by_field_name("property")
    if obj is None or prop is None:
        return False
    field_name = node_text(ctx.source, prop)
    if obj.type == "identifier":
        return _ident_field_is_typeof_fetch(ctx, obj, field_name, depth)
    if obj.type == "this":
        return _this_field_is_typeof_fetch(ctx, member_node, field_name)
    return False


def is_typeof_fetch_callee(ctx, callee) -> bool:
    """True when ``callee`` is explicitly typed ``typeof fetch`` in TypeScript."""
    callee = unwrap(callee)
    if callee is None:
        return False
    if callee.type == "identifier":
        return _ident_is_typeof_fetch(ctx, callee)
    if callee.type == "member_expression":
        return _member_is_typeof_fetch(ctx, callee)
    return False
