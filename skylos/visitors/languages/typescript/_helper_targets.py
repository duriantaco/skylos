"""Re-export barrel and TypeScript constructor-DI target resolution for helper sinks."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .js_module_names import call_arguments, unwrap

_CLASS_TYPES = frozenset({"class_declaration", "abstract_class_declaration", "class"})
_REBIND_FUNCS = frozenset(
    {
        "function_declaration",
        "function_expression",
        "function",
        "generator_function",
        "generator_function_declaration",
    }
)
_FIELD_TYPES = frozenset({"public_field_definition", "field_definition"})
_IDENT = "identifier"
_TYPE_EXPORT_PREFIX = re.compile(rb"\bexport\s+type\b")


def _text(source: bytes, node) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")


@dataclass(frozen=True, slots=True)
class ExportRoute:
    local: str | None = None
    hops: tuple[tuple[str, str | None], ...] = ()


def _token(node, kind: str):
    return any(child.type == kind for child in node.children)


def runtime_import(names, ident) -> tuple[str, str] | None:
    binding = names.binding(ident)
    if binding is None:
        return None
    if binding[0] == "import":
        node = binding[-1]
        while node is not None and node.type != "import_statement":
            if node.type == "import_specifier" and _token(node, "type"):
                return None
            node = node.parent
        if node is not None and _token(node, "type"):
            return None
    return names.import_binding(ident)


def runtime_invocation(names, callee) -> tuple[str, str] | None:
    node = unwrap(callee)
    if node is None:
        return None
    if node.type == _IDENT:
        return runtime_import(names, node)
    return _imported_member(names, node)


def _imported_member(names, node) -> tuple[str, str] | None:
    if node.type != "member_expression":
        return None
    receiver = unwrap(node.child_by_field_name("object"))
    member = _name(node.child_by_field_name("property"), names.source)
    if receiver is None or receiver.type != _IDENT or member is None:
        return None
    imported = runtime_import(names, receiver)
    if imported is None or imported[1] not in {"*", "default"}:
        return None
    return imported[0], member


def runtime_export(stmt, source: bytes) -> bool:
    if stmt.type != "export_statement" or _token(stmt, "type"):
        return False
    # The TypeScript grammar omits the type token in `export type *`.
    return _TYPE_EXPORT_PREFIX.match(source, stmt.start_byte, stmt.end_byte) is None


def _name(node, source: bytes) -> str | None:
    if node is None:
        return None
    text = _text(source, node)
    return text[1:-1] if node.type == "string" else text


def export_alias(stmt, source: bytes, exported: str):
    clause = next((c for c in stmt.named_children if c.type == "export_clause"), None)
    if clause is None:
        return None
    for spec in clause.named_children:
        original = spec.child_by_field_name("name")
        aliased = spec.child_by_field_name("alias") or original
        if (
            original is not None
            and _name(aliased, source) == exported
            and not _token(spec, "type")
        ):
            return original
    return None


def _declares_var(declaration, names, exported: str) -> bool:
    for child in declaration.named_children:
        pattern = child.child_by_field_name("name")
        if pattern is not None and exported in names.bindings._names(pattern):
            return True
    return False


def _local_export_name(stmt, names, exported: str) -> str | None:
    declaration = stmt.child_by_field_name("declaration")
    source = names.source
    if _token(stmt, "default"):
        declared = (
            declaration.child_by_field_name("name") if declaration is not None else None
        )
        return (_name(declared, source) or "default") if exported == "default" else None
    if declaration is None:
        return None
    if declaration.type in {"lexical_declaration", "variable_declaration"}:
        return exported if _declares_var(declaration, names, exported) else None
    if declaration.type in {
        "interface_declaration",
        "type_alias_declaration",
        "ambient_declaration",
    }:
        return None
    return (
        exported
        if _name(declaration.child_by_field_name("name"), source) == exported
        else None
    )


def _named_export_route(original, src, names) -> ExportRoute:
    name = _name(original, names.source)
    if src is not None:
        return ExportRoute(hops=((names.string(src) or "", name),))
    imported = runtime_import(names, original)
    if imported is None:
        return ExportRoute(local=name)
    module, member = imported
    return ExportRoute(hops=((module, None if member == "*" else member),))


def _explicit_route(stmt, names, exported: str) -> ExportRoute | None:
    source = names.source
    src = stmt.child_by_field_name("source")
    original = export_alias(stmt, source, exported)
    if original is not None:
        return _named_export_route(original, src, names)
    if src is None:
        local = _local_export_name(stmt, names, exported)
        return None if local is None else ExportRoute(local=local)
    ns = next((c for c in stmt.named_children if c.type == "namespace_export"), None)
    if ns is not None and _name(_first_non_comment(ns), source) == exported:
        return ExportRoute(hops=((names.string(src) or "", None),))
    return None


def export_route(root, names, exported: str) -> ExportRoute:
    """Resolve explicit exports before consulting any star exports."""
    stars = []
    for stmt in root.named_children:
        if not runtime_export(stmt, names.source):
            continue
        explicit = _explicit_route(stmt, names, exported)
        if explicit is not None:
            return explicit
        if exported != "default" and _token(stmt, "*"):
            stars.append(
                (names.string(stmt.child_by_field_name("source")) or "", exported)
            )
    return ExportRoute(hops=tuple(stars))


def _enclosing_class_body(node):
    curr = node.parent
    while curr is not None:
        if curr.type in _REBIND_FUNCS:
            return None
        if curr.type in {"method_definition", *_FIELD_TYPES}:
            owner = curr.parent
            return (
                owner
                if owner is not None
                and owner.type == "class_body"
                and not _token(curr, "static")
                else None
            )
        curr = curr.parent
    return None


def _first_non_comment(node):
    return next((c for c in node.named_children if c.type != "comment"), None)


def _field_decl(body, field_name: str, source: bytes):
    for member in body.named_children:
        if member.type not in _FIELD_TYPES:
            continue
        name = member.child_by_field_name("name")
        if name is not None and _text(source, name) == field_name:
            return member
    return None


def _find_constructor(body, source: bytes):
    for member in body.named_children:
        if member.type != "method_definition":
            continue
        name = member.child_by_field_name("name")
        if name is not None and _text(source, name) == "constructor":
            return member
    return None


def _ctor_param_index(body, field_name: str, source: bytes) -> int | None:
    ctor = _find_constructor(body, source)
    params = ctor.child_by_field_name("parameters") if ctor is not None else None
    if params is None:
        return None
    for index, param in enumerate(
        c for c in params.named_children if c.type != "comment"
    ):
        if not _token(param, "readonly"):
            continue
        pat = param.child_by_field_name("pattern")
        if _name(pat, source) == field_name:
            return index
    return None


def _private(node, names) -> bool:
    return any(
        child.type == "accessibility_modifier" and names.text(child) == "private"
        for child in node.named_children
    )


def _new_import_binding(names, node) -> tuple[str, str] | None:
    node = unwrap(node)
    if node is not None and node.type == _IDENT:
        node = unwrap(names.bound_value(node))
    if node is None or node.type != "new_expression":
        return None
    ctor = unwrap(node.child_by_field_name("constructor"))
    if ctor is None:
        return None
    return runtime_invocation(names, ctor)


def _constructor_use(node):
    parent = node.parent
    if (
        parent is not None
        and parent.type == "new_expression"
        and node == parent.child_by_field_name("constructor")
    ):
        return parent
    return None


def _closed_constructor_uses(body, names):
    cls = body.parent
    if cls is None or cls.type != "class_declaration" or cls.parent.type != "program":
        return ()
    declared = cls.child_by_field_name("name")
    if declared is None:
        return ()
    name = names.text(declared)
    uses = []
    for node in names.bindings.nodes:
        if node.type not in {
            _IDENT,
            "type_identifier",
            "shorthand_property_identifier",
        }:
            continue
        if node == declared or names.text(node) != name:
            continue
        use = _constructor_use(node)
        if use is None:
            return ()
        uses.append(use)
    return uses


def _constructor_argument_binding(body, names, index: int) -> tuple[str, str] | None:
    binding = None
    for constructor in _closed_constructor_uses(body, names):
        args = call_arguments(constructor)
        if index >= len(args) or any(
            arg.type == "spread_element" for arg in args[: index + 1]
        ):
            return None
        candidate = _new_import_binding(names, args[index])
        if candidate is None or (binding is not None and binding != candidate):
            return None
        binding = candidate
    return binding


def _writes_this_field(names, body, field: str) -> bool:
    for node in names.bindings.nodes:
        if not body.start_byte <= node.start_byte < body.end_byte:
            continue
        left = (
            node.child_by_field_name("left")
            if node.type in {"assignment_expression", "augmented_assignment_expression"}
            else None
        )
        if node.type == "update_expression":
            left = node.child_by_field_name("argument")
        if _this_field_in_target(names, left, field):
            return True
    return False


def _this_field_in_target(names, left, field: str) -> bool:
    node = unwrap(left)
    while node is not None and node.type in {
        "member_expression",
        "subscript_expression",
    }:
        receiver = unwrap(node.child_by_field_name("object"))
        if receiver is not None and receiver.type == "this":
            if node.type == "subscript_expression":
                return names.string(node.child_by_field_name("index")) in {None, field}
            return _name(node.child_by_field_name("property"), names.source) == field
        node = receiver
    return False


def _field_value_binding(body, field, names) -> tuple[str, str] | None:
    declaration = _field_decl(body, field, names.source)
    if declaration is not None:
        if _token(declaration, "static") or not (
            _private(declaration, names) or field.startswith("#")
        ):
            return None
        return _new_import_binding(names, declaration.child_by_field_name("value"))
    index = _ctor_param_index(body, field, names.source)
    return None if index is None else _constructor_argument_binding(body, names, index)


def resolve_this_field_binding(names, obj, source: bytes) -> tuple[str, str] | None:
    """Resolve `this.<field>` through a proven imported constructor."""
    if obj.type != "member_expression":
        return None
    recv = unwrap(obj.child_by_field_name("object"))
    prop = obj.child_by_field_name("property")
    if recv is None or recv.type != "this" or prop is None:
        return None
    body = _enclosing_class_body(obj)
    if body is None:
        return None
    field_name = _text(source, prop)
    binding = _field_value_binding(body, field_name, names)
    return (
        binding
        if binding is not None and not _writes_this_field(names, body, field_name)
        else None
    )
