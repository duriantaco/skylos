"""Bounded AST reader for static ``pageExtensions`` in ``next.config.*``."""

from __future__ import annotations

from skylos.core.js_ast import call_arguments, node_text, string_literal_value

_CONFIG_WRAPPERS = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "satisfies_expression",
        "type_assertion",
        "non_null_expression",
    }
)
_CONFIG_FN_TYPES = frozenset(
    {"arrow_function", "function_expression", "function_declaration"}
)


def _unwrap_cfg(node):
    while node is not None and node.type in _CONFIG_WRAPPERS:
        inner = node.child_by_field_name("expression")
        if inner is None:
            inner = next((c for c in node.named_children if c.type != "comment"), None)
        if inner is None:
            break
        node = inner
    return node


def _cfg_string_literal(source: bytes, node) -> str | None:
    expr = _unwrap_cfg(node)
    if expr is None:
        return None
    if expr.type == "string":
        return string_literal_value(source, expr)
    if expr.type == "template_string" and not any(
        c.type == "template_substitution" for c in expr.named_children
    ):
        return node_text(source, expr)[1:-1]
    return None


def _cfg_prop_key(source: bytes, key_node) -> str | None:
    if key_node is None:
        return None
    if key_node.type in {"property_identifier", "identifier"}:
        return node_text(source, key_node)
    return _cfg_string_literal(source, key_node)


def _record_var_bindings(
    decl, source: bytes, bindings: dict[str, object], reassigned: set[str]
) -> None:
    for item in decl.named_children:
        if item.type != "variable_declarator":
            continue
        name_n = item.child_by_field_name("name")
        val_n = item.child_by_field_name("value")
        if name_n is None or name_n.type != "identifier" or val_n is None:
            continue
        name = node_text(source, name_n)
        if name in bindings:
            reassigned.add(name)
        bindings[name] = val_n


def _record_reassigned_ident(stmt, source: bytes, reassigned: set[str]) -> None:
    expr = next((c for c in stmt.named_children if c.type != "comment"), None)
    if expr is None or expr.type != "assignment_expression":
        return
    left = _unwrap_cfg(expr.child_by_field_name("left"))
    if left is not None and left.type == "identifier":
        reassigned.add(node_text(source, left))


def _collect_top_bindings(root, source: bytes) -> dict[str, object]:
    bindings: dict[str, object] = {}
    reassigned: set[str] = set()
    for stmt in root.named_children:
        if stmt.type == "expression_statement":
            _record_reassigned_ident(stmt, source, reassigned)
            continue
        decl = stmt.child_by_field_name("declaration") if stmt.type == "export_statement" else stmt
        if decl is None:
            continue
        if decl.type in {"lexical_declaration", "variable_declaration"}:
            _record_var_bindings(decl, source, bindings, reassigned)
        elif decl.type == "function_declaration":
            name_n = decl.child_by_field_name("name")
            if name_n is not None:
                bindings[node_text(source, name_n)] = decl
    for name in reassigned:
        bindings.pop(name, None)
    return bindings


def _is_cjs_default_export_target(source: bytes, target) -> bool:
    expr = _unwrap_cfg(target)
    if expr is None or expr.type != "member_expression":
        return False
    obj = _unwrap_cfg(expr.child_by_field_name("object"))
    prop = expr.child_by_field_name("property")
    if obj is None or obj.type != "identifier" or prop is None:
        return False
    return (node_text(source, obj), node_text(source, prop)) in {
        ("module", "exports"),
        ("exports", "default"),
    }


def _cjs_export_rhs(stmt, source: bytes):
    expr = next((c for c in stmt.named_children if c.type != "comment"), None)
    if expr is None or expr.type != "assignment_expression":
        return None
    if not _is_cjs_default_export_target(source, expr.child_by_field_name("left")):
        return None
    return expr.child_by_field_name("right")


def _esm_default_export_rhs(stmt):
    if not any(c.type == "default" for c in stmt.children):
        return None
    return stmt.child_by_field_name("value") or stmt.child_by_field_name("declaration")


def _exported_config_exprs(root, source: bytes) -> list:
    roots: list = []
    for stmt in root.named_children:
        rhs = None
        if stmt.type == "export_statement":
            rhs = _esm_default_export_rhs(stmt)
        elif stmt.type == "expression_statement":
            rhs = _cjs_export_rhs(stmt, source)
        if rhs is not None:
            roots.append(rhs)
    return roots


def _fn_return_exprs(fn_node) -> list:
    body = fn_node.child_by_field_name("body")
    if body is None:
        return []
    if fn_node.type == "arrow_function" and body.type != "statement_block":
        return [body]
    results: list = []
    stack = list(reversed(body.named_children))
    while stack:
        curr = stack.pop()
        if curr.type in _CONFIG_FN_TYPES:
            continue
        if curr.type == "return_statement":
            val = next((c for c in curr.named_children if c.type != "comment"), None)
            if val is not None:
                results.append(val)
            continue
        stack.extend(reversed(curr.named_children))
    return results


def _clean_page_ext(source: bytes, child) -> str | None:
    literal = _cfg_string_literal(source, child)
    if literal is None:
        return None
    cleaned = literal.strip().lstrip(".")
    return cleaned if cleaned and not any(ch.isspace() for ch in cleaned) else None


def _array_string_literals(
    source: bytes, node, bindings: dict[str, object]
) -> tuple[str, ...] | None:
    expr = _unwrap_cfg(node)
    if expr is not None and expr.type == "identifier":
        expr = _unwrap_cfg(bindings.get(node_text(source, expr)))
    if expr is None or expr.type != "array":
        return None
    exts: list[str] = []
    for child in expr.named_children:
        if child.type == "comment":
            continue
        cleaned = _clean_page_ext(source, child)
        if cleaned is None:
            return None
        exts.append(cleaned)
    return tuple(exts) or None


def _extract_page_extensions_from_object(
    source: bytes, obj_node, bindings: dict[str, object]
) -> tuple[bool, tuple[str, ...] | None]:
    for child in obj_node.named_children:
        if child.type != "pair":
            continue
        if _cfg_prop_key(source, child.child_by_field_name("key")) == "pageExtensions":
            return True, _array_string_literals(
                source, child.child_by_field_name("value"), bindings
            )
    return False, None


def _next_config_candidates(source: bytes, expr, bindings: dict[str, object]) -> list:
    if expr.type == "identifier":
        target = bindings.get(node_text(source, expr))
        return [target] if target is not None else []
    if expr.type in _CONFIG_FN_TYPES:
        return _fn_return_exprs(expr)
    if expr.type == "call_expression":
        return list(reversed(call_arguments(expr.child_by_field_name("arguments"))))
    return []


def _extract_page_extensions_from_expr(
    source: bytes, root_expr, bindings: dict[str, object]
) -> tuple[str, ...] | None:
    pending = [root_expr]
    seen: set[int] = set()
    for _ in range(64):
        if not pending:
            return None
        expr = _unwrap_cfg(pending.pop())
        if expr is None or expr.id in seen:
            continue
        seen.add(expr.id)
        if expr.type == "object":
            found, result = _extract_page_extensions_from_object(source, expr, bindings)
            if found:
                return result
        else:
            pending.extend(_next_config_candidates(source, expr, bindings))
    return None


def parse_nextjs_config_page_extensions(
    path: str, raw: bytes
) -> tuple[str, ...] | None:
    """Extract literal ``pageExtensions`` from the exported Next.js config AST."""
    if b"pageExtensions" not in raw:
        return None
    from .core import (
        TS_LANG,
        _get_parser,
        ecmascript_parser_bytes,
        parse_typescript_source,
    )

    source = ecmascript_parser_bytes(raw)
    tree = parse_typescript_source(
        _get_parser(TS_LANG), source, file_path=path, jsx=False
    )
    if tree is None or tree.root_node is None:
        return None
    bindings = _collect_top_bindings(tree.root_node, source)
    for export_expr in _exported_config_exprs(tree.root_node, source):
        result = _extract_page_extensions_from_expr(source, export_expr, bindings)
        if result is not None:
            return result
    return None
