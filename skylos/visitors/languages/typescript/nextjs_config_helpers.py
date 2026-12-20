"""Pure AST literal and parameter helpers for Next.js ``pageExtensions`` extraction."""

from __future__ import annotations

from skylos.core.js_ast import node_text, string_literal_value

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
    if key_node.type == "computed_property_name":
        inner = next((c for c in key_node.named_children if c.type != "comment"), None)
        return _cfg_string_literal(source, inner)
    if key_node.type in {"property_identifier", "identifier"}:
        return node_text(source, key_node)
    return _cfg_string_literal(source, key_node)


def _member_prop_name(source: bytes, node) -> tuple[object, str | None]:
    expr = _unwrap_cfg(node)
    if expr is None:
        return None, None
    if expr.type == "member_expression":
        prop = expr.child_by_field_name("property")
        name = node_text(source, prop) if prop is not None else None
        return _unwrap_cfg(expr.child_by_field_name("object")), name
    if expr.type == "subscript_expression":
        return (
            _unwrap_cfg(expr.child_by_field_name("object")),
            _cfg_string_literal(source, expr.child_by_field_name("index")),
        )
    return None, None


def _clean_ext_str(literal: str | None) -> str | None:
    if literal is None:
        return None
    cleaned = literal.strip().lstrip(".")
    return cleaned if cleaned and not any(ch.isspace() for ch in cleaned) else None


def _clean_page_ext(source: bytes, child) -> str | None:
    return _clean_ext_str(_cfg_string_literal(source, child))


def _cfg_array_index(source: bytes, node) -> int | None:
    expr = _unwrap_cfg(node)
    if expr is None:
        return None
    if expr.type == "number":
        text = node_text(source, expr).replace("_", "")
        if not text.isdigit():
            return None
        idx = int(text)
        return idx if 0 <= idx <= 1024 else None
    text = _cfg_string_literal(source, expr)
    if text is not None and (text == "0" or (text.isdigit() and not text.startswith("0"))):
        idx = int(text)
        return idx if 0 <= idx <= 1024 else None
    return None


def _array_literal_exts(source: bytes, array_node) -> tuple[str, ...] | None:
    exts: list[str] = []
    for child in array_node.named_children:
        if child.type == "comment":
            continue
        cleaned = _clean_page_ext(source, child)
        if cleaned is None:
            return None
        exts.append(cleaned)
    return tuple(exts)


def _is_module_exports_target(source: bytes, node) -> bool:
    obj, prop = _member_prop_name(source, node)
    return (
        prop == "exports"
        and obj is not None
        and obj.type == "identifier"
        and node_text(source, obj) == "module"
    )


def _fn_return_values(body) -> list:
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


def _fn_param_names(source: bytes, fn_node) -> list[str]:
    param = fn_node.child_by_field_name("parameter")
    if param is not None and param.type == "identifier":
        return [node_text(source, param)]
    params = fn_node.child_by_field_name("parameters")
    if params is None:
        return []
    names: list[str] = []
    for child in params.named_children:
        if child.type == "comment":
            continue
        pat = (
            child.child_by_field_name("pattern")
            if child.type in {"required_parameter", "optional_parameter"}
            else child.child_by_field_name("left")
            if child.type == "assignment_pattern"
            else child
        )
        names.append(node_text(source, pat) if pat is not None and pat.type == "identifier" else "")
    return names
