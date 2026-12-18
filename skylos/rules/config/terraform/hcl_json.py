"""Bounded resolver for Terraform JSON literals and jsonencode(...) expressions."""

from __future__ import annotations

import json
import math
from typing import Any

from skylos.rules.config.terraform.model import (
    DataSource,
    Expression,
    MAX_DEPTH,
    MAX_NODES,
    Project,
    Resource,
    _invalid_json_constant,
    _native_blocks,
    _normalize,
    _strict_json_object,
    is_unknown,
)

MAX_POLICY_BYTES = 65536


def _check_unique_object_keys(node: Any, options: Any) -> None:
    keys: set[str] = set()
    for child in node.children:
        if getattr(child, "lark_name", lambda: "")() != "object_elem":
            continue
        raw = child.children[0].serialize(options)
        key = next(iter(_normalize({raw: 1}, native=True)))
        if not isinstance(key, str) or key in keys:
            raise ValueError("Duplicate or dynamic policy key")
        keys.add(key)


def _check_jsonencode_ast(tree: Any, options: Any) -> None:
    stack = [(tree, 0)]
    count = 0
    while stack:
        node, depth = stack.pop()
        count += 1
        if count > MAX_NODES or depth > MAX_DEPTH:
            raise ValueError("Policy expression budget exhausted")
        if getattr(node, "lark_name", lambda: "")() == "object":
            _check_unique_object_keys(node, options)
        stack.extend((child, depth + 1) for child in getattr(node, "children", ()))


def _step_paren_state(
    ch: str, depth: int, in_quote: bool, escaped: bool
) -> tuple[int, bool, bool]:
    if escaped:
        return depth, in_quote, False
    if ch == "\\" and in_quote:
        return depth, in_quote, True
    if ch == '"':
        return depth, not in_quote, False
    if not in_quote:
        depth += (ch == "(") - (ch == ")")
    return depth, in_quote, False


def _has_outer_parens(text: str) -> bool:
    if len(text) < 2 or text[0] != "(" or text[-1] != ")":
        return False
    depth = 0
    in_quote = False
    escaped = False
    last_idx = len(text) - 1
    for idx, ch in enumerate(text):
        depth, in_quote, escaped = _step_paren_state(ch, depth, in_quote, escaped)
        if not in_quote and depth == 0 and idx < last_idx:
            return False
    return depth == 0 and not in_quote


def _unwrap_parenthesized_expr(expr: Expression) -> Any:
    text = expr.text.strip()
    if not _has_outer_parens(text):
        return expr
    inner = text[1:-1].strip()
    if not inner:
        return expr
    try:
        blocks = _native_blocks(f"locals {{ value = {inner}\n}}")
    except Exception:
        return expr
    if (
        len(blocks) == 1
        and blocks[0][0:2] == ("locals", [])
        and set(blocks[0][2]) == {"value"}
    ):
        return blocks[0][2]["value"]
    return expr


def _resolve_expression_leaf(
    expr: Expression,
    project: Project,
    resource: Resource | DataSource,
    depth: int,
) -> Any:
    unwrapped = _unwrap_parenthesized_expr(expr)
    if unwrapped is not expr:
        return resolve_tree_locals(unwrapped, project, resource, depth + 1)
    looked_up = project.lookup_local_raw(expr, resource)
    if looked_up is not expr and not is_unknown(looked_up):
        return resolve_tree_locals(looked_up, project, resource, depth + 1)
    return looked_up


def _resolve_dict_locals(
    mapping: dict[Any, Any],
    project: Project,
    resource: Resource | DataSource,
    depth: int,
) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, item in mapping.items():
        if not isinstance(key, str):
            raise ValueError("Dynamic object key in policy expression")
        result[key] = resolve_tree_locals(item, project, resource, depth + 1)
    return result


def resolve_tree_locals(
    value: Any,
    project: Project,
    resource: Resource | DataSource,
    depth: int = 0,
) -> Any:
    if depth > MAX_DEPTH:
        raise ValueError("Policy nesting depth exceeded")
    if isinstance(value, Expression):
        return _resolve_expression_leaf(value, project, resource, depth)
    if isinstance(value, list):
        return [
            resolve_tree_locals(item, project, resource, depth + 1) for item in value
        ]
    if isinstance(value, dict):
        return _resolve_dict_locals(value, project, resource, depth)
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("Nonfinite policy value")
    return value


def _parse_jsonencode(
    text: str,
    project: Project,
    resource: Resource | DataSource,
    *,
    max_bytes: int = MAX_POLICY_BYTES,
) -> Any:
    import hcl2
    from hcl2.utils import SerializationOptions

    stripped = text.strip()
    if (
        len(stripped.encode("utf-8")) > max_bytes
        or not stripped.startswith("jsonencode(")
        or not stripped.endswith(")")
    ):
        raise ValueError("Unsupported jsonencode expression")
    source = f"locals {{ value = {stripped[len('jsonencode(') : -1]}\n}}"
    options = SerializationOptions(
        with_comments=False, explicit_blocks=False, preserve_heredocs=False
    )
    try:
        tree = hcl2.parses(source)
    except Exception as error:
        raise ValueError("Malformed jsonencode expression") from error
    _check_jsonencode_ast(tree, options)
    blocks = _native_blocks(source)
    if (
        len(blocks) != 1
        or blocks[0][0:2] != ("locals", [])
        or set(blocks[0][2]) != {"value"}
    ):
        raise ValueError("jsonencode expression is not a single value")
    return resolve_tree_locals(blocks[0][2]["value"], project, resource)


def _parse_json_string(text: str, max_bytes: int) -> tuple[Any | None, str | None]:
    if len(text.encode("utf-8")) > max_bytes:
        return None, "JSON byte budget exhausted"
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_strict_json_object,
            parse_constant=_invalid_json_constant,
        )
    except (ValueError, TypeError, RecursionError):
        return None, "Malformed JSON literal"
    return parsed, None


def resolve_json_value(
    project: Project,
    resource: Resource | DataSource,
    raw: Any,
    *,
    max_bytes: int = MAX_POLICY_BYTES,
) -> tuple[Any | None, str | None]:
    """Resolve a JSON string, jsonencode expression, or local-backed structure."""
    if raw is None:
        return None, "Value is omitted"
    looked_up = project.lookup_local_raw(raw, resource)
    if is_unknown(looked_up):
        return None, f"Unresolved value ({looked_up.reason})"
    if isinstance(looked_up, str):
        return _parse_json_string(looked_up, max_bytes)
    if isinstance(looked_up, Expression):
        try:
            return (
                _parse_jsonencode(
                    looked_up.text, project, resource, max_bytes=max_bytes
                ),
                None,
            )
        except (ValueError, TypeError, RecursionError, ImportError) as exc:
            return None, str(exc)
    if isinstance(looked_up, (dict, list)):
        try:
            return resolve_tree_locals(looked_up, project, resource), None
        except ValueError as exc:
            return None, str(exc)
    return None, "Unsupported JSON value type"
