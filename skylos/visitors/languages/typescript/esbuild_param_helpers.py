"""Pure AST helpers for esbuild parameters, array destructuring pulls, and module loaders."""

from __future__ import annotations

from skylos.core.js_ast import (
    first_call_argument,
    is_type_only,
    iter_import_clause_bindings,
)

from .esbuild_scope_helpers import (
    _NODE_MODULE_SPECS,
    _str_val,
    _text,
)
from .esbuild_static import _unwrap

_DEFINED_PROP = object()
_MAX_PATTERN_STEPS = 256


def require_call_callee(source: bytes, node, specs: frozenset[str]):
    """Return the callee identifier of ``fn(<spec>)`` when ``<spec>`` is in ``specs``."""
    node = _unwrap(node)
    if node is None or node.type != "call_expression":
        return None
    fn = _unwrap(node.child_by_field_name("function"))
    if fn is None or fn.type != "identifier":
        return None
    first = first_call_argument(node.child_by_field_name("arguments"))
    if first is None or _str_val(source, first) not in specs:
        return None
    return fn


def _record_module_clause_bindings(
    source: bytes, clause, direct: set[str], namespaces: set[str]
) -> None:
    for binding in iter_import_clause_bindings(source, clause):
        if binding.type_only:
            continue
        if binding.kind in {"namespace", "default"}:
            namespaces.add(binding.local)
        elif binding.kind == "named" and binding.imported == "createRequire":
            direct.add(binding.local)


def module_create_require_imports(source: bytes, root_node) -> tuple[set[str], set[str]]:
    """Return ``(direct_createRequire, module_namespaces)`` imported from ``module`` / ``node:module``."""
    direct, namespaces = set(), set()
    for stmt in root_node.named_children:
        if stmt.type != "import_statement" or is_type_only(stmt):
            continue
        if _str_val(source, stmt.child_by_field_name("source")) not in _NODE_MODULE_SPECS:
            continue
        for clause in stmt.named_children:
            if clause.type == "import_clause":
                _record_module_clause_bindings(source, clause, direct, namespaces)
    return direct, namespaces


def array_pattern_pulls(pattern) -> int | None:
    """Count required iterator pulls for an ``array_pattern``; ``None`` means unbounded."""
    pulls = 0
    expecting_elem = True
    for child in pattern.children:
        if child.type in {"[", "]", "comment"}:
            continue
        if child.type == ",":
            if expecting_elem:
                pulls += 1
            else:
                expecting_elem = True
            continue
        if child.type == "rest_pattern":
            return None
        pulls += 1
        expecting_elem = False
    return pulls


def _extract_param_parts(source: bytes, param):
    if param.type in {"required_parameter", "optional_parameter"}:
        pat, default = param.child_by_field_name("pattern"), param.child_by_field_name("value")
    elif param.type == "assignment_pattern":
        pat, default = param.child_by_field_name("left"), param.child_by_field_name("right")
    else:
        pat, default = param, None
    if pat is not None and pat.type == "rest_pattern":
        return None, pat, None, True
    if pat is not None and pat.type == "this":
        return "__ts_this__", pat, None, False
    name = _text(source, pat) if pat is not None and pat.type == "identifier" else None
    return name, pat, default, False


def function_params_info(source: bytes, fn_node) -> list[tuple[str | None, object | None, object | None]]:
    """Return ``(name, pattern, default_expr)`` for positional parameters of ``fn_node``."""
    single = fn_node.child_by_field_name("parameter")
    if single is not None:
        return [(_text(source, single) if single.type == "identifier" else None, single, None)]
    params = fn_node.child_by_field_name("parameters")
    if params is None:
        return []
    result: list[tuple[str | None, object | None, object | None]] = []
    for child in params.named_children:
        if child.type == "comment":
            continue
        name, pat, default, is_rest = _extract_param_parts(source, child)
        if is_rest:
            break
        if name == "__ts_this__" and not result:
            continue
        result.append((name, pat, default))
    return result


def _object_literal_key(source: bytes, key_node) -> str | None:
    if key_node is None:
        return None
    if key_node.type in {"property_identifier", "identifier"}:
        return _text(source, key_node)
    if key_node.type == "computed_property_name":
        inner = next((c for c in key_node.named_children if c.type != "comment"), None)
        return _str_val(source, inner, reject_escapes=True)
    return _str_val(source, key_node, reject_escapes=True)


def _record_obj_literal_child(source: bytes, child, props: dict[str, object]) -> bool:
    if child.type == "pair":
        key = _object_literal_key(source, child.child_by_field_name("key"))
        if key is None:
            props.clear()
            return True
        props[key] = child.child_by_field_name("value")
        return False
    if child.type == "shorthand_property_identifier":
        props[_text(source, child)] = child
        return False
    if child.type == "method_definition":
        key = _object_literal_key(source, child.child_by_field_name("name"))
        if key is None:
            props.clear()
            return True
        props[key] = _DEFINED_PROP
        return False
    if child.type == "spread_element":
        props.clear()
        return True
    return False


def _object_literal_props(source: bytes, obj_node) -> tuple[dict[str, object], bool]:
    props: dict[str, object] = {}
    has_unknown = False
    for child in obj_node.named_children:
        if child.type != "comment":
            has_unknown |= _record_obj_literal_child(source, child, props)
    return props, has_unknown


def _array_literal_elems(arr_node) -> tuple[dict[int, object], int | None]:
    elems: dict[int, object] = {}
    idx = 0
    expecting = True
    for child in arr_node.children:
        if child.type in {"[", "]", "comment"}:
            continue
        if child.type == ",":
            if expecting:
                idx += 1
            else:
                expecting = True
            continue
        if child.type == "spread_element":
            return elems, idx
        elems[idx] = child
        idx += 1
        expecting = False
    return elems, None


def _object_pattern_entry(source: bytes, child):
    if child.type == "object_assignment_pattern":
        left = child.child_by_field_name("left")
        key = _text(source, left) if left and left.type in {"shorthand_property_identifier_pattern", "identifier"} else None
        return key, left, child.child_by_field_name("right")
    if child.type == "pair_pattern":
        key = _object_literal_key(source, child.child_by_field_name("key"))
        val = child.child_by_field_name("value")
        if val is not None and val.type == "assignment_pattern":
            return key, val.child_by_field_name("left"), val.child_by_field_name("right")
        return key, val, None
    if child.type == "shorthand_property_identifier_pattern":
        return _text(source, child), child, None
    return None


def _array_pattern_entries(pattern) -> list[tuple[int, object, object | None]]:
    entries: list[tuple[int, object, object | None]] = []
    idx = 0
    expecting = True
    for child in pattern.children:
        if child.type in {"[", "]", "comment"}:
            continue
        if child.type == ",":
            if expecting:
                idx += 1
            else:
                expecting = True
            continue
        if child.type == "rest_pattern":
            break
        if child.type == "assignment_pattern":
            entries.append((idx, child.child_by_field_name("left"), child.child_by_field_name("right")))
        else:
            entries.append((idx, child, None))
        idx += 1
        expecting = False
    return entries


def _bind_or_descend(
    source: bytes, sub_pat, val_expr, pairs: list, work: list, depth: int
) -> None:
    if sub_pat is None or val_expr is None:
        return
    if sub_pat.type in {"identifier", "shorthand_property_identifier_pattern"}:
        pairs.append((_text(source, sub_pat), val_expr))
    elif sub_pat.type in {"object_pattern", "array_pattern"} and depth < 16:
        work.append((sub_pat, val_expr, depth + 1))


def _apply_pattern_slot(
    source: bytes, sub_pat, supplied, default_rhs, *, is_known: bool, has_unknown: bool,
    is_unshadowed, defaults: list, pairs: list, work: list, depth: int,
) -> None:
    if is_known and supplied is not None:
        if supplied is _DEFINED_PROP:
            return
        if not is_undefined_arg(source, supplied, is_unshadowed):
            _bind_or_descend(source, sub_pat, supplied, pairs, work, depth)
            return
    if default_rhs is not None:
        defaults.append(default_rhs)
        _bind_or_descend(source, sub_pat, default_rhs, pairs, work, depth)
    elif has_unknown and sub_pat is not None and sub_pat.type in {"object_pattern", "array_pattern"} and depth < 16:
        work.append((sub_pat, None, depth + 1))


def _match_object_pattern(
    source: bytes, pattern, unwrapped, is_unshadowed, defaults: list, pairs: list, work: list, depth: int
) -> None:
    is_known = unwrapped is not None and unwrapped.type == "object"
    props, has_unknown = _object_literal_props(source, unwrapped) if is_known else ({}, True)
    for child in pattern.named_children:
        entry = _object_pattern_entry(source, child)
        if entry is None:
            continue
        key, sub_pat, default_rhs = entry
        supplied = props.get(key) if is_known and key is not None else None
        _apply_pattern_slot(
            source, sub_pat, supplied, default_rhs, is_known=is_known and key is not None,
            has_unknown=has_unknown or key is None, is_unshadowed=is_unshadowed,
            defaults=defaults, pairs=pairs, work=work, depth=depth,
        )


def _match_array_pattern(
    source: bytes, pattern, unwrapped, is_unshadowed, defaults: list, pairs: list, work: list, depth: int
) -> None:
    is_known = unwrapped is not None and unwrapped.type == "array"
    elems, spread_at = _array_literal_elems(unwrapped) if is_known else ({}, 0)
    for idx, sub_pat, default_rhs in _array_pattern_entries(pattern):
        in_spread = not is_known or (spread_at is not None and idx >= spread_at)
        supplied = None if in_spread else elems.get(idx)
        _apply_pattern_slot(
            source, sub_pat, supplied, default_rhs, is_known=not in_spread,
            has_unknown=in_spread, is_unshadowed=is_unshadowed,
            defaults=defaults, pairs=pairs, work=work, depth=depth,
        )


def matched_pattern_defaults(
    source: bytes, pattern, value_expr, is_unshadowed
) -> tuple[list, list[tuple[str, object]]]:
    """Return ``(default_exprs, bound_pairs)`` triggered by destructuring ``value_expr``."""
    defaults: list = []
    pairs: list[tuple[str, object]] = []
    work: list[tuple[object, object | None, int]] = [(pattern, value_expr, 0)]
    steps = 0
    while work and steps < _MAX_PATTERN_STEPS:
        pat, val_expr, depth = work.pop()
        steps += 1
        unwrapped = _unwrap(val_expr) if val_expr is not None else None
        if pat.type == "object_pattern":
            _match_object_pattern(source, pat, unwrapped, is_unshadowed, defaults, pairs, work, depth)
        elif pat.type == "array_pattern":
            _match_array_pattern(source, pat, unwrapped, is_unshadowed, defaults, pairs, work, depth)
    return defaults, pairs


def nested_defaults_for_empty_container(pattern, default_expr) -> list:
    """Return nested default RHS expressions executed when an empty literal default is used."""
    unwrapped = _unwrap(default_expr)
    if pattern is None or unwrapped is None:
        return []
    matched = (pattern.type == "object_pattern" and unwrapped.type == "object") or (
        pattern.type == "array_pattern" and unwrapped.type == "array"
    )
    if not matched or any(c.type != "comment" for c in unwrapped.named_children):
        return []
    return matched_pattern_defaults(b"", pattern, default_expr, lambda *_a: False)[0]


def array_literal_min_yields(arr_node) -> int:
    """Return the definite minimum number of values yielded by ``yield* [...]``."""
    count = 0
    expecting = True
    for child in arr_node.children:
        if child.type in {"[", "]", "comment"}:
            continue
        if child.type == ",":
            if expecting:
                count += 1
            else:
                expecting = True
            continue
        if child.type == "spread_element":
            expecting = False
            continue
        count += 1
        expecting = False
    return count


def is_undefined_arg(source: bytes, arg, is_unshadowed) -> bool:
    """Return True when ``arg`` statically evaluates to ``undefined``."""
    expr = _unwrap(arg)
    if expr is None:
        return False
    if expr.type == "undefined":
        return True
    if expr.type == "identifier":
        return _text(source, expr) == "undefined" and is_unshadowed(expr, "undefined")
    if expr.type == "unary_expression":
        op = expr.child_by_field_name("operator")
        return op is not None and _text(source, op) == "void"
    return False
