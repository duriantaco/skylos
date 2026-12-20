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


def _child_default_rhs(child):
    if child.type in {"assignment_pattern", "object_assignment_pattern"}:
        return child.child_by_field_name("right")
    if child.type == "pair_pattern":
        val = child.child_by_field_name("value")
        if val is not None and val.type == "assignment_pattern":
            return val.child_by_field_name("right")
    return None


def _is_empty_matching_container(pattern, unwrapped) -> bool:
    if pattern is None or unwrapped is None:
        return False
    matched = (pattern.type == "object_pattern" and unwrapped.type == "object") or (
        pattern.type == "array_pattern" and unwrapped.type == "array"
    )
    return matched and not any(c.type != "comment" for c in unwrapped.named_children)


def nested_defaults_for_empty_container(pattern, default_expr) -> list:
    """Return nested default RHS expressions executed when an empty literal default is used."""
    if not _is_empty_matching_container(pattern, _unwrap(default_expr)):
        return []
    return [rhs for child in pattern.named_children if (rhs := _child_default_rhs(child)) is not None]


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
