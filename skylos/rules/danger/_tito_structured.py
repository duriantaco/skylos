"""Structured-return and explicit-sanitizer summary helpers for Python TITO."""

from __future__ import annotations

import ast

from skylos.rules.danger._cross_file_target import dotted_name
from skylos.rules.danger._tito_guards import (
    PATH_SANITIZERS,
    SQL_IDENT_SANITIZERS,
    URL_QUOTE_SANITIZERS,
    XSS_SANITIZERS,
    _guarded_var_and_bits,
    _is_exiting_body,
)
from skylos.rules.danger.import_proof import project_provider_effects_are_stable

EXPLICIT_SAN_FUNCS = frozenset(
    {
        "int",
        "float",
        "decimal.Decimal",
        "Decimal",
        "uuid.UUID",
        "UUID",
        "abs",
        "round",
        "shlex.quote",
        "re.fullmatch",
        "re.match",
        "re.search",
        "re.sub",
        "regex.sub",
        *PATH_SANITIZERS,
        *URL_QUOTE_SANITIZERS,
        *XSS_SANITIZERS,
        *SQL_IDENT_SANITIZERS,
    }
)


def _slot_param_deps(
    node: ast.AST, var_params: dict[str, set[int]], tainted_locals: set[str]
) -> set[int] | None:
    if isinstance(node, ast.Constant):
        return set()
    if isinstance(node, ast.Name):
        if node.id in tainted_locals or node.id not in var_params:
            return None
        return set(var_params[node.id])
    if isinstance(node, ast.JoinedStr):
        out: set[int] = set()
        for v in node.values:
            if isinstance(v, ast.FormattedValue):
                deps = _slot_param_deps(v.value, var_params, tainted_locals)
                if deps is None:
                    return None
                out |= deps
        return out
    if isinstance(node, ast.BinOp):
        ld = _slot_param_deps(node.left, var_params, tainted_locals)
        rd = _slot_param_deps(node.right, var_params, tainted_locals)
        return (ld | rd) if (ld is not None and rd is not None) else None
    return None


def _invalidate_local_slot(
    nm: str,
    var_params: dict[str, set[int]],
    mutated_or_unknown: set[str],
    local_exprs: dict[str, ast.AST],
) -> None:
    var_params.pop(nm, None)
    mutated_or_unknown.add(nm)
    local_exprs.pop(nm, None)


def _temporary_path_unpack(stmt, summary, project_root):
    if project_root is None:
        return None
    match stmt:
        case ast.Assign(
            targets=[ast.Tuple(elts=[ast.Name(), ast.Name(id=path_name)])],
            value=ast.Call() as call,
        ):
            pass
        case _:
            return None
    if not summary.provider(call.func, candidates={"tempfile.mkstemp"}):
        return None
    bindings = summary.bindings.locals_for(summary.func)
    if bindings.get(path_name) != [None]:
        return None

    # The returned path can depend on suffix, prefix or directory arguments.
    if any(keyword.arg is None for keyword in call.keywords):
        return None
    dependencies: set[int] = set()
    for arg in [*call.args, *(keyword.value for keyword in call.keywords)]:
        if isinstance(arg, ast.Constant):
            continue
        if not isinstance(arg, ast.Name) or arg.id not in summary.params:
            return None
        if bindings.get(arg.id) != [None]:
            return None
        dependencies.add(summary.params.index(arg.id))
    if not project_provider_effects_are_stable(
        "tempfile.tempdir", summary.tree, summary.path, project_root
    ):
        return None
    return path_name, dependencies


def _step_structured_body(
    summary,
    var_params: dict[str, set[int]],
    mutated_or_unknown: set[str],
    local_exprs: dict[str, ast.AST],
    project_root,
) -> None:
    for node in summary.func.body:
        temp_path = _temporary_path_unpack(node, summary, project_root)
        lhs_val: tuple[str, ast.AST] | None = None
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
        ):
            lhs_val = (node.targets[0].id, node.value)
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.value is not None
        ):
            lhs_val = (node.target.id, node.value)
        if lhs_val is not None:
            lhs, val = lhs_val
            local_exprs[lhs] = val
            deps = _slot_param_deps(val, var_params, mutated_or_unknown)
            if deps is not None:
                var_params[lhs] = deps
                mutated_or_unknown.discard(lhs)
            else:
                var_params.pop(lhs, None)
                mutated_or_unknown.add(lhs)
            continue
        for sub in ast.walk(node):
            if isinstance(sub, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                tgts = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
                for tgt in tgts:
                    for nm in (n.id for n in ast.walk(tgt) if isinstance(n, ast.Name)):
                        _invalidate_local_slot(
                            nm, var_params, mutated_or_unknown, local_exprs
                        )
            elif (
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Attribute)
                and isinstance(sub.func.value, ast.Name)
            ):
                if sub.func.attr in {
                    "update",
                    "setdefault",
                    "append",
                    "extend",
                    "insert",
                    "pop",
                }:
                    _invalidate_local_slot(
                        sub.func.value.id, var_params, mutated_or_unknown, local_exprs
                    )
        if temp_path is not None:
            name, deps = temp_path
            var_params[name] = deps
            mutated_or_unknown.discard(name)


def collect_structured_returns(summary, *, project_root=None) -> None:
    rets = [
        n
        for n in ast.walk(summary.func)
        if isinstance(n, ast.Return) and n.value is not None
    ]
    if len(rets) != 1:
        return
    val = rets[0].value
    var_params: dict[str, set[int]] = {p: {i} for i, p in enumerate(summary.params)}
    mutated_or_unknown: set[str] = set()
    local_exprs: dict[str, ast.AST] = {}
    _step_structured_body(
        summary, var_params, mutated_or_unknown, local_exprs, project_root
    )
    if isinstance(val, ast.Name):
        if val.id in mutated_or_unknown or val.id not in local_exprs:
            return
        val = local_exprs[val.id]
    if isinstance(val, ast.Tuple):
        summary.ret_tuple_params = {
            idx: deps
            for idx, elt in enumerate(val.elts)
            if (deps := _slot_param_deps(elt, var_params, mutated_or_unknown))
            is not None
        }
    elif isinstance(val, ast.Dict):
        summary.ret_dict_params = {
            k.value: deps
            for k, v in zip(val.keys, val.values)
            if isinstance(k, ast.Constant)
            and isinstance(k.value, str)
            and v is not None
            and (deps := _slot_param_deps(v, var_params, mutated_or_unknown))
            is not None
        }
    elif isinstance(val, ast.Call) and val.keywords:
        leaf = (dotted_name(val.func) or "").rsplit(".", 1)[-1]
        if leaf and (leaf[0].isupper() or leaf == "SimpleNamespace"):
            summary.ret_attr_params = {
                kw.arg: deps
                for kw in val.keywords
                if kw.arg
                and (deps := _slot_param_deps(kw.value, var_params, mutated_or_unknown))
                is not None
            }


def _node_is_explicit_sanitizer(
    index, node: ast.AST, summary, lc: dict[str, tuple[str, str]]
) -> bool:
    if isinstance(node, ast.Assert):
        return (
            _guarded_var_and_bits(
                node.test,
                summary.module_consts,
                negated=False,
                compiled_regexes=summary.compiled_regexes,
                resolve=summary.provider,
            )
            is not None
        )
    if isinstance(node, ast.If):
        if _is_exiting_body(node.body, summary.provider) and not node.orelse:
            return (
                _guarded_var_and_bits(
                    node.test,
                    summary.module_consts,
                    negated=True,
                    compiled_regexes=summary.compiled_regexes,
                    resolve=summary.provider,
                )
                is not None
            )
        return any(isinstance(n, ast.Return) for n in ast.walk(node)) and (
            _guarded_var_and_bits(
                node.test,
                summary.module_consts,
                negated=False,
                compiled_regexes=summary.compiled_regexes,
                resolve=summary.provider,
            )
            is not None
        )
    if isinstance(node, ast.Call):
        if summary.provider(node.func, candidates=EXPLICIT_SAN_FUNCS):
            return True
        callee = index.resolve_call(summary, node, lc)
        return callee is not None and bool(
            callee.ret_proven_cleared or callee.param_sanitizes
        )
    return (
        isinstance(node, ast.Subscript)
        and isinstance(node.value, ast.Name)
        and node.value.id in summary.module_consts
    )


def body_has_explicit_sanitizer(
    index, summary, local_classes: dict[str, tuple[str, str]]
) -> bool:
    rets = [
        n
        for n in ast.walk(summary.func)
        if isinstance(n, ast.Return) and n.value is not None
    ]
    if rets and all(isinstance(r.value, ast.Constant) for r in rets):
        return True
    return any(
        _node_is_explicit_sanitizer(index, n, summary, local_classes)
        for n in ast.walk(summary.func)
    )
