"""Closed-world recursive param-selective helper refutation for Python."""

from __future__ import annotations

import ast
from pathlib import Path

from skylos.rules.danger._path_refute_py_sinks import match_pattern_is_const
from skylos.rules.danger.tito_summaries import ProjectTITOIndex
from skylos.rules.danger._tito_guards import (
    TAINT_ALL,
    TAINT_CMD,
    TAINT_PATH,
    TAINT_SQL,
    TAINT_SSRF,
)
from skylos.rules.danger.untrusted_sources import UntrustedSourceIndex

_RULE_FOR_BIT = {
    TAINT_SQL: "SKY-D211",
    TAINT_CMD: "SKY-D212",
    TAINT_PATH: "SKY-D215",
    TAINT_SSRF: "SKY-D216",
}
_ROUTE_DEC_HINTS = (
    "route",
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "api_route",
    "endpoint",
)


def _tree_escapes_helper(tree: ast.Module, names: set[str]) -> bool:
    call_funcs = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Name)
            and node.id in names
            and isinstance(node.ctx, ast.Load)
            and id(node) not in call_funcs
        ):
            return True
        if (
            isinstance(node, ast.Attribute)
            and node.attr in names
            and isinstance(node.ctx, ast.Load)
            and id(node) not in call_funcs
        ):
            return True
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
        ):
            if len(node.args) >= 2:
                if (
                    not isinstance(node.args[1], ast.Constant)
                    or node.args[1].value in names
                ):
                    return True
    return False


def _tree_may_reference_helper(path: Path, tree: ast.Module, helper) -> bool:
    if path == helper.path:
        return True
    hname = helper.func.name
    hstem = helper.path.stem
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if any(
                a.name in {hname, hstem, "*"} for a in node.names
            ) or hstem in mod.split("."):
                return True
        elif isinstance(node, ast.Import):
            if any(hstem in a.name.split(".") for a in node.names):
                return True
    return False


def _helper_escapes_as_value(helper, tito_index: ProjectTITOIndex) -> bool:
    symbol = (tito_index.file_to_mod[helper.path], helper.func.name)
    if any(
        tito_index._follow_reexport(*binding) == symbol
        for binding in tito_index.reexports
    ):
        return True
    for path, tree in tito_index.parsed_trees.items():
        mod = tito_index.file_to_mod[path]
        imports = tito_index.binding_index[path].module_imports
        aliases = set()
        for name in imports:
            target = tito_index._resolve_name_call(
                mod, path.name == "__init__.py", imports, name
            )
            if target is not None and target.key == helper.key:
                aliases.add(name)
        if aliases or _tree_may_reference_helper(path, tree, helper):
            if _tree_escapes_helper(tree, aliases | {helper.func.name}):
                return True
    return False


def _call_leaf_name(call: ast.Call) -> str:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return ""


def _call_has_star_unpack(call: ast.Call) -> bool:
    return any(isinstance(a, ast.Starred) for a in call.args) or any(
        kw.arg is None for kw in call.keywords
    )


def _apply_branch_guard(st: ast.If, *, is_else: bool, cctx) -> None:
    g = cctx.guard(st.test, negated=is_else)
    if g is not None:
        cctx.safe_vars[g[0]] = cctx.safe_vars.get(g[0], 0) | g[1]


def _walk_caller_to_line(
    stmts: list[ast.stmt], call_line: int, cctx, step_stmt_fn
) -> bool:
    for st in stmts:
        if st.lineno >= call_line:
            return st.lineno == call_line
        end_ln = getattr(st, "end_lineno", st.lineno) or st.lineno
        if end_ln < call_line:
            step_stmt_fn(st, cctx)
            continue
        if isinstance(st, ast.If):
            for blk, is_else in ((st.body, False), (st.orelse, True)):
                if any(
                    s.lineno
                    <= call_line
                    <= (getattr(s, "end_lineno", s.lineno) or s.lineno)
                    for s in blk
                ):
                    _apply_branch_guard(st, is_else=is_else, cctx=cctx)
                    return _walk_caller_to_line(blk, call_line, cctx, step_stmt_fn)
            return True
        if isinstance(st, ast.Match):
            for case in st.cases:
                if any(
                    s.lineno
                    <= call_line
                    <= (getattr(s, "end_lineno", s.lineno) or s.lineno)
                    for s in case.body
                ):
                    if (
                        case.guard is None
                        and isinstance(st.subject, ast.Name)
                        and match_pattern_is_const(case.pattern)
                    ):
                        cctx.safe_vars[st.subject.id] = TAINT_ALL
                    return _walk_caller_to_line(
                        case.body, call_line, cctx, step_stmt_fn
                    )
            return True
        if isinstance(
            st, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)
        ):
            return False
        return True
    return False


def _caller_ctx_at_line(
    caller,
    call_line: int,
    tito_index: ProjectTITOIndex,
    lc: dict,
    ctx_cls: type,
    step_stmt_fn,
):
    cctx = ctx_cls(
        tito_index,
        caller,
        lc,
        dict(caller.module_consts),
        dict(caller.compiled_regexes),
        consts=caller.bindings.stable_module_scalars(caller.func),
        function=caller.func,
        providers=caller.bindings,
        local_modules=tito_index.local_modules,
    )
    if step_stmt_fn is not None and _walk_caller_to_line(
        caller.func.body, call_line, cctx, step_stmt_fn
    ):
        return cctx
    return None


def _bound_only_as_parameter(caller, name: str) -> bool:
    if name not in caller.params:
        return False
    if len(caller.bindings.locals_for(caller.func).get(name, ())) != 1:
        return False
    return not any(
        isinstance(node, ast.Nonlocal) and name in node.names
        for node in ast.walk(caller.func)
    )


def _arg_safe_or_recursive(
    arg: ast.AST | None,
    caller,
    caller_ctx,
    req_bit: int,
    recursion: tuple[frozenset[str], int, object],
) -> bool:
    next_visited, depth, expr_cleared_fn, step_stmt_fn = recursion
    if arg is None:
        return False
    if req_bit == TAINT_CMD:
        return isinstance(arg, ast.Constant) or (
            isinstance(arg, ast.Name) and arg.id in caller_ctx.consts
        )
    if (expr_cleared_fn(arg, caller_ctx) & req_bit) == req_bit:
        return True
    if caller is None or caller_ctx.tito_index is None:
        return False
    names = {
        n.id
        for n in ast.walk(arg)
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
    }
    non_const = {
        n
        for n in names
        if n not in caller_ctx.consts
        and n not in caller_ctx.mod_consts
        and (caller_ctx.safe_vars.get(n, 0) & req_bit) != req_bit
    }
    if (
        not isinstance(arg, ast.Name)
        or not non_const
        or not all(_bound_only_as_parameter(caller, n) for n in non_const)
    ):
        return False
    pidxs = sorted({caller.params.index(n) for n in non_const})
    return param_is_always_safe(
        caller,
        pidxs,
        req_bit,
        caller_ctx.tito_index,
        (next_visited, depth + 1, expr_cleared_fn, type(caller_ctx), step_stmt_fn),
    )


def _call_is_in_function_body(caller, node):
    parent = caller.bindings.tables.parents.get(node)
    while parent is not None and parent is not caller.func:
        if isinstance(
            parent,
            (
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.ClassDef,
                ast.Lambda,
                ast.ListComp,
                ast.SetComp,
                ast.DictComp,
                ast.GeneratorExp,
            ),
        ):
            return False
        parent = caller.bindings.tables.parents.get(parent)
    return parent is caller.func


def _check_func_callsites(
    helper,
    param_indices: list[int],
    req_bit: int,
    tito_index: ProjectTITOIndex,
    state: tuple[frozenset[str], int, object, type, object],
) -> tuple[bool, int]:
    next_visited, depth, expr_cleared_fn, ctx_cls, step_stmt_fn = state
    count = 0
    hname = helper.func.name
    for caller in tito_index.summaries.values():
        lc = tito_index.collect_local_classes(caller)
        for node in (n for n in ast.walk(caller.func) if isinstance(n, ast.Call)):
            resolved = tito_index.resolve_call(caller, node, lc)
            if resolved is None:
                if _call_leaf_name(node) == hname:
                    if helper.class_name is not None and isinstance(
                        node.func, ast.Attribute
                    ):
                        return False, count
                    if helper.class_name is None:
                        return False, count
                continue
            if resolved.key != helper.key:
                continue
            if _call_has_star_unpack(node) or not _call_is_in_function_body(
                caller, node
            ):
                return False, count
            count += 1
            cctx = _caller_ctx_at_line(
                caller, node.lineno, tito_index, lc, ctx_cls, step_stmt_fn
            )
            if cctx is None:
                return False, count
            for pidx in param_indices:
                arg = tito_index._arg_for_param(node, helper, pidx)
                if arg is not None and tito_index.checked_arguments(caller).proves(
                    _RULE_FOR_BIT.get(req_bit), caller.func, node, arg
                ):
                    continue
                if not _arg_safe_or_recursive(
                    arg,
                    caller,
                    cctx,
                    req_bit,
                    (next_visited, depth, expr_cleared_fn, step_stmt_fn),
                ):
                    return False, count
    return True, count


def _check_top_level_callsites(
    helper,
    param_indices: list[int],
    req_bit: int,
    tito_index: ProjectTITOIndex,
    helpers: tuple[object, type],
) -> tuple[bool, int]:
    expr_cleared_fn, ctx_cls = helpers
    count = 0
    hname = helper.func.name
    for mod_path, tree in tito_index.parsed_trees.items():
        bindings = tito_index.binding_index[mod_path]
        imports = bindings.module_imports
        top_stmts = [
            s
            for s in tree.body
            if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        ]
        cctx = ctx_cls(
            tito_index,
            None,
            {},
            {},
            {},
            providers=bindings,
            local_modules=tito_index.local_modules,
        )
        for node in (
            n for stmt in top_stmts for n in ast.walk(stmt) if isinstance(n, ast.Call)
        ):
            resolved = tito_index.resolve_call_in_module(
                mod_path, imports, None, node, {}
            )
            if resolved is None:
                if _call_leaf_name(node) == hname:
                    if helper.class_name is not None and isinstance(
                        node.func, ast.Attribute
                    ):
                        return False, count
                    if helper.class_name is None:
                        return False, count
                continue
            if resolved.key != helper.key:
                continue
            if _call_has_star_unpack(node):
                return False, count
            count += 1
            args = [
                tito_index._arg_for_param(node, helper, pidx) for pidx in param_indices
            ]
            if any(
                a is None or (expr_cleared_fn(a, cctx) & req_bit) != req_bit
                for a in args
            ):
                return False, count
    return True, count


def param_is_always_safe(
    helper,
    param_indices: list[int],
    req_bit: int,
    tito_index: ProjectTITOIndex,
    state: tuple[frozenset[str], int, object, type, object],
) -> bool:
    visited, depth, expr_cleared_fn, ctx_cls, step_stmt_fn = state
    if (
        not tito_index.complete_scope
        or depth > 5
        or helper.key in visited
        or helper.func.name in {"main", "__init__"}
    ):
        return False
    if any(
        any(h in ast.unparse(d).lower() for h in _ROUTE_DEC_HINTS)
        for d in helper.func.decorator_list
    ):
        return False
    if _helper_escapes_as_value(helper, tito_index):
        return False
    ok_fn, n_fn = _check_func_callsites(
        helper,
        param_indices,
        req_bit,
        tito_index,
        (visited | {helper.key}, depth, expr_cleared_fn, ctx_cls, step_stmt_fn),
    )
    if not ok_fn:
        return False
    ok_top, n_top = _check_top_level_callsites(
        helper, param_indices, req_bit, tito_index, (expr_cleared_fn, ctx_cls)
    )
    return ok_top and (n_fn + n_top) > 0


def _helper_has_internal_source(helper, tito_index: ProjectTITOIndex) -> bool:
    fn_src = UntrustedSourceIndex(helper.tree).for_function(helper.func)
    used_names = {n.id for n in ast.walk(helper.func) if isinstance(n, ast.Name)}
    if fn_src.origins or any(rn in used_names for rn in fn_src.request_names):
        return True
    lc = tito_index.collect_local_classes(helper)
    for node in ast.walk(helper.func):
        if isinstance(node, ast.Call):
            callee = tito_index.resolve_call(helper, node, lc)
            if callee is not None and callee.ret_from_source != 0:
                return True
    return False


def _pure_argument(arg):
    if isinstance(arg, (ast.Constant, ast.Name)):
        return True
    if isinstance(arg, ast.JoinedStr):
        return all(_pure_argument(part) for part in arg.values)
    if isinstance(arg, ast.FormattedValue):
        return (
            arg.format_spec is None
            and arg.conversion == -1
            and _pure_argument(arg.value)
        )
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
        return _pure_argument(arg.left) and _pure_argument(arg.right)
    return False


def _backtrack_helper_sink_params(helper, line: int, arg: ast.AST) -> list[int]:
    if not _pure_argument(arg):
        return []
    local_deps: dict[str, set[str]] = {}
    mutated: set[str] = set()
    for st in helper.func.body:
        if st.lineno >= line:
            break
        if (
            isinstance(st, ast.Assign)
            and len(st.targets) == 1
            and isinstance(st.targets[0], ast.Name)
        ):
            lhs = st.targets[0].id
            if not _pure_argument(st.value):
                mutated.add(lhs)
                local_deps.pop(lhs, None)
                continue
            if lhs in mutated:
                continue
            rhs_names = {
                n.id
                for n in ast.walk(st.value)
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
            }
            expanded: set[str] = set()
            for rn in rhs_names:
                expanded.update(local_deps.get(rn, {rn}))
            local_deps[lhs] = expanded
        else:
            for sub in ast.walk(st):
                if isinstance(sub, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                    tgts = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
                    for tgt in tgts:
                        for nm in (
                            n.id for n in ast.walk(tgt) if isinstance(n, ast.Name)
                        ):
                            mutated.add(nm)
                            local_deps.pop(nm, None)
    mod_consts = set(helper.module_consts) | set(
        helper.bindings.stable_module_scalars(helper.func)
    )
    raw_vars = {
        s.id
        for s in ast.walk(arg)
        if isinstance(s, ast.Name) and isinstance(s.ctx, ast.Load)
    }
    resolved: set[str] = set()
    for v in raw_vars:
        if v in mutated:
            return []
        resolved.update(local_deps.get(v, {v}))
    non_const = {
        v
        for v in resolved
        if v not in mod_consts
        and v not in {"os", "path", "posixpath", "ntpath", "Path", "str", "repr", "re"}
    }
    if not non_const or not all(v in helper.params for v in non_const):
        return []
    return sorted({helper.params.index(v) for v in non_const})


def _helper_has_closed_callers(helper, index):
    if helper.class_name is not None or helper.func.decorator_list:
        return False
    if helper.func.name.startswith("_"):
        return True
    if helper.path.parent != index.root:
        return False
    return not any(
        (index.root / name).exists()
        for name in ("pyproject.toml", "setup.py", "setup.cfg", "__init__.py")
    )


def param_selective_helper_refutes(
    helper,
    line: int,
    rule_id: str,
    req_bit: int,
    tito_index: ProjectTITOIndex,
    *,
    finding_col,
    sink_arg_fn,
    expr_cleared_fn,
    ctx_cls: type,
    step_stmt_fn=None,
) -> str | None:
    if not _helper_has_closed_callers(
        helper, tito_index
    ) or _helper_has_internal_source(helper, tito_index):
        return None
    pidxs = sorted(
        {
            sk.param_idx
            for sk in helper.param_sinks
            if sk.required_bit == req_bit
            and Path(sk.sink_file) == helper.path
            and sk.sink_line == line
            and (finding_col is None or finding_col == sk.sink_col)
        }
    )
    if not pidxs:
        stmt = next(
            (
                n
                for n in ast.walk(helper.func)
                if isinstance(n, ast.stmt) and n.lineno == line
            ),
            None,
        )
        if stmt is not None:
            lc = tito_index.collect_local_classes(helper)
            for cnode in (n for n in ast.walk(stmt) if isinstance(n, ast.Call)):
                callee = tito_index.resolve_call(helper, cnode, lc)
                if callee is not None and any(
                    sk.required_bit == req_bit for sk in callee.param_sinks
                ):
                    return None
        arg = (
            sink_arg_fn(stmt, rule_id, line=line, col=finding_col)
            if stmt is not None
            else None
        )
        if arg is None:
            return None
        pidxs = _backtrack_helper_sink_params(helper, line, arg)
        if not pidxs:
            return None
    is_safe = param_is_always_safe(
        helper,
        pidxs,
        req_bit,
        tito_index,
        (frozenset(), 0, expr_cleared_fn, ctx_cls, step_stmt_fn),
    )
    return "param_selective_constant_helper_arg" if is_safe else None
