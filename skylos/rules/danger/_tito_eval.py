"""Body walker and statement interpreter for Python TITO summaries."""

from __future__ import annotations

import ast

from skylos.rules.danger._cross_file_target import dotted_name
from skylos.rules.danger._tito_expr import (
    ProbeState,
    SinkSummary,
    check_calls_in_node,
    eval_expr,
    merge_items,
)
from skylos.rules.danger._path_refute_py_sinks import all_mutated_in_subtree
from skylos.rules.danger._tito_guards import (
    SIDE_EFFECT_VALIDATORS,
    _extract_compiled_regex,
    _extract_const_set,
    _is_exiting_body,
    _regex_call_guard,
)

_MUTATE_CONTAINER_ATTRS = frozenset({"append", "extend", "insert", "add", "update"})

__all__ = ["ProbeState", "SinkSummary", "eval_expr", "run_body_probe"]


def _apply_side_effect_validator(
    call: ast.Call, cur_env: dict[str, int], state: ProbeState
) -> None:
    fn_n = state.caller.provider(call.func, candidates=SIDE_EFFECT_VALIDATORS)
    if (
        fn_n in SIDE_EFFECT_VALIDATORS
        and call.args
        and isinstance(call.args[0], ast.Name)
    ):
        v = call.args[0].id
        cur_env[v] = 0
        state.guarded_vars[v] = state.guarded_vars.get(v, 0) | ((1 << 7) - 1)
        return
    callee = state.index.resolve_call(state.caller, call, state.local_classes)
    if callee is None or not getattr(callee, "param_sanitizes", None):
        return
    for pidx, bits in callee.param_sanitizes.items():
        arg = state.index._arg_for_param(call, callee, pidx)
        if isinstance(arg, ast.Name):
            cur_env[arg.id] = cur_env.get(arg.id, 0) & ~bits
            state.guarded_vars[arg.id] = state.guarded_vars.get(arg.id, 0) | bits


def _handle_if_stmt(
    stmt: ast.If,
    cur_env: dict[str, int],
    cur_hops: dict[str, tuple[str, ...]],
    cur_matches: dict[str, tuple[str, int]],
    state: ProbeState,
) -> None:
    if _is_exiting_body(stmt.body) and not stmt.orelse:
        g = state.guard(stmt.test, negated=True, match_vars=cur_matches)
        if g is not None:
            cur_env[g[0]] = cur_env.get(g[0], 0) & ~g[1]
            state.guarded_vars[g[0]] = state.guarded_vars.get(g[0], 0) | g[1]
            return
    pos = state.guard(stmt.test, negated=False, match_vars=cur_matches)
    then_env, else_env = dict(cur_env), dict(cur_env)
    if pos is not None:
        then_env[pos[0]] = then_env.get(pos[0], 0) & ~pos[1]
    then_hops, else_hops = dict(cur_hops), dict(cur_hops)
    saved = (dict(state.local_consts), dict(state.local_regexes))
    _walk_stmts(stmt.body, then_env, then_hops, dict(cur_matches), state)
    state.local_consts, state.local_regexes = (dict(saved[0]), dict(saved[1]))
    _walk_stmts(stmt.orelse, else_env, else_hops, dict(cur_matches), state)
    state.local_consts, state.local_regexes = saved
    _invalidate_guard_bindings(all_mutated_in_subtree(stmt), cur_matches, state)
    for k in set(then_env) | set(else_env):
        cur_env[k] = then_env.get(k, 0) | else_env.get(k, 0)
    for k in set(then_hops) | set(else_hops):
        cur_hops[k] = then_hops.get(k) or else_hops.get(k, ())


def _slot_taint_from_callee(
    call: ast.Call,
    callee,
    pidxs: set[int],
    cur_env: dict[str, int],
    cur_hops: dict[str, tuple[str, ...]],
    state: ProbeState,
) -> tuple[int, tuple[str, ...]]:
    m, h = 0, ()
    for pidx in pidxs:
        rmask = callee.ret_from_param.get(pidx, 0)
        arg = state.index._arg_for_param(call, callee, pidx)
        if arg is not None and rmask:
            am, ah = eval_expr(arg, cur_env, cur_hops, state)
            if am & rmask:
                m |= am & rmask
                h = h or ah
    return m, ((*h, callee.display) if m else ())


def _collect_call_structured_slots(
    lhs: str,
    val: ast.Call,
    cur_env: dict[str, int],
    cur_hops: dict[str, tuple[str, ...]],
    state: ProbeState,
) -> tuple[dict[str, int], dict[str, tuple[str, ...]]]:
    new_env: dict[str, int] = {}
    new_hops: dict[str, tuple[str, ...]] = {}
    fn = dotted_name(val.func) or ""
    callee = state.index.resolve_call(state.caller, val, state.local_classes)
    leaf = fn.rsplit(".", 1)[-1]
    if callee is None and leaf and (leaf[0].isupper() or leaf == "SimpleNamespace"):
        for kw in val.keywords:
            if kw.arg:
                new_env[f"{lhs}.{kw.arg}"], new_hops[f"{lhs}.{kw.arg}"] = eval_expr(
                    kw.value, cur_env, cur_hops, state
                )
    if callee is not None and callee.ret_from_source == 0:
        for dkey, pidxs in getattr(callee, "ret_dict_params", {}).items():
            new_env[f"{lhs}[{dkey!r}]"], new_hops[f"{lhs}[{dkey!r}]"] = (
                _slot_taint_from_callee(val, callee, pidxs, cur_env, cur_hops, state)
            )
        for akey, pidxs in getattr(callee, "ret_attr_params", {}).items():
            new_env[f"{lhs}.{akey}"], new_hops[f"{lhs}.{akey}"] = (
                _slot_taint_from_callee(val, callee, pidxs, cur_env, cur_hops, state)
            )
    return new_env, new_hops


def _record_structured_lhs(
    lhs: str,
    val: ast.AST,
    cur_env: dict[str, int],
    cur_hops: dict[str, tuple[str, ...]],
    state: ProbeState,
) -> None:
    new_env: dict[str, int] = {}
    new_hops: dict[str, tuple[str, ...]] = {}
    if isinstance(val, ast.Dict):
        for k, v in zip(val.keys, val.values):
            if (
                isinstance(k, ast.Constant)
                and isinstance(k.value, str)
                and v is not None
            ):
                new_env[f"{lhs}[{k.value!r}]"], new_hops[f"{lhs}[{k.value!r}]"] = (
                    eval_expr(v, cur_env, cur_hops, state)
                )
    elif isinstance(val, (ast.List, ast.Tuple)):
        for idx, elt in enumerate(val.elts):
            new_env[f"{lhs}[{idx!r}]"], new_hops[f"{lhs}[{idx!r}]"] = eval_expr(
                elt, cur_env, cur_hops, state
            )
    elif isinstance(val, ast.Call):
        new_env, new_hops = _collect_call_structured_slots(
            lhs, val, cur_env, cur_hops, state
        )
    for skey in [k for k in cur_env if k.startswith((f"{lhs}.", f"{lhs}["))]:
        cur_env.pop(skey, None)
        cur_hops.pop(skey, None)
    cur_env.update(new_env)
    cur_hops.update(new_hops)


def _assign_tuple_target(
    tgt: ast.Tuple,
    value: ast.AST,
    val_mask: int,
    val_hops: tuple[str, ...],
    cur_env: dict[str, int],
    cur_hops: dict[str, tuple[str, ...]],
    state: ProbeState,
) -> None:
    if isinstance(value, ast.Tuple):
        for elt, velt in zip(tgt.elts, value.elts):
            if isinstance(elt, ast.Name):
                cur_env[elt.id], cur_hops[elt.id] = eval_expr(
                    velt, cur_env, cur_hops, state
                )
        return
    callee = (
        state.index.resolve_call(state.caller, value, state.local_classes)
        if isinstance(value, ast.Call)
        else None
    )
    if callee is not None and callee.ret_tuple_params and callee.ret_from_source == 0:
        for slot_idx, elt in enumerate(tgt.elts):
            if not isinstance(elt, ast.Name):
                continue
            if slot_idx in callee.ret_tuple_params:
                cur_env[elt.id], cur_hops[elt.id] = _slot_taint_from_callee(
                    value,
                    callee,
                    callee.ret_tuple_params[slot_idx],
                    cur_env,
                    cur_hops,
                    state,
                )
            else:
                cur_env[elt.id], cur_hops[elt.id] = val_mask, val_hops
        return
    for elt in tgt.elts:
        if isinstance(elt, ast.Name):
            cur_env[elt.id], cur_hops[elt.id] = val_mask, val_hops


def _invalidate_guard_bindings(names, matches, state):
    for name in names:
        state.local_consts.pop(name, None)
        state.local_regexes.pop(name, None)
    for key in [
        key for key, (name, _) in matches.items() if key in names or name in names
    ]:
        del matches[key]


def _handle_assign_stmt(
    stmt: ast.Assign,
    cur_env: dict[str, int],
    cur_hops: dict[str, tuple[str, ...]],
    cur_matches: dict[str, tuple[str, int]],
    state: ProbeState,
) -> None:
    val_mask, val_hops = eval_expr(stmt.value, cur_env, cur_hops, state)
    check_calls_in_node(stmt.value, cur_env, cur_hops, state)
    changes = all_mutated_in_subtree(stmt)
    _invalidate_guard_bindings(changes, cur_matches, state)
    if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
        lhs = stmt.targets[0].id
        read_only = state.caller.bindings.can_use_read_only_value(
            state.caller.func, lhs
        )
        if (
            read_only
            and (cset := _extract_const_set(stmt.value, state.caller.provider))
            is not None
        ):
            state.local_consts[lhs] = cset
        if (
            read_only
            and (cpat := _extract_compiled_regex(stmt.value, state.caller.provider))
            is not None
        ):
            state.local_regexes[lhs] = cpat
        if (
            isinstance(stmt.value, ast.Call)
            and (
                rg := _regex_call_guard(
                    stmt.value, state.local_regexes, state.caller.provider
                )
            )
            is not None
            and rg[0] not in changes
        ):
            cur_matches[lhs] = rg
        _record_structured_lhs(lhs, stmt.value, cur_env, cur_hops, state)
    if isinstance(stmt.value, ast.Call) and not changes:
        _apply_side_effect_validator(stmt.value, cur_env, state)
    for tgt in stmt.targets:
        if isinstance(tgt, ast.Name):
            cur_env[tgt.id], cur_hops[tgt.id] = val_mask, val_hops
        elif isinstance(tgt, ast.Tuple):
            _assign_tuple_target(
                tgt, stmt.value, val_mask, val_hops, cur_env, cur_hops, state
            )
        elif isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name):
            (
                cur_env[f"{tgt.value.id}.{tgt.attr}"],
                cur_hops[f"{tgt.value.id}.{tgt.attr}"],
            ) = val_mask, val_hops
        elif isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name):
            if isinstance(tgt.slice, ast.Constant):
                k = f"{tgt.value.id}[{tgt.slice.value!r}]"
                cur_env[k], cur_hops[k] = val_mask, val_hops
            if val_mask:
                cur_env[tgt.value.id] = cur_env.get(tgt.value.id, 0) | val_mask
                cur_hops[tgt.value.id] = cur_hops.get(tgt.value.id) or val_hops


def _handle_expr_stmt(
    stmt: ast.Expr,
    cur_env: dict[str, int],
    cur_hops: dict[str, tuple[str, ...]],
    state: ProbeState,
) -> None:
    check_calls_in_node(stmt.value, cur_env, cur_hops, state)
    if not isinstance(stmt.value, ast.Call):
        return
    _apply_side_effect_validator(stmt.value, cur_env, state)
    if (
        isinstance(stmt.value.func, ast.Attribute)
        and stmt.value.func.attr in _MUTATE_CONTAINER_ATTRS
    ):
        if isinstance(stmt.value.func.value, ast.Name):
            recv = stmt.value.func.value.id
            am, ah = merge_items(stmt.value.args, cur_env, cur_hops, state)
            if am:
                cur_env[recv] = cur_env.get(recv, 0) | am
                cur_hops[recv] = cur_hops.get(recv) or ah


def _walk_compound_stmt(
    stmt: ast.stmt,
    cur_env: dict[str, int],
    cur_hops: dict[str, tuple[str, ...]],
    cur_matches: dict[str, tuple[str, int]],
    state: ProbeState,
) -> bool:
    if isinstance(stmt, ast.If):
        _handle_if_stmt(stmt, cur_env, cur_hops, cur_matches, state)
        return True
    if isinstance(stmt, (ast.For, ast.AsyncFor)):
        im, ih = eval_expr(stmt.iter, cur_env, cur_hops, state)
        for tgt in ast.walk(stmt.target):
            if isinstance(tgt, ast.Name):
                cur_env[tgt.id], cur_hops[tgt.id] = im, ih
        _walk_stmts(stmt.body, cur_env, cur_hops, cur_matches, state)
        _walk_stmts(stmt.orelse, cur_env, cur_hops, cur_matches, state)
        return True
    if isinstance(stmt, (ast.While, ast.With, ast.AsyncWith)):
        _walk_stmts(stmt.body, cur_env, cur_hops, cur_matches, state)
        _walk_stmts(getattr(stmt, "orelse", []), cur_env, cur_hops, cur_matches, state)
        return True
    if isinstance(stmt, ast.Try):
        for blk in (
            stmt.body,
            *(h.body for h in stmt.handlers),
            stmt.orelse,
            stmt.finalbody,
        ):
            _walk_stmts(blk, cur_env, cur_hops, cur_matches, state)
        return True
    return False


def _walk_stmts(
    stmts: list[ast.stmt],
    cur_env: dict[str, int],
    cur_hops: dict[str, tuple[str, ...]],
    cur_matches: dict[str, tuple[str, int]],
    state: ProbeState,
) -> None:
    for stmt in stmts:
        if _walk_compound_stmt(stmt, cur_env, cur_hops, cur_matches, state):
            continue
        if isinstance(stmt, ast.Assign):
            _handle_assign_stmt(stmt, cur_env, cur_hops, cur_matches, state)
        elif isinstance(stmt, ast.AugAssign):
            _invalidate_guard_bindings(all_mutated_in_subtree(stmt), cur_matches, state)
            vm, vh = eval_expr(stmt.value, cur_env, cur_hops, state)
            check_calls_in_node(stmt.value, cur_env, cur_hops, state)
            if isinstance(stmt.target, ast.Name):
                cur_env[stmt.target.id] = cur_env.get(stmt.target.id, 0) | vm
                if vh:
                    cur_hops[stmt.target.id] = cur_hops.get(stmt.target.id) or vh
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            _invalidate_guard_bindings(all_mutated_in_subtree(stmt), cur_matches, state)
            vm, vh = eval_expr(stmt.value, cur_env, cur_hops, state)
            check_calls_in_node(stmt.value, cur_env, cur_hops, state)
            if isinstance(stmt.target, ast.Name):
                cur_env[stmt.target.id], cur_hops[stmt.target.id] = vm, vh
        elif isinstance(stmt, ast.Return) and stmt.value is not None:
            rm, _ = eval_expr(stmt.value, cur_env, cur_hops, state)
            state.ret_mask |= rm
            check_calls_in_node(stmt.value, cur_env, cur_hops, state)
        elif isinstance(stmt, ast.Expr):
            _handle_expr_stmt(stmt, cur_env, cur_hops, state)
            _invalidate_guard_bindings(all_mutated_in_subtree(stmt), cur_matches, state)


def run_body_probe(
    index,
    caller,
    init_env: dict[str, int],
    local_classes: dict[str, tuple[str, str]],
    *,
    probe_param: int | None = None,
    emitted: list[dict] | None = None,
    out_guarded: dict[str, int] | None = None,
    conservative_unknown_calls: bool = False,
) -> tuple[int, list[SinkSummary]]:
    state = ProbeState(
        index=index,
        caller=caller,
        local_classes=local_classes,
        probe_param=probe_param,
        emitted=emitted,
        local_consts=dict(caller.module_consts),
        local_regexes=dict(caller.compiled_regexes),
        conservative_unknown_calls=conservative_unknown_calls,
    )
    env = dict(init_env)
    _walk_stmts(caller.func.body, env, {}, {}, state)
    state.exit_env = env
    if out_guarded is not None:
        out_guarded.update(state.guarded_vars)
    return state.ret_mask, state.new_sinks
