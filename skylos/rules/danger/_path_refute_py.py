"""Python deterministic CFG path, sanitizer, and param-selective refutation."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from skylos.analysis.ast_cache import MODE_SAFE_REPLACE_2MB, load_python_module
from skylos.rules.danger._tito_bindings import python_guard_bindings
from skylos.rules.danger._tito_guards import TAINT_CMD
from skylos.rules.danger._path_refute_py_params import param_selective_helper_refutes
from skylos.rules.danger._path_refute_py_sinks import (
    all_mutated_in_subtree as _all_mutated_in_subtree,
    cross_file_call_refutes as _cross_file_call_refutes,
    eval_simple_bool as _eval_simple_bool,
    match_pattern_is_const as _match_pattern_is_const,
    quote_bit_for_caller as _quote_bit_for_caller,
    sink_arg_node as _sink_arg_node,
)
from skylos.rules.danger._tito_guards import (
    PATH_SANITIZERS,
    SAFE_FULL_SANITIZERS,
    SIDE_EFFECT_VALIDATORS,
    SQL_IDENT_SANITIZERS,
    TAINT_ALL,
    TAINT_CMD,
    TAINT_PATH,
    TAINT_SQL,
    TAINT_SSRF,
    TAINT_XSS,
    XSS_SANITIZERS,
    _extract_compiled_regex,
    _extract_const_set,
    _guarded_var_and_bits,
    _is_exiting_body,
    _is_fixed_host_string,
    _is_const_value_mapping,
    _regex_call_guard,
    negated_strip_regex_cleared_bits,
)
from skylos.rules.danger.tito_summaries import ProjectTITOIndex

REASON_CONST_BRANCH = "contradictory_constant_branch"
REASON_DOM_GUARD = "contradictory_dominating_guard"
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
_ATTR_END_LINENO = "end_lineno"


@dataclass
class PyRefuteCtx:
    tito_index: ProjectTITOIndex | None
    caller_summary: object
    local_classes: dict[str, tuple[str, str]]
    mod_consts: dict[str, set[object]]
    mod_regexes: dict[str, str]
    consts: dict[str, object] = field(default_factory=dict)
    safe_vars: dict[str, int] = field(default_factory=dict)
    match_vars: dict[str, tuple[str, int]] = field(default_factory=dict)
    canonical_paths: set[str] = field(default_factory=set)
    const_val_maps: set[str] = field(default_factory=set)
    finite_values: set[str] = field(default_factory=set)
    providers: object = None
    function: ast.AST | None = None
    local_modules: frozenset[str] = frozenset()

    def resolve(self, node):
        if self.caller_summary is not None:
            return self.caller_summary.provider(node)
        if self.providers is not None:
            return self.providers.resolve(self.function, node, self.local_modules)
        return ""

    def proves_shell_data(self, call):
        return self.providers is not None and call in self.providers.shell_data_calls

    def guard(self, test, *, negated: bool):
        return _guarded_var_and_bits(
            test,
            self.mod_consts,
            negated=negated,
            compiled_regexes=self.mod_regexes,
            match_vars=self.match_vars,
            resolve=self.resolve,
            roots=self.consts,
            canonical_paths=self.canonical_paths,
        )

    def copy(self) -> PyRefuteCtx:
        return PyRefuteCtx(
            tito_index=self.tito_index,
            caller_summary=self.caller_summary,
            local_classes=self.local_classes,
            mod_consts=dict(self.mod_consts),
            mod_regexes=dict(self.mod_regexes),
            consts=dict(self.consts),
            safe_vars=dict(self.safe_vars),
            match_vars=dict(self.match_vars),
            canonical_paths=set(self.canonical_paths),
            const_val_maps=set(self.const_val_maps),
            finite_values=set(self.finite_values),
            providers=self.providers,
            function=self.function,
            local_modules=self.local_modules,
        )

    @staticmethod
    def node_end_line(node: ast.AST) -> int:
        return getattr(node, _ATTR_END_LINENO, getattr(node, "lineno", 0)) or getattr(
            node, "lineno", 0
        )

    @staticmethod
    def names_in(node: ast.AST) -> set[str]:
        return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _invalidate_mutated(mutated: set[str], ctx: PyRefuteCtx) -> None:
    for v in mutated:
        ctx.consts.pop(v, None)
        ctx.safe_vars.pop(v, None)
        ctx.mod_consts.pop(v, None)
        ctx.mod_regexes.pop(v, None)
        ctx.const_val_maps.discard(v)
        ctx.finite_values.discard(v)
        ctx.canonical_paths.discard(v)
        for skey in [k for k in ctx.safe_vars if k.startswith((f"{v}.", f"{v}["))]:
            del ctx.safe_vars[skey]
        for match in [
            key for key, (value, _) in ctx.match_vars.items() if key == v or value == v
        ]:
            del ctx.match_vars[match]


def _and_bits(nodes, ctx: PyRefuteCtx) -> int:
    bits = TAINT_ALL
    for n in nodes:
        bits &= _expr_cleared_bits(n, ctx)
    return bits


def _builtin_call_cleared_bits(call: ast.Call, fn: str, ctx: PyRefuteCtx) -> int | None:
    if fn in SAFE_FULL_SANITIZERS:
        return TAINT_ALL
    if fn in {"str", "repr", "bytes"}:
        return _expr_cleared_bits(call.args[0], ctx) if call.args else TAINT_ALL
    if qbit := _quote_bit_for_caller(fn, ctx.caller_summary):
        if qbit == TAINT_CMD and not ctx.proves_shell_data(call):
            return 0
        inner = _expr_cleared_bits(call.args[0], ctx) if call.args else 0
        return inner | qbit
    single_groups = (
        (fn in PATH_SANITIZERS, TAINT_PATH),
        (fn in XSS_SANITIZERS, TAINT_XSS),
        (fn in SQL_IDENT_SANITIZERS, TAINT_SQL),
    )
    for matches, bit in single_groups:
        if matches:
            inner = _expr_cleared_bits(call.args[0], ctx) if call.args else 0
            return inner | bit
    if fn in {"re.sub", "regex.sub"} and len(call.args) == 3 and not call.keywords:
        pat, repl, tgt = call.args[0], call.args[1], call.args[2]
        if (
            isinstance(pat, ast.Constant)
            and isinstance(pat.value, str)
            and isinstance(repl, ast.Constant)
            and isinstance(repl.value, str)
            and all(c.isalnum() or c in {"_", "-"} for c in repl.value)
        ):
            cleared = negated_strip_regex_cleared_bits(pat.value)
            if cleared:
                return _expr_cleared_bits(tgt, ctx) | cleared
    if (
        fn
        in {
            "os.path.join",
            "posixpath.join",
            "os.path.realpath",
            "os.path.abspath",
            "os.path.normpath",
            "os.path.dirname",
            "pathlib.Path",
            "Path",
        }
        and call.args
    ):
        return _and_bits(call.args, ctx)
    if fn in {"os.getcwd", "Path.cwd", "pathlib.Path.cwd"}:
        return TAINT_ALL
    return None


def _attr_call_cleared_bits(call: ast.Call, ctx: PyRefuteCtx) -> int | None:
    if not isinstance(call.func, ast.Attribute):
        return None
    attr = call.func.attr
    if attr in {"get", "pop"} and isinstance(call.func.value, ast.Name):
        if call.func.value.id in ctx.const_val_maps:
            defaults = ([call.args[1]] if len(call.args) >= 2 else []) + [
                kw.value for kw in call.keywords if kw.arg == "default"
            ]
            return _and_bits(defaults, ctx)
        if call.args and isinstance(call.args[0], ast.Constant):
            tag = f"{call.func.value.id}[{call.args[0].value!r}]"
            if tag in ctx.safe_vars:
                defaults = ([call.args[1]] if len(call.args) >= 2 else []) + [
                    kw.value for kw in call.keywords if kw.arg == "default"
                ]
                return ctx.safe_vars[tag] & _and_bits(defaults, ctx)
    if (
        attr in {"strip", "lstrip", "rstrip", "lower", "upper"}
        and not call.args
        and not call.keywords
    ):
        return _expr_cleared_bits(call.func.value, ctx)
    if attr == "format":
        bits = _and_bits(
            [call.func.value, *call.args, *(kw.value for kw in call.keywords)], ctx
        )
        if isinstance(call.func.value, ast.Constant) and isinstance(
            call.func.value.value, str
        ):
            if _is_fixed_host_string(ast.JoinedStr(values=[call.func.value])):
                bits |= TAINT_SSRF
        return bits
    return None


def _call_cleared_bits(call: ast.Call, ctx: PyRefuteCtx) -> int:
    fn = ctx.resolve(call.func)
    if (hit := _builtin_call_cleared_bits(call, fn, ctx)) is not None:
        return hit
    if (attr_hit := _attr_call_cleared_bits(call, ctx)) is not None:
        return attr_hit
    if ctx.tito_index is None or ctx.caller_summary is None:
        return 0
    callee = ctx.tito_index.resolve_call(ctx.caller_summary, call, ctx.local_classes)
    if callee is None or callee.ret_from_source != 0:
        return 0
    cleared = callee.ret_proven_cleared
    if cleared & TAINT_CMD and not ctx.proves_shell_data(call):
        cleared &= ~TAINT_CMD
    return cleared


def _expr_cleared_bits(expr: ast.AST, ctx: PyRefuteCtx) -> int:
    if isinstance(expr, ast.Constant):
        return TAINT_ALL
    if isinstance(expr, ast.Name):
        if expr.id in {"__file__", "__name__"} or expr.id in ctx.consts:
            return TAINT_ALL
        return ctx.safe_vars.get(expr.id, 0)
    if isinstance(expr, ast.Attribute):
        if (
            isinstance(expr.value, ast.Name)
            and (tag := f"{expr.value.id}.{expr.attr}") in ctx.safe_vars
        ):
            return ctx.safe_vars[tag]
        return 0
    if isinstance(expr, ast.Subscript):
        if isinstance(expr.value, ast.Name):
            if expr.value.id in ctx.const_val_maps:
                return TAINT_ALL
            if (
                isinstance(expr.slice, ast.Constant)
                and (tag := f"{expr.value.id}[{expr.slice.value!r}]") in ctx.safe_vars
            ):
                return ctx.safe_vars[tag]
        return 0
    if isinstance(expr, ast.JoinedStr):
        bits = _and_bits(
            [v.value for v in expr.values if isinstance(v, ast.FormattedValue)], ctx
        )
        return bits | (TAINT_SSRF if _is_fixed_host_string(expr) else 0)
    if isinstance(expr, ast.BinOp):
        bits = _expr_cleared_bits(expr.left, ctx) & _expr_cleared_bits(expr.right, ctx)
        return bits | (TAINT_SSRF if _is_fixed_host_string(expr) else 0)
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        return _and_bits(expr.elts, ctx)
    if isinstance(expr, ast.IfExp):
        bctx, ectx = ctx.copy(), ctx.copy()
        if g := ctx.guard(expr.test, negated=False):
            bctx.safe_vars[g[0]] = bctx.safe_vars.get(g[0], 0) | g[1]
        if ng := ctx.guard(expr.test, negated=True):
            ectx.safe_vars[ng[0]] = ectx.safe_vars.get(ng[0], 0) | ng[1]
        return _expr_cleared_bits(expr.body, bctx) & _expr_cleared_bits(
            expr.orelse, ectx
        )
    if isinstance(expr, ast.Await):
        return _expr_cleared_bits(expr.value, ctx)
    return _call_cleared_bits(expr, ctx) if isinstance(expr, ast.Call) else 0


def _apply_structured_assign(
    stmt: ast.Assign, ctx: PyRefuteCtx, eval_ctx: PyRefuteCtx | None = None
) -> None:
    src_ctx = eval_ctx or ctx
    if not (len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Tuple)):
        return
    if isinstance(stmt.value, ast.Tuple):
        for elt, val_elt in zip(stmt.targets[0].elts, stmt.value.elts):
            if isinstance(elt, ast.Name) and (
                cleared := _expr_cleared_bits(val_elt, src_ctx)
            ):
                ctx.safe_vars[elt.id] = cleared
        return
    if not (
        isinstance(stmt.value, ast.Call)
        and src_ctx.tito_index
        and src_ctx.caller_summary
    ):
        return
    callee = src_ctx.tito_index.resolve_call(
        src_ctx.caller_summary, stmt.value, src_ctx.local_classes
    )
    if callee is None or not callee.ret_tuple_params or callee.ret_from_source != 0:
        return
    for slot_idx, elt in enumerate(stmt.targets[0].elts):
        if not isinstance(elt, ast.Name) or slot_idx not in callee.ret_tuple_params:
            continue
        args = [
            src_ctx.tito_index._arg_for_param(stmt.value, callee, pidx)
            for pidx in callee.ret_tuple_params[slot_idx]
        ]
        if all(a is not None for a in args):
            if bits := _and_bits(args, src_ctx):
                ctx.safe_vars[elt.id] = bits


def _record_dict_return_slots(
    lhs: str, call: ast.Call, ctx: PyRefuteCtx, eval_ctx: PyRefuteCtx | None = None
) -> None:
    src_ctx = eval_ctx or ctx
    fn = ctx.resolve(call.func)
    callee = (
        src_ctx.tito_index.resolve_call(
            src_ctx.caller_summary, call, src_ctx.local_classes
        )
        if (src_ctx.tito_index and src_ctx.caller_summary)
        else None
    )
    leaf = fn.rsplit(".", 1)[-1]
    if callee is None and leaf and (leaf[0].isupper() or leaf == "SimpleNamespace"):
        for kw in call.keywords:
            if kw.arg and (bits := _expr_cleared_bits(kw.value, src_ctx)):
                ctx.safe_vars[f"{lhs}.{kw.arg}"] = bits
    if callee is None or callee.ret_from_source != 0:
        return
    for dkey, pidxs in callee.ret_dict_params.items():
        args = [src_ctx.tito_index._arg_for_param(call, callee, pidx) for pidx in pidxs]
        if all(a is not None for a in args):
            if bits := _and_bits(args, src_ctx):
                ctx.safe_vars[f"{lhs}[{dkey!r}]"] = bits
    for akey, pidxs in getattr(callee, "ret_attr_params", {}).items():
        args = [src_ctx.tito_index._arg_for_param(call, callee, pidx) for pidx in pidxs]
        if all(a is not None for a in args):
            if bits := _and_bits(args, src_ctx):
                ctx.safe_vars[f"{lhs}.{akey}"] = bits


def _apply_refute_validator_call(call: ast.Call, ctx: PyRefuteCtx) -> None:
    if (
        (ctx.resolve(call.func)) in SIDE_EFFECT_VALIDATORS
        and call.args
        and isinstance(call.args[0], ast.Name)
    ):
        ctx.safe_vars[call.args[0].id] = TAINT_ALL
        return
    if ctx.tito_index is None or ctx.caller_summary is None:
        return
    callee = ctx.tito_index.resolve_call(ctx.caller_summary, call, ctx.local_classes)
    if callee is None or not getattr(callee, "param_sanitizes", None):
        return
    for pidx, bits in callee.param_sanitizes.items():
        arg = ctx.tito_index._arg_for_param(call, callee, pidx)
        if isinstance(arg, ast.Name):
            ctx.safe_vars[arg.id] = ctx.safe_vars.get(arg.id, 0) | bits


def _apply_guard(ctx, test, *, negated):
    proof = ctx.guard(test, negated=negated)
    if proof is None:
        return
    name, bits = proof
    ctx.safe_vars[name] = ctx.safe_vars.get(name, 0) | bits
    if (
        isinstance(test, ast.Compare)
        and isinstance(test.left, ast.Name)
        and test.left.id == name
    ):
        if isinstance(
            test.ops[0], (ast.NotEq, ast.NotIn) if negated else (ast.Eq, ast.In)
        ):
            ctx.finite_values.add(name)


def _step_preceding_stmt(stmt: ast.stmt, ctx: PyRefuteCtx) -> None:
    if isinstance(stmt, ast.If):
        if _is_exiting_body(stmt.body) and not stmt.orelse:
            _apply_guard(ctx, stmt.test, negated=True)
            return
        _invalidate_mutated(_all_mutated_in_subtree(stmt), ctx)
        return
    if isinstance(
        stmt, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)
    ):
        _invalidate_mutated(_all_mutated_in_subtree(stmt), ctx)
        return
    if isinstance(stmt, ast.Assert):
        return

    pre_ctx = ctx.copy()
    _invalidate_mutated(_all_mutated_in_subtree(stmt), ctx)
    if isinstance(stmt, ast.Assign):
        _apply_structured_assign(stmt, ctx, pre_ctx)
        if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            _step_name_assign(stmt.targets[0].id, stmt.value, ctx, pre_ctx)
    elif (
        isinstance(stmt, ast.AnnAssign)
        and isinstance(stmt.target, ast.Name)
        and stmt.value is not None
    ):
        _step_name_assign(stmt.target.id, stmt.value, ctx, pre_ctx)
    elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        _invalidate_mutated(_all_mutated_in_subtree(stmt), ctx)
        _apply_refute_validator_call(stmt.value, ctx)


def _step_name_assign(
    lhs: str, val: ast.AST, ctx: PyRefuteCtx, eval_ctx: PyRefuteCtx | None = None
) -> None:
    src_ctx = eval_ctx or ctx
    if isinstance(val, ast.Constant):
        ctx.consts[lhs] = val.value
        ctx.safe_vars[lhs] = TAINT_ALL
        return
    if isinstance(val, (ast.List, ast.Tuple)):
        for idx, elt in enumerate(val.elts):
            if bits := _expr_cleared_bits(elt, src_ctx):
                ctx.safe_vars[f"{lhs}[{idx!r}]"] = bits
    if isinstance(val, ast.Dict):
        for k, v in zip(val.keys, val.values):
            if (
                isinstance(k, ast.Constant)
                and isinstance(k.value, str)
                and v is not None
            ):
                if bits := _expr_cleared_bits(v, src_ctx):
                    ctx.safe_vars[f"{lhs}[{k.value!r}]"] = bits
    read_only = ctx.providers is not None and ctx.providers.can_use_read_only_value(
        ctx.function, lhs
    )
    if read_only and _is_const_value_mapping(val):
        ctx.const_val_maps.add(lhs)
    if read_only and (cset := _extract_const_set(val, ctx.resolve)) is not None:
        ctx.mod_consts[lhs] = cset
        return
    if (cpat := _extract_compiled_regex(val, ctx.resolve)) is not None:
        ctx.mod_regexes[lhs] = cpat
    if isinstance(val, ast.Call):
        if (
            rg := _regex_call_guard(val, src_ctx.mod_regexes, ctx.resolve)
        ) is not None and rg[0] != lhs:
            ctx.match_vars[lhs] = rg
        if (
            ctx.resolve(val.func) in {"os.path.realpath", "posixpath.realpath"}
            and len(val.args) == 1
            and not val.keywords
        ):
            ctx.canonical_paths.add(lhs)
        _record_dict_return_slots(lhs, val, ctx, src_ctx)
    if cleared := _expr_cleared_bits(val, src_ctx):
        ctx.safe_vars[lhs] = cleared


def _walk_if_target(
    stmt: ast.If, line: int, spec: _FindingSite, ctx: PyRefuteCtx
) -> str | None:
    b_val = _eval_simple_bool(stmt.test, ctx.consts)
    if any(st.lineno <= line <= PyRefuteCtx.node_end_line(st) for st in stmt.body):
        if b_val is False:
            return REASON_CONST_BRANCH
        sub_ctx = ctx.copy()
        _apply_guard(sub_ctx, stmt.test, negated=False)
        return _walk_to_line(stmt.body, spec, sub_ctx)
    if any(st.lineno <= line <= PyRefuteCtx.node_end_line(st) for st in stmt.orelse):
        if b_val is True:
            return REASON_CONST_BRANCH
        sub_ctx = ctx.copy()
        _apply_guard(sub_ctx, stmt.test, negated=True)
        return _walk_to_line(stmt.orelse, spec, sub_ctx)
    return None


@dataclass(frozen=True)
class _FindingSite:
    line: int
    col: int | None
    rule_id: str
    required: int
    helper: bool


def _walk_to_line(
    stmts: list[ast.stmt], site: _FindingSite, ctx: PyRefuteCtx
) -> str | None:
    for stmt in stmts:
        if stmt.lineno > site.line:
            break
        if PyRefuteCtx.node_end_line(stmt) < site.line or (
            PyRefuteCtx.node_end_line(stmt) == site.line
            and site.col is not None
            and getattr(stmt, "end_col_offset", site.col) < site.col
        ):
            _step_preceding_stmt(stmt, ctx)
            continue
        if isinstance(stmt, ast.If):
            return _walk_if_target(stmt, site.line, site, ctx)
        if isinstance(stmt, ast.Match):
            return _walk_match_target(stmt, site, ctx)
        if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.Try)):
            return None
        if isinstance(stmt, (ast.With, ast.AsyncWith)) and stmt.lineno < site.line:
            sub_ctx = ctx.copy()
            _invalidate_mutated(_all_mutated_in_subtree(stmt), sub_ctx)
            return _walk_to_line(stmt.body, site, sub_ctx)
        if site.helper:
            return _cross_file_call_refutes(stmt, site, ctx, _expr_cleared_bits)
        arg = _sink_arg_node(stmt, site.rule_id, line=site.line, col=site.col)
        if arg is not None and _argument_refutes(arg, site.required, ctx):
            return "dominating_guard_or_tito_sanitizer"
        return None
    return None


_COMMAND_WRAPPERS = frozenset(
    {
        "ash",
        "bash",
        "cmd",
        "dash",
        "env",
        "eval",
        "exec",
        "fish",
        "ksh",
        "node",
        "perl",
        "php",
        "powershell",
        "pwsh",
        "python",
        "python3",
        "ruby",
        "sh",
        "xargs",
        "zsh",
    }
)


def _command_word_is_fixed(word):
    leaf = word.rsplit("/", 1)[-1].lower().removesuffix(".exe")
    return (
        bool(leaf) and leaf not in _COMMAND_WRAPPERS and not leaf.startswith("python")
    )


def _fixed_command_prefix(node):
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        return False
    prefix = node.value
    words = prefix.split()
    return (
        prefix.endswith(" ")
        and bool(words)
        and _command_word_is_fixed(words[0])
        and all(
            char.isascii() and (char.isalnum() or char in " -_/.") for char in prefix
        )
    )


def _shell_command_refutes(arg, ctx):
    if isinstance(arg, ast.Constant):
        return True
    if isinstance(arg, ast.Name):
        return arg.id in ctx.finite_values or arg.id in ctx.consts
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
        return _fixed_command_prefix(arg.left) and bool(
            _expr_cleared_bits(arg.right, ctx) & TAINT_CMD
        )
    if isinstance(arg, ast.JoinedStr) and len(arg.values) == 2:
        prefix, value = arg.values
        return (
            _fixed_command_prefix(prefix)
            and isinstance(value, ast.FormattedValue)
            and value.conversion == -1
            and value.format_spec is None
            and bool(_expr_cleared_bits(value.value, ctx) & TAINT_CMD)
        )
    if (
        isinstance(arg, ast.Call)
        and ctx.resolve(arg.func) == "shlex.join"
        and ctx.proves_shell_data(arg)
    ):
        if (
            len(arg.args) == 1
            and not arg.keywords
            and isinstance(arg.args[0], (ast.List, ast.Tuple))
        ):
            items = arg.args[0].elts
            return (
                bool(items)
                and isinstance(items[0], ast.Constant)
                and isinstance(items[0].value, str)
                and _command_word_is_fixed(items[0].value)
            )
    return False


def _argument_refutes(arg, required, ctx):
    if required == TAINT_CMD:
        return _shell_command_refutes(arg, ctx)
    return (_expr_cleared_bits(arg, ctx) & required) == required


def _walk_match_target(stmt, site, ctx):
    for case in stmt.cases:
        if not any(
            st.lineno <= site.line <= PyRefuteCtx.node_end_line(st) for st in case.body
        ):
            continue
        sub_ctx = ctx.copy()
        if (
            case.guard is None
            and isinstance(stmt.subject, ast.Name)
            and _match_pattern_is_const(case.pattern)
        ):
            sub_ctx.safe_vars[stmt.subject.id] = TAINT_ALL
            sub_ctx.finite_values.add(stmt.subject.id)
        return _walk_to_line(case.body, site, sub_ctx)
    return None


def _find_enclosing_fn(
    tree: ast.Module, line: int
) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    target: ast.FunctionDef | ast.AsyncFunctionDef | None = None
    for node in ast.walk(tree):
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef)
        ) and node.lineno <= line <= PyRefuteCtx.node_end_line(node):
            if target is None or node.lineno >= target.lineno:
                target = node
    return target


def python_path_refutes(
    file_path: Path,
    line: int,
    rule_id: str,
    req_bit: int,
    tito_index: ProjectTITOIndex | None,
    *,
    is_cross_file_sink: bool = False,
    finding_col: int | None = None,
    sink_locations: tuple = (),
    allow_caller_proof: bool = True,
) -> str | None:
    _, tree = load_python_module(file_path, MODE_SAFE_REPLACE_2MB)
    if not isinstance(tree, ast.Module):
        return None
    target_fn = _find_enclosing_fn(tree, line)
    if target_fn is None:
        return None

    mod_consts = {}
    mod_regexes = {}
    caller_summary = None
    local_classes: dict[str, tuple[str, str]] = {}
    if tito_index is not None:
        resolved = file_path.resolve()
        caller_summary = next(
            (
                s
                for s in tito_index.summaries.values()
                if s.path == resolved
                and s.func.lineno == target_fn.lineno
                and s.func.name == target_fn.name
            ),
            None,
        )
        if caller_summary is not None:
            local_classes = tito_index.collect_local_classes(caller_summary)
            mod_consts.update(caller_summary.module_consts)
            mod_regexes.update(caller_summary.compiled_regexes)

    providers = python_guard_bindings(
        tree, file_path, project_root=tito_index.root if tito_index else None
    )
    local_names = providers.locals_for(target_fn)
    scalars = {
        name: value.value
        for name, value in providers.stable_module_bindings().items()
        if isinstance(value, ast.Constant) and name not in local_names
    }
    ctx = PyRefuteCtx(
        tito_index,
        caller_summary,
        local_classes,
        mod_consts,
        mod_regexes,
        consts=scalars,
        function=target_fn,
        providers=providers,
        local_modules=tito_index.local_modules if tito_index else frozenset(),
    )
    if (
        is_cross_file_sink
        and sink_locations
        and _caller_sinks_refuted(
            sink_locations,
            rule_id,
            req_bit,
            tito_index,
        )
    ):
        return "cross_file_sinks_proven_safe"
    site = _FindingSite(line, finding_col, rule_id, req_bit, is_cross_file_sink)
    if reason := _walk_to_line(target_fn.body, site, ctx):
        return reason
    if (
        allow_caller_proof
        and tito_index is not None
        and tito_index.complete_scope
        and caller_summary is not None
        and not is_cross_file_sink
    ):
        return param_selective_helper_refutes(
            caller_summary,
            line,
            rule_id,
            req_bit,
            tito_index,
            finding_col=finding_col,
            sink_arg_fn=_sink_arg_node,
            expr_cleared_fn=_expr_cleared_bits,
            ctx_cls=PyRefuteCtx,
            step_stmt_fn=_step_preceding_stmt,
        )
    return None


def _caller_sinks_refuted(sink_locations, rule_id, req_bit, index):
    if index is None:
        return False
    for location in sink_locations:
        if not isinstance(location, (list, tuple)) or len(location) != 3:
            return False
        path, line, col = location
        if Path(path).resolve() not in index.parsed_trees:
            return False
        if not python_path_refutes(
            Path(path),
            line,
            rule_id,
            req_bit,
            index,
            finding_col=col,
            allow_caller_proof=False,
        ):
            return False
    return True
