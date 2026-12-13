"""Expression evaluation and direct/callee sink matching for Python TITO."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from skylos.rules.danger._cross_file_target import dotted_name
from skylos.rules.danger._cross_file_matchers import _has_sql_keyword
from skylos.rules.danger.cross_file_sinks import _SQL_DESTINATIONS
from skylos.rules.danger._tito_guards import (
    PATH_SANITIZERS,
    SAFE_FULL_SANITIZERS,
    SQL_IDENT_SANITIZERS,
    TAINT_CMD,
    TAINT_PATH,
    TAINT_SQL,
    TAINT_SSRF,
    TAINT_SSTI,
    URL_QUOTE_SANITIZERS,
    _guarded_var_and_bits,
    _is_fixed_host_string,
    negated_strip_regex_cleared_bits,
)

_SQL_METHODS = frozenset(
    {"execute", "executemany", "executescript", "raw", "exec_driver_sql"}
)
_CMD_FUNCS = frozenset(
    {
        "os.system",
        "os.popen",
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_output",
        "subprocess.check_call",
    }
)
_SSRF_FUNCS = frozenset(
    {
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "requests.head",
        "requests.patch",
        "requests.request",
        "httpx.get",
        "httpx.post",
        "httpx.put",
        "httpx.delete",
        "httpx.request",
        "urllib.request.urlopen",
        "urlopen",
    }
)
_SSRF_METHODS = frozenset({"get", "post", "put", "delete", "head", "patch", "request"})
_PATH_SINK_FUNCS = frozenset(
    {"open", "os.remove", "os.unlink", "shutil.rmtree"}
)
_SSTI_FUNCS = frozenset(
    {
        "jinja2.Template",
        "Template",
        "flask.render_template_string",
        "render_template_string",
        "mako.template.Template",
        "tornado.template.Template",
        "django.template.Template",
    }
)
_FIXED_HOST_RE = re.compile(r"^https?://[^/\s@{}]+(?:/|\?|#)", re.IGNORECASE)
_HTTP_CLIENT_HINTS = (
    "http",
    "client",
    "session",
    "requests",
    "httpx",
    "aiohttp",
    "urllib",
)
_STR_PASSTHROUGH_METHODS = frozenset(
    {
        "strip",
        "lstrip",
        "rstrip",
        "lower",
        "upper",
        "replace",
        "split",
        "join",
        "encode",
        "decode",
        "copy",
        "resolve",
        "absolute",
    }
)
_PATH_WRAP_FUNCS = frozenset(
    {
        "os.path.realpath",
        "os.path.abspath",
        "os.path.normpath",
        "os.path.join",
        "posixpath.join",
        "pathlib.Path",
        "Path",
    }
)
_PASSTHROUGH_BUILTINS = frozenset(
    {
        "str",
        "repr",
        "bytes",
        "bytearray",
        "format",
        "list",
        "tuple",
        "set",
        "dict",
        "sorted",
        "reversed",
        "json.dumps",
        "json.loads",
        "urllib.parse.urljoin",
    }
)
_SSRF_RECEIVERS = frozenset(
    {"httpx.Client", "httpx.AsyncClient", "requests.Session", "requests.session"}
)
_SINK_PROVIDERS = _CMD_FUNCS | _SSRF_FUNCS | _PATH_SINK_FUNCS | _SSTI_FUNCS
_CALL_PROVIDERS = (
    SAFE_FULL_SANITIZERS
    | PATH_SANITIZERS
    | URL_QUOTE_SANITIZERS
    | SQL_IDENT_SANITIZERS
    | _PATH_WRAP_FUNCS
    | _PASSTHROUGH_BUILTINS
    | {"shlex.quote", "shlex.join", "re.sub", "regex.sub"}
)


@dataclass(frozen=True)
class SinkSummary:
    param_idx: int
    rule_id: str
    severity: str
    required_bit: int
    message: str
    sink_file: str
    sink_line: int
    sink_col: int
    chain: tuple[str, ...]


@dataclass
class ProbeState:
    index: object
    caller: object
    local_classes: dict[str, tuple[str, str]]
    probe_param: int | None
    emitted: list[dict] | None
    local_consts: dict[str, set[object]]
    local_regexes: dict[str, str]
    ret_mask: int = 0
    new_sinks: list[SinkSummary] = field(default_factory=list)
    exit_env: dict[str, int] = field(default_factory=dict)
    guarded_vars: dict[str, int] = field(default_factory=dict)
    conservative_unknown_calls: bool = False

    def guard(self, node, *, negated, match_vars=None):
        return _guarded_var_and_bits(
            node,
            self.local_consts,
            negated=negated,
            compiled_regexes=self.local_regexes,
            match_vars=match_vars,
            resolve=self.caller.provider,
        )


def _shell_is_true(call: ast.Call) -> bool:
    return any(
        kw.arg == "shell"
        and isinstance(kw.value, ast.Constant)
        and kw.value.value is True
        for kw in call.keywords
    )


def merge_items(
    items, env: dict[str, int], hops: dict[str, tuple[str, ...]], state: ProbeState
) -> tuple[int, tuple[str, ...]]:
    return _merge_taints(
        eval_expr(item, env, hops, state) for item in items if item is not None
    )


def _merge_taints(values) -> tuple[int, tuple[str, ...]]:
    mask = 0
    hop: tuple[str, ...] = ()
    for m, h in values:
        mask |= m
        if h and not hop:
            hop = h
    return mask, hop


def _eval_comprehension(
    generators: list[ast.comprehension],
    elt: ast.AST,
    env: dict[str, int],
    hops: dict[str, tuple[str, ...]],
    state: ProbeState,
) -> tuple[int, tuple[str, ...]]:
    comp_env = dict(env)
    comp_hops = dict(hops)
    for gen in generators:
        im, ih = eval_expr(gen.iter, comp_env, comp_hops, state)
        for tgt in ast.walk(gen.target):
            if isinstance(tgt, ast.Name):
                comp_env[tgt.id] = im
                comp_hops[tgt.id] = ih
    return eval_expr(elt, comp_env, comp_hops, state)


def _eval_builtin_sanitizer(
    call: ast.Call,
    fn_name: str,
    env: dict[str, int],
    hops: dict[str, tuple[str, ...]],
    state: ProbeState,
) -> tuple[int, tuple[str, ...]] | None:
    if fn_name in SAFE_FULL_SANITIZERS:
        return 0, ()
    single_clear = (
        (fn_name in {"shlex.quote", "shlex.join"}, TAINT_CMD),
        (fn_name in PATH_SANITIZERS, TAINT_PATH),
        (fn_name in URL_QUOTE_SANITIZERS, TAINT_SSRF),
        (fn_name in SQL_IDENT_SANITIZERS, TAINT_SQL),
    )
    for matches, bit in single_clear:
        if matches and call.args:
            m, h = eval_expr(call.args[0], env, hops, state)
            if bit == TAINT_CMD and not _proves_shell_data(call, state):
                return m, h
            return m & ~bit, h
    if fn_name in _PATH_WRAP_FUNCS and call.args:
        return merge_items(call.args, env, hops, state)
    if fn_name in {"re.sub", "regex.sub"} and len(call.args) == 3 and not call.keywords:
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
                m, h = eval_expr(tgt, env, hops, state)
                return m & ~cleared, h
    return None


def _proves_shell_data(call: ast.Call, state: ProbeState) -> bool:
    bindings = state.caller.bindings
    return bindings is not None and call in bindings.shell_data_calls


def _returned_argument_taint(argument, inherited, call, state):
    passed = argument & inherited
    if argument & TAINT_CMD and not passed & TAINT_CMD:
        if not _proves_shell_data(call, state):
            passed |= TAINT_CMD
    return passed


def _eval_tito_callee(
    call: ast.Call,
    callee,
    env: dict[str, int],
    hops: dict[str, tuple[str, ...]],
    state: ProbeState,
) -> tuple[int, tuple[str, ...]]:
    mask = callee.ret_from_source
    out_hops: tuple[str, ...] = (callee.display,) if callee.ret_from_source else ()
    for i, arg in enumerate(call.args):
        if i not in callee.ret_from_param:
            continue
        am, ah = eval_expr(arg, env, hops, state)
        passed = _returned_argument_taint(am, callee.ret_from_param[i], call, state)
        if passed:
            mask |= passed
            out_hops = (*ah, callee.display) if ah else (callee.display,)
    for kw in call.keywords:
        if not kw.arg or kw.arg not in callee.params:
            continue
        idx = callee.params.index(kw.arg)
        if idx not in callee.ret_from_param:
            continue
        am, ah = eval_expr(kw.value, env, hops, state)
        passed = _returned_argument_taint(am, callee.ret_from_param[idx], call, state)
        if passed:
            mask |= passed
            out_hops = (*ah, callee.display) if ah else (callee.display,)
    return mask, out_hops


def _eval_attr_call(
    call: ast.Call,
    env: dict[str, int],
    hops: dict[str, tuple[str, ...]],
    state: ProbeState,
) -> tuple[int, tuple[str, ...]]:
    evaluated = {}

    def evaluate(expr):
        if expr not in evaluated:
            evaluated[expr] = eval_expr(expr, env, hops, state)
        return evaluated[expr]

    receiver = call.func.value
    arguments = [*call.args, *(kw.value for kw in call.keywords)]
    result = _attribute_taint(call, arguments, evaluate(receiver), evaluate)
    if result[0]:
        return result
    return _merge_taints(evaluate(expr) for expr in (*arguments, receiver))


def _attribute_taint(call, arguments, receiver_taint, evaluate):
    attr = call.func.attr
    rm, rh = receiver_taint
    if attr == "format":
        am, ah = _merge_taints(evaluate(arg) for arg in arguments)
        out = rm | am
        if (
            isinstance(call.func.value, ast.Constant)
            and isinstance(call.func.value.value, str)
            and _FIXED_HOST_RE.match(call.func.value.value)
        ):
            out &= ~TAINT_SSRF
        return out, rh or ah
    if attr in {"get", "pop"}:
        defaults = [call.args[1]] if len(call.args) >= 2 else []
        defaults.extend(kw.value for kw in call.keywords if kw.arg == "default")
        dm, dh = _merge_taints(evaluate(arg) for arg in defaults)
        return rm | dm, rh or dh
    if attr in _STR_PASSTHROUGH_METHODS:
        am, ah = _merge_taints(evaluate(arg) for arg in call.args)
        return rm | am, rh or ah
    return 0, ()


def _eval_call(
    call: ast.Call,
    env: dict[str, int],
    hops: dict[str, tuple[str, ...]],
    state: ProbeState,
) -> tuple[int, tuple[str, ...]]:
    fn_name = state.caller.provider(call.func, candidates=_CALL_PROVIDERS)
    san = _eval_builtin_sanitizer(call, fn_name, env, hops, state)
    if san is not None:
        return san
    callee = state.index.resolve_call(state.caller, call, state.local_classes)
    if callee is not None:
        return _eval_tito_callee(call, callee, env, hops, state)
    if fn_name not in _PASSTHROUGH_BUILTINS and isinstance(call.func, ast.Attribute):
        return _eval_attr_call(call, env, hops, state)
    return merge_items(
        [*call.args, *(kw.value for kw in call.keywords)], env, hops, state
    )


def _eval_ifexp(
    expr: ast.IfExp,
    env: dict[str, int],
    hops: dict[str, tuple[str, ...]],
    state: ProbeState,
) -> tuple[int, tuple[str, ...]]:
    body_env, else_env = dict(env), dict(env)
    pos = state.guard(expr.test, negated=False)
    if pos is not None:
        body_env[pos[0]] = body_env.get(pos[0], 0) & ~pos[1]
    neg = state.guard(expr.test, negated=True)
    if neg is not None:
        else_env[neg[0]] = else_env.get(neg[0], 0) & ~neg[1]
    bm, bh = eval_expr(expr.body, body_env, hops, state)
    em, eh = eval_expr(expr.orelse, else_env, hops, state)
    return bm | em, bh or eh


def eval_expr(
    expr: ast.AST,
    env: dict[str, int],
    hops: dict[str, tuple[str, ...]],
    state: ProbeState,
) -> tuple[int, tuple[str, ...]]:
    if isinstance(expr, ast.Constant):
        return 0, ()
    if isinstance(expr, ast.Name):
        return env.get(expr.id, 0), hops.get(expr.id, ())
    if isinstance(expr, ast.Attribute):
        if isinstance(expr.value, ast.Name):
            k = f"{expr.value.id}.{expr.attr}"
            if k in env:
                return env[k], hops.get(k, ())
            if expr.value.id == "self":
                return 0, ()
        return eval_expr(expr.value, env, hops, state)
    if isinstance(expr, ast.Subscript):
        if isinstance(expr.value, ast.Name) and isinstance(expr.slice, ast.Constant):
            k = f"{expr.value.id}[{expr.slice.value!r}]"
            if k in env:
                return env[k], hops.get(k, ())
        return eval_expr(expr.value, env, hops, state)
    if isinstance(expr, ast.Await):
        return eval_expr(expr.value, env, hops, state)
    if isinstance(expr, ast.JoinedStr):
        m, h = merge_items(
            [v.value for v in expr.values if isinstance(v, ast.FormattedValue)],
            env,
            hops,
            state,
        )
        return (m & ~TAINT_SSRF if (m and _is_fixed_host_string(expr)) else m), h
    if isinstance(expr, ast.BinOp):
        m, h = merge_items((expr.left, expr.right), env, hops, state)
        return (m & ~TAINT_SSRF if (m and _is_fixed_host_string(expr)) else m), h
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        return merge_items(expr.elts, env, hops, state)
    if isinstance(expr, ast.Dict):
        return merge_items([*expr.keys, *expr.values], env, hops, state)
    if isinstance(expr, ast.IfExp):
        return _eval_ifexp(expr, env, hops, state)
    if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        return _eval_comprehension(expr.generators, expr.elt, env, hops, state)
    if isinstance(expr, ast.DictComp):
        return _eval_comprehension(expr.generators, expr.value, env, hops, state)
    if isinstance(expr, ast.Call):
        return _eval_call(expr, env, hops, state)
    if isinstance(expr, ast.Lambda):
        return 0, ()
    return merge_items(ast.iter_child_nodes(expr), env, hops, state)


def _sql_shape(call, query, state):
    if not isinstance(call.func, ast.Attribute) or call.func.attr not in _SQL_METHODS:
        return False
    receiver = call.func.value
    if isinstance(receiver, ast.Call):
        return (
            isinstance(receiver.func, ast.Attribute)
            and receiver.func.attr == "cursor"
            and _has_sql_keyword(query)
        )
    name = (dotted_name(receiver) or "").rsplit(".", 1)[-1]
    if isinstance(query, ast.Name):
        binding = state.caller.bindings.tables.bound_value(
            query, state.caller.func, module=False
        )
        query = binding[1] if binding else query
    return name in {
        "conn",
        "connection",
        "cur",
        "cursor",
        "db",
        "session",
    } and _has_sql_keyword(query)


def _http_method(call, provider, state):
    if provider in _SSRF_FUNCS:
        return provider.rsplit(".", 1)[-1]
    if not isinstance(call.func, ast.Attribute) or call.func.attr not in _SSRF_METHODS:
        return ""
    receiver = call.func.value
    if isinstance(receiver, ast.Name):
        binding = state.caller.bindings.tables.bound_value(
            receiver, state.caller.func, module=False
        )
        receiver = binding[1] if binding else None
    if isinstance(receiver, ast.Call) and state.caller.provider(
        receiver.func, candidates=_SSRF_RECEIVERS
    ):
        return call.func.attr
    return ""


def _sink_argument(call, position, names):
    if any(isinstance(arg, ast.Starred) for arg in call.args) or any(
        kw.arg is None for kw in call.keywords
    ):
        return None
    for keyword in call.keywords:
        if keyword.arg in names:
            return keyword.value
    return call.args[position] if len(call.args) > position else None


def _direct_sink(call, state):
    provider = state.caller.provider(call.func, candidates=_SINK_PROVIDERS)
    query = _sink_argument(call, 0, ("query", "sql", "statement"))
    if query is not None and _sql_shape(call, query, state):
        return (
            query,
            TAINT_SQL,
            "SKY-D211",
            "CRITICAL",
            "SQL injection via multi-hop tainted query",
        )
    command = _sink_argument(call, 0, ("args", "command"))
    if (
        command is not None
        and provider in _CMD_FUNCS
        and (provider.startswith("os.") or _shell_is_true(call))
    ):
        return (
            command,
            TAINT_CMD,
            "SKY-D212",
            "CRITICAL",
            "Command injection via multi-hop tainted shell command",
        )
    method = _http_method(call, provider, state)
    url = _sink_argument(call, int(method == "request"), ("url",))
    if method and url is not None:
        return url, TAINT_SSRF, "SKY-D216", "HIGH", "SSRF via multi-hop tainted URL"
    path = _sink_argument(call, 0, ("path", "file"))
    if path is not None and provider in _PATH_SINK_FUNCS:
        return (
            path,
            TAINT_PATH,
            "SKY-D215",
            "HIGH",
            "Path traversal via multi-hop tainted file path",
        )
    template = _sink_argument(call, 0, ("source",))
    if template is not None and provider in _SSTI_FUNCS:
        return (
            template,
            TAINT_SSTI,
            "SKY-D349",
            "CRITICAL",
            "Server-side template injection via multi-hop tainted template",
        )
    return None


def _direct_sink_hit(call, env, hops, state):
    sink = _direct_sink(call, state)
    if sink is None:
        return None
    arg, bit, rule, severity, message = sink
    mask, trail = eval_expr(arg, env, hops, state)
    if mask & bit and not _is_checked(rule, bit, call, arg, (env, hops, state)):
        return rule, severity, bit, message, trail
    return None


def _is_checked(rule, bit, call, argument, flow):
    """A check that runs before ``call`` already makes ``argument`` harmless."""
    env, hops, state = flow

    def carries_input(part):
        return bool(eval_expr(part, env, hops, state)[0] & bit)

    caller = state.caller
    return state.index.checked_arguments(caller).proves(
        rule, caller.func, call, argument, carries_input
    )


def _emit_tito_finding(
    emitted: list[dict],
    caller,
    node: ast.Call,
    info: tuple[str, str, str, tuple[str, ...], str, int, int],
) -> None:
    rid, sev, msg, chain, sink_file, sink_line, sink_col = info
    destination = (sink_file, sink_line, sink_col)
    metadata = {
        "tito_chain": list(chain),
        "sink_file": sink_file,
        "sink_line": sink_line,
    }
    if rid == "SKY-D211" and destination != (
        str(caller.path),
        node.lineno,
        node.col_offset,
    ):
        metadata[_SQL_DESTINATIONS] = [(destination, msg, chain)]
    emitted.append(
        {
            "rule_id": rid,
            "severity": sev,
            "message": f"{msg} (via {' -> '.join(chain)})",
            "file": str(caller.path),
            "line": node.lineno,
            "col": node.col_offset,
            "symbol": caller.func.name,
            "metadata": metadata,
        }
    )


def _check_callee_sinks(
    node: ast.Call,
    callee,
    env: dict[str, int],
    hops: dict[str, tuple[str, ...]],
    state: ProbeState,
) -> None:
    for sink in callee.param_sinks:
        arg_node = state.index._arg_for_param(node, callee, sink.param_idx)
        if arg_node is None:
            continue
        arg_mask, _ = eval_expr(arg_node, env, hops, state)
        chain = (state.caller.display, *sink.chain)
        if not (arg_mask & sink.required_bit) or len(chain) > 10:
            continue
        if _is_checked(
            sink.rule_id, sink.required_bit, node, arg_node, (env, hops, state)
        ):
            continue
        if state.probe_param is not None:
            state.new_sinks.append(
                SinkSummary(
                    state.probe_param,
                    sink.rule_id,
                    sink.severity,
                    sink.required_bit,
                    sink.message,
                    sink.sink_file,
                    sink.sink_line,
                    sink.sink_col,
                    chain,
                )
            )
        elif state.emitted is not None and len(chain) >= 2:
            _emit_tito_finding(
                state.emitted,
                state.caller,
                node,
                (
                    sink.rule_id,
                    sink.severity,
                    sink.message,
                    chain,
                    sink.sink_file,
                    sink.sink_line,
                    sink.sink_col,
                ),
            )


def _is_abstract_or_stub_body(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for st in func.body:
        if isinstance(st, ast.Pass):
            continue
        if (
            isinstance(st, ast.Expr)
            and isinstance(st.value, ast.Constant)
            and (st.value.value is Ellipsis or isinstance(st.value.value, str))
        ):
            continue
        if isinstance(st, ast.Raise):
            continue
        return False
    return True


def check_calls_in_node(
    expr: ast.AST,
    env: dict[str, int],
    hops: dict[str, tuple[str, ...]],
    state: ProbeState,
) -> None:
    pending = [expr]
    while pending:
        node = pending.pop()
        if isinstance(
            node,
            (
                ast.Lambda,
                ast.GeneratorExp,
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.ClassDef,
            ),
        ):
            continue
        pending.extend(reversed(list(ast.iter_child_nodes(node))))
        if not isinstance(node, ast.Call):
            continue
        callee = state.index.resolve_call(state.caller, node, state.local_classes)
        if callee is not None:
            if callee.param_sinks:
                _check_callee_sinks(node, callee, env, hops, state)
                continue
            if not _is_abstract_or_stub_body(callee.func):
                continue
        direct = _direct_sink_hit(node, env, hops, state)
        if direct is None:
            continue
        rid, sev, req_bit, msg, hop = direct
        if state.probe_param is not None:
            state.new_sinks.append(
                SinkSummary(
                    state.probe_param,
                    rid,
                    sev,
                    req_bit,
                    msg,
                    str(state.caller.path),
                    node.lineno,
                    node.col_offset,
                    (state.caller.display,),
                )
            )
        elif state.emitted is not None and hop:
            _emit_tito_finding(
                state.emitted,
                state.caller,
                node,
                (
                    rid,
                    sev,
                    msg,
                    (*hop, state.caller.display),
                    str(state.caller.path),
                    node.lineno,
                    node.col_offset,
                ),
            )
