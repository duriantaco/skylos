"""Boolean contradiction and sink-matching helpers for Python path refutation."""

from __future__ import annotations

import ast

from skylos.rules.danger._cross_file_target import dotted_name
from skylos.rules.danger._tito_guards import TAINT_CMD, TAINT_SSRF, URL_QUOTE_SANITIZERS

_MISSING = object()


def quote_bit_for_caller(fn: str, caller_summary) -> int:
    if fn in {"shlex.quote", "shlex.join"}:
        return TAINT_CMD
    if fn == "quote" and caller_summary is not None:
        imp = caller_summary.imports.get("quote")
        if imp and (imp[1] or "") == "shlex":
            return TAINT_CMD
    return TAINT_SSRF if fn in URL_QUOTE_SANITIZERS else 0


_SINK_LEAVES_BY_RULE = {
    "SKY-D211": frozenset(
        {"execute", "executemany", "executescript", "raw", "exec_driver_sql"}
    ),
    "SKY-D217": frozenset(
        {"execute", "executemany", "executescript", "raw", "exec_driver_sql"}
    ),
    "SKY-D281": frozenset(
        {"execute", "executemany", "executescript", "raw", "exec_driver_sql"}
    ),
    "SKY-D212": frozenset(
        {"system", "popen", "run", "Popen", "call", "check_output", "check_call"}
    ),
    "SKY-D203": frozenset(
        {"system", "popen", "run", "Popen", "call", "check_output", "check_call"}
    ),
    "SKY-D209": frozenset({"run", "Popen", "call", "check_output", "check_call"}),
    "SKY-D235": frozenset(
        {"system", "popen", "run", "Popen", "call", "check_output", "check_call"}
    ),
    "SKY-D215": frozenset(
        {
            "open",
            "Path",
            "remove",
            "unlink",
            "rmtree",
            "read_text",
            "read_bytes",
            "write_text",
            "write_bytes",
            "send_file",
            "FileResponse",
        }
    ),
    "SKY-D216": frozenset(
        {"get", "post", "put", "delete", "head", "patch", "request", "urlopen"}
    ),
    "SKY-D230": frozenset({"redirect", "RedirectResponse", "HttpResponseRedirect"}),
    "SKY-D201": frozenset({"eval"}),
    "SKY-D202": frozenset({"exec"}),
    "SKY-D349": frozenset({"Template", "render_template_string", "from_string"}),
    "SKY-D228": frozenset(
        {
            "Markup",
            "mark_safe",
            "HttpResponse",
            "HTMLResponse",
            "make_response",
            "Response",
        }
    ),
    "SKY-D226": frozenset({"Markup", "mark_safe", "SafeString"}),
}
_PATH_METHOD_RECV_LEAVES = frozenset(
    {"read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink"}
)
_PATH_MODULE_RECVS = frozenset(
    {
        "os",
        "io",
        "codecs",
        "builtins",
        "shutil",
        "tarfile",
        "zipfile",
        "posixpath",
        "ntpath",
    }
)
_HTTP_NON_CLIENT_RECV = frozenset(
    {
        "args",
        "form",
        "headers",
        "cookies",
        "files",
        "values",
        "params",
        "query_params",
        "path_params",
        "query",
        "body",
        "data",
        "json",
        "environ",
        "env",
        "meta",
        "META",
        "GET",
        "POST",
        "COOKIES",
        "HEADERS",
        "config",
        "settings",
        "ctx",
        "context",
        "request",
        "req",
        "cache",
        "store",
        "db",
        "dict",
        "map",
        "payload",
        "obj",
    }
)
_HTTP_CLIENT_HINTS = (
    "http",
    "client",
    "session",
    "requests",
    "httpx",
    "aiohttp",
    "urllib",
    "sess",
    "api",
)
_SUBPROCESS_LEAVES = frozenset({"run", "Popen", "call", "check_output", "check_call"})
_OS_CMD_LEAVES = frozenset({"system", "popen"})


def _const_val(node: ast.AST, consts: dict[str, object]) -> object:
    if isinstance(node, ast.Constant):
        return node.value
    return consts.get(node.id, _MISSING) if isinstance(node, ast.Name) else _MISSING


def _eval_compare_bool(test: ast.Compare, consts: dict[str, object]) -> bool | None:
    if len(test.ops) != 1 or len(test.comparators) != 1:
        return None
    lv, rv = _const_val(test.left, consts), _const_val(test.comparators[0], consts)
    if lv is _MISSING or rv is _MISSING:
        return None
    op = test.ops[0]
    if isinstance(op, ast.Eq):
        return lv == rv
    if isinstance(op, ast.NotEq):
        return lv != rv
    if lv is None or rv is None or type(lv) is bool or type(rv) is bool:
        if isinstance(op, ast.Is):
            return lv is rv
        if isinstance(op, ast.IsNot):
            return lv is not rv
    return None


def _eval_boolop(test: ast.BoolOp, consts: dict[str, object]) -> bool | None:
    vals = [eval_simple_bool(v, consts) for v in test.values]
    if isinstance(test.op, ast.And):
        return (
            False
            if any(v is False for v in vals)
            else (True if all(v is True for v in vals) else None)
        )
    if isinstance(test.op, ast.Or):
        return (
            True
            if any(v is True for v in vals)
            else (False if all(v is False for v in vals) else None)
        )
    return None


def eval_simple_bool(test: ast.AST, consts: dict[str, object]) -> bool | None:
    if isinstance(test, ast.Constant) and isinstance(test.value, bool):
        return test.value
    if (
        isinstance(test, ast.Name)
        and test.id in consts
        and isinstance(consts[test.id], bool)
    ):
        return bool(consts[test.id])
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inner = eval_simple_bool(test.operand, consts)
        return (not inner) if inner is not None else None
    if isinstance(test, ast.BoolOp):
        return _eval_boolop(test, consts)
    return _eval_compare_bool(test, consts) if isinstance(test, ast.Compare) else None


def cond_is_contradicted(test: ast.AST, exited: dict[str, set[str]]) -> bool:
    if ast.unparse(test) in exited:
        return True
    return (
        isinstance(test, ast.BoolOp)
        and isinstance(test.op, ast.And)
        and any(ast.unparse(v) in exited for v in test.values)
    )


def record_exit_const(test: ast.AST, consts: dict[str, object]) -> None:
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and len(test.comparators) == 1
    ):
        if (
            isinstance(test.ops[0], (ast.NotEq, ast.IsNot))
            and isinstance(test.left, ast.Name)
            and isinstance(test.comparators[0], ast.Constant)
        ):
            consts[test.left.id] = test.comparators[0].value


def _call_primary_arg(call: ast.Call, leaf: str, rule_id: str) -> ast.AST | None:
    if (
        rule_id == "SKY-D215"
        and leaf in _PATH_METHOD_RECV_LEAVES
        and isinstance(call.func, ast.Attribute)
    ):
        recv_name = (dotted_name(call.func.value) or "").rsplit(".", 1)[-1]
        if recv_name not in _PATH_MODULE_RECVS:
            return call.func.value
    if rule_id == "SKY-D234" and leaf == "setattr" and len(call.args) >= 2:
        return call.args[1]
    if rule_id in {"SKY-D216", "SKY-D230"}:
        if leaf == "request" and len(call.args) >= 2:
            return call.args[1]
        if call.args:
            return call.args[0]
        return next(
            (kw.value for kw in call.keywords if kw.arg in {"url", "location"}), None
        )
    if call.args:
        return call.args[0]
    return next(
        (
            kw.value
            for kw in call.keywords
            if kw.arg in {"args", "cmd", "file", "path", "sql", "query"}
        ),
        None,
    )


def _is_http_sink_call(call: ast.Call, leaf: str) -> bool:
    if leaf == "urlopen":
        return True
    if not isinstance(call.func, ast.Attribute):
        return False
    recv_name = dotted_name(call.func.value) or ""
    recv_leaf = recv_name.rsplit(".", 1)[-1]
    if recv_leaf in _HTTP_NON_CLIENT_RECV:
        return False
    low = recv_leaf.lower()
    return any(h in low for h in _HTTP_CLIENT_HINTS)


def _is_cmd_sink_call(call: ast.Call, leaf: str) -> bool:
    if isinstance(call.func, ast.Name):
        return True
    if not isinstance(call.func, ast.Attribute):
        return False
    recv = (dotted_name(call.func.value) or "").lower()
    if leaf in _OS_CMD_LEAVES:
        return recv in {"os", "posix", "nt"} or recv.endswith(".os")
    if leaf in _SUBPROCESS_LEAVES:
        return "subprocess" in recv or recv in {"sp", "subproc", "proc"}
    return False


def _is_path_sink_call(
    call: ast.Call, leaf: str, parent_map: dict[int, ast.AST]
) -> bool:
    if leaf == "Path":
        parent = parent_map.get(id(call))
        if isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Div):
            return False
        if isinstance(parent, ast.Attribute):
            return False
    return True


def calls_at_site(node, line, col):
    calls = [
        call
        for call in ast.walk(node)
        if isinstance(call, ast.Call) and (line is None or call.lineno == line)
    ]
    if col is None:
        return calls
    return [
        call
        for call in calls
        if col == call.col_offset or col == getattr(call.func, "col_offset", -1)
    ]


def sink_arg_node(
    node: ast.AST, rule_id: str, *, line=None, col=None
) -> ast.AST | None:
    if (
        rule_id in {"SKY-D226", "SKY-D228"}
        and isinstance(node, ast.Return)
        and node.value is not None
    ):
        if not any(isinstance(part, ast.Call) for part in ast.walk(node.value)):
            return (
                node.value
                if col in {None, node.col_offset, node.value.col_offset}
                else None
            )
    expected = _SINK_LEAVES_BY_RULE.get(rule_id)
    if expected is None:
        return None
    parent_map = {
        id(child): parent
        for parent in ast.walk(node)
        for child in ast.iter_child_nodes(parent)
    }
    args = []
    for call in calls_at_site(node, line, None):
        leaf = (
            call.func.attr
            if isinstance(call.func, ast.Attribute)
            else dotted_name(call.func)
        )
        if leaf not in expected or not _is_rule_sink_call(
            call, leaf, rule_id, parent_map
        ):
            continue
        arg = _call_primary_arg(call, leaf, rule_id)
        if arg is None:
            continue
        if col is None or col in {
            call.col_offset,
            call.func.col_offset,
            arg.col_offset,
        }:
            args.append(arg)
    return args[0] if len(args) == 1 else None


def _is_rule_sink_call(call, leaf, rule_id, parent_map):
    if rule_id == "SKY-D216":
        return _is_http_sink_call(call, leaf)
    if rule_id == "SKY-D212":
        return _is_cmd_sink_call(call, leaf)
    if rule_id == "SKY-D215":
        return _is_path_sink_call(call, leaf, parent_map)
    return True


def cross_file_call_refutes(stmt, site, ctx, expr_bits_fn):
    if ctx.tito_index is None or ctx.caller_summary is None:
        return None
    calls = calls_at_site(stmt, site.line, site.col)
    if len(calls) != 1:
        return None
    call = calls[0]
    callee = ctx.tito_index.resolve_call(ctx.caller_summary, call, ctx.local_classes)
    if callee is None:
        return None
    matching = [sink for sink in callee.param_sinks if sink.rule_id == site.rule_id]
    if not matching:
        return None
    if all(
        (arg := ctx.tito_index._arg_for_param(call, callee, sink.param_idx)) is not None
        and (expr_bits_fn(arg, ctx) & sink.required_bit) == sink.required_bit
        for sink in matching
    ):
        return "param_selective_caller_safe_arg"
    return None


def names_in_node(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def assigned_targets(stmt: ast.stmt) -> set[str]:
    if isinstance(stmt, ast.Assign):
        return {n for t in stmt.targets for n in names_in_node(t)}
    if isinstance(stmt, (ast.AugAssign, ast.AnnAssign)):
        return names_in_node(stmt.target)
    return set()


def all_mutated_in_subtree(stmt: ast.AST) -> set[str]:
    mut: set[str] = set()
    for sub in ast.walk(stmt):
        if isinstance(sub, ast.Name) and isinstance(sub.ctx, (ast.Store, ast.Del)):
            mut.add(sub.id)
        elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            mut.add(sub.name)
        elif isinstance(sub, ast.Import):
            mut.update(
                alias.asname or alias.name.split(".", 1)[0] for alias in sub.names
            )
        elif isinstance(sub, ast.ImportFrom):
            mut.update(alias.asname or alias.name for alias in sub.names)
        elif isinstance(sub, ast.ExceptHandler) and sub.name:
            mut.add(sub.name)
        elif isinstance(sub, (ast.MatchAs, ast.MatchStar)) and sub.name:
            mut.add(sub.name)
        elif (
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Attribute)
            and isinstance(sub.func.value, ast.Name)
            and sub.func.attr
            in {
                "append",
                "extend",
                "insert",
                "add",
                "update",
                "setdefault",
                "pop",
                "clear",
                "remove",
            }
        ):
            mut.add(sub.func.value.id)
    return mut


def match_pattern_is_const(pat: ast.pattern) -> bool:
    if isinstance(pat, ast.MatchValue) and isinstance(pat.value, ast.Constant):
        value = pat.value.value
        return type(value) is int or (
            isinstance(value, str)
            and bool(value)
            and all(
                char.isascii() and (char.isalnum() or char in "-_") for char in value
            )
        )
    if isinstance(pat, ast.MatchOr):
        return bool(pat.patterns) and all(
            match_pattern_is_const(p) for p in pat.patterns
        )
    return False


def module_const_scalars(tree: ast.Module) -> dict[str, object]:
    consts: dict[str, object] = {}
    mutated: set[str] = set()
    for stmt in tree.body:
        tgt: ast.AST | None = None
        val: ast.AST | None = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            tgt, val = stmt.targets[0], stmt.value
        elif isinstance(stmt, ast.AnnAssign):
            tgt, val = stmt.target, stmt.value
        if isinstance(tgt, ast.Name) and val is not None:
            if isinstance(val, ast.Constant) and tgt.id not in mutated:
                consts[tgt.id] = val.value
            else:
                mutated.add(tgt.id)
                consts.pop(tgt.id, None)
    return consts
