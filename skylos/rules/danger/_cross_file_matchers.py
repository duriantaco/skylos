"""Direct sink matching for cross-file Python analysis."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, replace
from functools import cached_property
from pathlib import Path

from skylos.rules.danger._cross_file_target import dotted_name
from skylos.rules.danger._literal_tables import LiteralTables
from skylos.rules.danger.builtin_bindings import builtin_references
from skylos.rules.danger.cfg_taint import (
    SAFE_URL_ALLOWLISTED,
    TAINT_ALL,
    TAINT_CMD,
    TAINT_SQL,
    TAINT_SSRF,
    FunctionTaintResult,
)
from skylos.rules.danger.checked_arguments import CheckedArguments
from skylos.rules.danger.danger_net.ssrf_flow import (
    _HTTP_CONTEXT_CLIENTS,
    _literal_url_prefix,
)
from skylos.rules.danger.danger_sql.sql_flow import DB_RECEIVER_NAMES, _has_sql_keyword
from skylos.rules.danger.untrusted_sources import UntrustedSourceIndex
from skylos.security.receiver_resolution import ReceiverResolver

_SQL_METHODS = frozenset(
    {
        "execute",
        "executemany",
        "executescript",
        "fetch",
        "fetchrow",
        "fetchval",
        "fetchall",
        "fetchone",
        "raw",
    }
)
_SQL_WRAPPER_FUNCS = frozenset(
    {"sqlalchemy.text", "sqlalchemy.sql.text", "django.db.models.expressions.RawSQL"}
)
_SHELL_CALLS = frozenset(
    {
        "os.system",
        "os.popen",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "asyncio.create_subprocess_shell",
        "asyncio.subprocess.create_subprocess_shell",
    }
)
_SUBPROCESS_CALLS = frozenset(
    {
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.Popen",
    }
)
_HTTP_METHODS = frozenset(
    {"get", "post", "put", "delete", "patch", "head", "options", "request"}
)
_HTTP_FUNCTIONS = frozenset(
    {
        f"{module}.{method}"
        for module in ("requests", "requests.api", "httpx")
        for method in _HTTP_METHODS
    }
    | {"aiohttp.request", "aiohttp.client.request"}
)
_URL_OPEN = frozenset({"urllib.request.urlopen", "urllib.request.urlretrieve"})
_SSTI_FUNCS = {
    "flask.render_template_string": "source",
    "jinja2.Template": "source",
    "jinja2.environment.Template": "source",
    "mako.template.Template": "text",
    "tornado.template.Template": "template_string",
    "django.template.Template": "template_string",
    "django.template.base.Template": "template_string",
    "chameleon.PageTemplate": "body",
}
_FIXED_HOST_RE = re.compile(
    r"(?i)^https?://(?:[a-z0-9.-]+|\[[0-9a-f:]+\])(?::[0-9]+)?[/?#]"
)
_FIXED_COMMAND_RE = re.compile(r"^[a-zA-Z0-9_./-]+[ \t]+$")
_SHELL_PROGS = frozenset(
    {"sh", "bash", "dash", "zsh", "ksh", "cmd", "powershell", "pwsh"}
)
_DYNAMIC_EXEC = {"eval": "SKY-D201", "exec": "SKY-D202"}


@dataclass(frozen=True)
class SinkHit:
    rule_id: str
    severity: str
    message: str
    chain: tuple[str, ...]
    destination: tuple[str, int, int] | None = None


@dataclass
class FuncState:
    func: ast.FunctionDef | ast.AsyncFunctionDef
    tables: LiteralTables
    sources: UntrustedSourceIndex
    flow: FunctionTaintResult
    path: Path
    project_root: Path
    project_modules: dict
    checked_arguments: CheckedArguments

    @cached_property
    def receiver_resolver(self):
        return ReceiverResolver(self.tables.tree, self.path, self.project_root)

    def resolved(self, expr):
        name = dotted_name(expr)
        if name is None:
            return ""
        imported = self.sources.resolved_import(self.func, name) or ""
        if imported.split(".", 1)[0] in self.project_modules:
            return ""
        return imported

    def tainted(self, expr, call, mask=TAINT_ALL):
        if expr is None:
            return False
        return self.flow.expr_is_tainted_for(expr, call, mask) is True

    def resolves_builtin_runner(self, call):
        if not isinstance(call.func, ast.Name) or call.func.id not in _DYNAMIC_EXEC:
            return False
        references = builtin_references(
            self.tables.tree, (call.func.id,), isolated_code_calls=frozenset({id(call)})
        )
        return id(call.func) in references


def _argument(call, name, pos=0):
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    if len(call.args) > pos and not isinstance(call.args[pos], ast.Starred):
        return call.args[pos]
    return None


def _shell_kw_true(call):
    return any(
        kw.arg == "shell"
        and isinstance(kw.value, ast.Constant)
        and kw.value.value is True
        for kw in call.keywords
    )


def _literal_shell_name(expr):
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value.rsplit("/", 1)[-1].lower().removesuffix(".exe")
    return ""


def _argv_list_injectable(arg, state, call):
    if not isinstance(arg, (ast.List, ast.Tuple)) or not arg.elts:
        return False
    if state.tainted(arg.elts[0], call):
        return True
    if len(arg.elts) < 3 or _literal_shell_name(arg.elts[0]) not in _SHELL_PROGS:
        return False
    flag = arg.elts[1]
    if isinstance(flag, ast.Constant) and str(flag.value).lower() in {
        "-c",
        "/c",
        "-command",
    }:
        return _shell_command_tainted(arg.elts[2], state, call)
    return False


def _shell_command_tainted(arg, state, call):
    if isinstance(arg, ast.JoinedStr) and len(arg.values) == 2:
        prefix, hole = arg.values
        if (
            isinstance(prefix, ast.Constant)
            and isinstance(prefix.value, str)
            and _FIXED_COMMAND_RE.fullmatch(prefix.value)
            and isinstance(hole, ast.FormattedValue)
            and hole.conversion == -1
            and hole.format_spec is None
        ):
            return state.tainted(arg, call, TAINT_CMD)
    return state.tainted(arg, call)


def _check_cmd_or_exec_sink(call, resolved, state):
    arg = _argument(call, "args")
    if state.resolves_builtin_runner(call) and state.tainted(arg, call):
        label = call.func.id
        return SinkHit(
            _DYNAMIC_EXEC[label],
            "CRITICAL",
            f"Cross-file untrusted input reaches `{label}()`.",
            (label,),
        )
    if resolved in _SHELL_CALLS and _shell_command_tainted(arg, state, call):
        return SinkHit(
            "SKY-D212",
            "CRITICAL",
            f"Cross-file command injection reaching `{resolved}()`.",
            (resolved,),
        )
    if resolved in _SUBPROCESS_CALLS and (
        (_shell_kw_true(call) and _shell_command_tainted(arg, state, call))
        or _argv_list_injectable(arg, state, call)
    ):
        return SinkHit(
            "SKY-D212",
            "CRITICAL",
            f"Cross-file command injection reaching `{resolved}()`.",
            (resolved,),
        )
    return None


def _http_constructor(expr, state):
    if not isinstance(expr, ast.Call):
        return False
    return state.resolved(expr.func) in _HTTP_CONTEXT_CLIENTS


def _http_method(call, resolved, state):
    method = resolved.rsplit(".", 1)[-1]
    if resolved in _HTTP_FUNCTIONS or resolved in _URL_OPEN:
        return method
    if not isinstance(call.func, ast.Attribute) or call.func.attr not in _HTTP_METHODS:
        return ""
    receiver = call.func.value
    if isinstance(receiver, ast.Name):
        binding = state.tables.bound_value(receiver, state.func, module=False)
        receiver = (
            binding[1]
            if binding is not None
            else state.tables.context_value(receiver.id, call, state.func)
        )
    return call.func.attr if _http_constructor(receiver, state) else ""


def _is_unpinned_ssrf_url(arg, call, state):
    if not state.tainted(arg, call):
        return False
    prefix, _ = _literal_url_prefix(arg)
    if _FIXED_HOST_RE.match(prefix):
        return False
    if state.checked_arguments.proves("SKY-D216", state.func, call, arg):
        return False
    fact = state.flow.expr_fact_at(arg, call)
    return fact is not None and (
        fact.is_tainted_for(TAINT_SSRF) or not (fact.safe_flags & SAFE_URL_ALLOWLISTED)
    )


def _check_ssti_or_ssrf_sink(call, qn, resolved, state):
    if resolved in _SSTI_FUNCS:
        arg = _argument(call, _SSTI_FUNCS[resolved])
        if state.tainted(arg, call) and not state.tables.finite_string_lookup(
            arg, state.func
        ):
            return SinkHit(
                "SKY-D349",
                "CRITICAL",
                f"Cross-file SSTI: untrusted input reaches `{resolved}()`.",
                (resolved,),
            )
    method = _http_method(call, resolved, state)
    if method and _is_unpinned_ssrf_url(
        _argument(call, "url", 1 if method == "request" else 0), call, state
    ):
        return SinkHit(
            "SKY-D216",
            "CRITICAL",
            f"Cross-file SSRF: untrusted URL reaches `{qn}()`.",
            (qn,),
        )
    return None


def _sql_receiver_is_supported(call, query, state):
    proof = state.receiver_resolver.resolve_call(call)
    effect = proof["effects"]["database"]
    if proof["status"] == "resolved" and effect != "unknown":
        return effect != "none"
    receiver = dotted_name(call.func.value) or ""
    if isinstance(query, ast.Name):
        binding = state.tables.bound_value(query, state.func, module=False)
        query = binding[1] if binding else query
    return receiver.rsplit(".", 1)[
        -1
    ].lower() in DB_RECEIVER_NAMES and _has_sql_keyword(query)


def _check_sql_sink(call, qn, resolved, state):
    method = isinstance(call.func, ast.Attribute) and call.func.attr in _SQL_METHODS
    if not method and resolved not in _SQL_WRAPPER_FUNCS:
        return None
    query = _argument(call, "query") or _argument(call, "sql")
    if not state.tainted(query, call, TAINT_SQL):
        return None
    if resolved in _SQL_WRAPPER_FUNCS or _sql_receiver_is_supported(call, query, state):
        return SinkHit(
            "SKY-D211",
            "CRITICAL",
            f"Cross-file SQL injection: untrusted input reaches `{qn}()`.",
            (qn,),
        )
    return None


def check_direct_sink(call: ast.Call, state: FuncState) -> SinkHit | None:
    qn = dotted_name(call.func) or getattr(call.func, "attr", "")
    resolved = state.resolved(call.func)
    hit = (
        _check_cmd_or_exec_sink(call, resolved, state)
        or _check_ssti_or_ssrf_sink(call, qn, resolved, state)
        or _check_sql_sink(call, qn, resolved, state)
    )
    if hit is None:
        return None
    return replace(hit, destination=(str(state.path), call.lineno, call.col_offset))
