"""Additional conservative JS/TS quality signals (Q401, Q406, Q410, L003)."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from skylos.constants import get_non_library_dir_kind
from skylos.core.test_paths import is_test_source_file

from ._pattern_imports import node_text as _text
from .js_module_names import JsModuleNames, call_arguments, unwrap

_IDENT = "identifier"
_MEMBER_EXPR = "member_expression"
_CALL_EXPR = "call_expression"
_FIELD_FN = "function"
_FIELD_OBJ = "object"
_FIELD_PROP = "property"
_NODE_PREFIX = "node:"

_FUNC_NODES = frozenset(
    {
        "arrow_function",
        _FIELD_FN,
        "function_declaration",
        "function_expression",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
    }
)
_BLOCKING_MODULES: dict[str, frozenset[str]] = {
    "fs": frozenset(
        {
            "readFileSync",
            "writeFileSync",
            "appendFileSync",
            "readdirSync",
            "statSync",
            "lstatSync",
            "copyFileSync",
            "rmSync",
            "unlinkSync",
            "mkdirSync",
        }
    ),
    "child_process": frozenset({"execSync", "execFileSync", "spawnSync"}),
    "crypto": frozenset({"pbkdf2Sync", "scryptSync", "generateKeyPairSync"}),
    "zlib": frozenset(
        {
            "gzipSync",
            "gunzipSync",
            "deflateSync",
            "inflateSync",
            "brotliCompressSync",
            "brotliDecompressSync",
        }
    ),
}
_SYNC_SKIP_DIRS = frozenset(
    {"bin", "cli", "scripts", "script", "tools", "test", "tests", "__tests__"}
)
_SYNC_SKIP_STEMS = frozenset({"cli", "build", "setup", "config"})
_EFFECT_HOOKS = frozenset({"useEffect", "useLayoutEffect"})
_REACT_MODULES = frozenset({"react", "preact/hooks", "preact/compat"})
_KNOWN_ASYNC_GLOBALS = frozenset({"fetch"})
_KNOWN_PROMISE_METHODS = frozenset({"all", "race", "allSettled", "any"})
_BLOCKING_MEMBERS = frozenset().union(*_BLOCKING_MODULES.values())
_FS_PROMISE_METHODS = frozenset(
    {
        "access",
        "appendFile",
        "chmod",
        "chown",
        "copyFile",
        "cp",
        "link",
        "lstat",
        "mkdir",
        "mkdtemp",
        "open",
        "opendir",
        "readFile",
        "readdir",
        "readlink",
        "realpath",
        "rename",
        "rm",
        "rmdir",
        "stat",
        "symlink",
        "truncate",
        "unlink",
        "utimes",
        "writeFile",
    }
)


@dataclass(frozen=True)
class _ScanEnv:
    root: object
    source: bytes
    file_path: str
    check_blocking: bool
    check_comparisons: bool
    async_names: set[str]

    @cached_property
    def names(self) -> JsModuleNames:
        from .danger import _JsBindings

        return JsModuleNames(self.source, _JsBindings(self.root, self.source))


def _is_cli_or_test(file_path: str, source: bytes) -> bool:
    if source.startswith(b"#!") or is_test_source_file(file_path):
        return True
    lower = str(file_path).replace("\\", "/").lower()
    if ".config." in lower or get_non_library_dir_kind(file_path) in {
        "test",
        "script",
        "cli",
    }:
        return True
    parts = [p for p in lower.split("/") if p]
    return (
        any(p in _SYNC_SKIP_DIRS for p in parts[:-1])
        or Path(lower).stem in _SYNC_SKIP_STEMS
    )


def _is_async(node) -> bool:
    return any(child.type == "async" for child in node.children)


def _is_async_callable(node) -> bool:
    from .quality_signals import _is_async_function

    return node is not None and _is_async_function(node)


def _value_import(declared) -> bool:
    while declared is not None:
        if any(child.type == "type" for child in declared.children):
            return False
        if declared.type in {"import_statement", "import_require_clause"}:
            return True
        declared = declared.parent
    return False


def _can_reference_import(node, names: JsModuleNames) -> bool:
    binding = names.binding(node)
    if binding is None:
        return False
    kind, _, _, _, declared = binding
    if kind == "import":
        return _value_import(declared)
    return declared.end_byte < node.start_byte


def _inline_required_module(node, names: JsModuleNames) -> str | None:
    if node is None or node.type != _CALL_EXPR:
        return None
    callee = node.child_by_field_name(_FIELD_FN)
    args = call_arguments(node)
    if (
        callee is not None
        and callee.type == _IDENT
        and names.text(callee) == "require"
        and names.is_global_at(callee)
        and len(args) == 1
    ):
        return names.string(args[0])
    return None


def _module_access(node, names: JsModuleNames) -> tuple[str, str] | None:
    node = unwrap(node)
    if node is None:
        return None
    if node.type == _IDENT:
        return (
            names.invoked_member(node) if _can_reference_import(node, names) else None
        )
    if node.type != _MEMBER_EXPR:
        return None
    obj = unwrap(node.child_by_field_name(_FIELD_OBJ))
    if obj is not None and obj.type == _IDENT:
        return names.invoked_member(node) if _can_reference_import(obj, names) else None
    prop = node.child_by_field_name(_FIELD_PROP)
    module = _inline_required_module(obj, names)
    return (
        (module, names.text(prop)) if module is not None and prop is not None else None
    )


def _blocking_label(fn, env: _ScanEnv) -> str | None:
    if fn is None:
        return None
    if fn.type == _MEMBER_EXPR:
        prop = fn.child_by_field_name(_FIELD_PROP)
        if prop is None or _text(prop, env.source) not in _BLOCKING_MEMBERS:
            return None
    identity = _module_access(fn, env.names)
    if identity is None:
        return None
    module, member = identity
    module = module.removeprefix(_NODE_PREFIX)
    return f"{module}.{member}" if member in _BLOCKING_MODULES.get(module, ()) else None


def _finding(
    rule_id: str, severity: str, message: str, env: _ScanEnv, node, name: str = ""
) -> dict:
    return {
        "rule_id": rule_id,
        "kind": "quality",
        "severity": severity,
        "message": message,
        "file": str(env.file_path),
        "basename": Path(env.file_path).name,
        "line": node.start_point[0] + 1,
        "col": node.start_point[1],
        "name": name,
        "simple_name": name,
    }


def _check_effect(call, fn, env: _ScanEnv) -> dict | None:
    args = call_arguments(call)
    if not args or not _is_async_callable(unwrap(args[0])):
        return None
    identity = _module_access(fn, env.names)
    if identity is None:
        return None
    module, hook = identity
    if module not in _REACT_MODULES or hook not in _EFFECT_HOOKS:
        return None
    return _finding(
        "SKY-Q406",
        "MEDIUM",
        f"Async callback passed directly to '{hook}()' returns a Promise instead of a cleanup function.",
        env,
        args[0],
        hook,
    )


def _local_async_call(fn, env: _ScanEnv) -> bool:
    name = _text(fn, env.source)
    if name in _KNOWN_ASYNC_GLOBALS and env.names.is_global_at(fn):
        return True
    if name not in env.async_names:
        return False
    binding = env.names.binding(fn)
    if binding is None:
        return False
    kind, value, _, _, declared = binding
    if kind == "declaration":
        return _is_async_callable(declared.parent)
    return declared.end_byte < fn.start_byte and _is_async_callable(unwrap(value))


def _async_member_call(fn, env: _ScanEnv) -> bool:
    obj = unwrap(fn.child_by_field_name(_FIELD_OBJ))
    prop = fn.child_by_field_name(_FIELD_PROP)
    if obj is None or prop is None:
        return False
    member = _text(prop, env.source)
    if (
        member in _KNOWN_PROMISE_METHODS
        and obj.type == _IDENT
        and _text(obj, env.source) == "Promise"
    ):
        return env.names.is_global_at(obj)
    if member not in _FS_PROMISE_METHODS:
        return False
    identity = _module_access(obj, env.names)
    return identity in {
        ("fs", "promises"),
        ("node:fs", "promises"),
        ("fs/promises", "*"),
        ("node:fs/promises", "*"),
    }


def _async_callee(expr, env: _ScanEnv) -> str | None:
    expr = unwrap(expr)
    if expr is None or expr.type != _CALL_EXPR:
        return None
    fn = unwrap(expr.child_by_field_name(_FIELD_FN))
    if fn is None:
        return None
    if fn.type == _IDENT and _local_async_call(fn, env):
        return _text(fn, env.source)
    if fn.type == _MEMBER_EXPR and _async_member_call(fn, env):
        return _text(fn, env.source)
    return None


def _check_return(node, env: _ScanEnv) -> dict | None:
    expr = next(
        (child for child in node.named_children if child.type != "comment"), None
    )
    callee = _async_callee(expr, env)
    if callee is None:
        return None
    return _finding(
        "SKY-Q410",
        "MEDIUM",
        f"Returning unawaited async call '{callee}()' inside 'try' lets rejections bypass 'catch'; use 'return await'.",
        env,
        node,
        callee,
    )


def _is_nan_expr(node, text: str, env: _ScanEnv) -> bool:
    if node.type == _IDENT and text == "NaN":
        return env.names.is_global_at(node)
    if node.type != _MEMBER_EXPR or text != "Number.NaN":
        return False
    obj = node.child_by_field_name(_FIELD_OBJ)
    return obj is not None and env.names.is_global_at(obj)


def _comparison_parts(node, source: bytes):
    operator = node.child_by_field_name("operator")
    op = _text(operator, source) if operator is not None else ""
    if op not in {"==", "!=", "===", "!=="}:
        return None
    left = unwrap(node.child_by_field_name("left"))
    right = unwrap(node.child_by_field_name("right"))
    if left is None or right is None:
        return None
    return op, left, right


def _same_lexical_value(left, right, lhs: str, rhs: str, env: _ScanEnv) -> bool:
    return (
        lhs == rhs
        and left.type == right.type
        and (
            left.type == "this"
            or (left.type == _IDENT and env.names.binding(left) is not None)
        )
    )


def _check_comparison(node, env: _ScanEnv) -> dict | None:
    comparison = _comparison_parts(node, env.source)
    if comparison is None:
        return None
    op, left, right = comparison
    lhs, rhs = _text(left, env.source), _text(right, env.source)
    if _is_nan_expr(left, lhs, env) or _is_nan_expr(right, rhs, env):
        outcome = "true" if "!" in op else "false"
        return _finding(
            "SKY-L003",
            "MEDIUM",
            f"Comparison with NaN ('{lhs} {op} {rhs}') is always {outcome}; use Number.isNaN().",
            env,
            node,
        )
    if op in {"===", "=="} and _same_lexical_value(left, right, lhs, rhs, env):
        return _finding(
            "SKY-L003",
            "MEDIUM",
            f"Redundant self-comparison '{lhs} {op} {rhs}' is always true (unless NaN).",
            env,
            node,
        )
    return None


def _check_call(node, in_async: bool, env: _ScanEnv) -> list[dict]:
    fn = node.child_by_field_name(_FIELD_FN)
    findings = []
    hook = _check_effect(node, fn, env)
    if hook is not None:
        findings.append(hook)
    if in_async and env.check_blocking:
        label = _blocking_label(fn, env)
        if label is not None:
            findings.append(
                _finding(
                    "SKY-Q401",
                    "HIGH",
                    f"Synchronous blocking call '{label}()' inside async function blocks the Node.js event loop.",
                    env,
                    node,
                    label,
                )
            )
    return findings


def _node_findings(node, in_async: bool, caught: bool, env: _ScanEnv):
    if node.type == _CALL_EXPR:
        return _check_call(node, in_async, env)
    hit = None
    if node.type == "return_statement" and in_async and caught:
        hit = _check_return(node, env)
    elif node.type == "binary_expression" and env.check_comparisons:
        hit = _check_comparison(node, env)
    return (hit,) if hit is not None else ()


def _try_body_with_catch(node):
    if node.type == "try_statement" and node.child_by_field_name("handler") is not None:
        return node.child_by_field_name("body")
    return None


def scan_extra_quality_signals(
    root_node,
    source: bytes,
    file_path: str,
    async_binding_names: set[str],
) -> list[dict]:
    if root_node is None or root_node.has_error:
        return []
    env = _ScanEnv(
        root_node,
        source,
        file_path,
        b"Sync" in source and not _is_cli_or_test(file_path, source),
        not is_test_source_file(file_path),
        async_binding_names,
    )
    findings: list[dict] = []
    stack = [(root_node, False, False)]
    while stack:
        node, in_async, caught = stack.pop()
        if node.type in _FUNC_NODES:
            in_async, caught = _is_async(node), False
        findings.extend(_node_findings(node, in_async, caught, env))
        # A catch belongs to its try body. A return is visited once, even when
        # several enclosing catches could handle an awaited rejection.
        protected = _try_body_with_catch(node)
        stack.extend(
            (child, in_async, caught or child == protected)
            for child in reversed(node.named_children)
        )
    return findings
