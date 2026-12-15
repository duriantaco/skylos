"""Recognise a command line script that no outside party can feed.

Such a script runs under ``if __name__ == "__main__":``, imports only standard
library modules that cannot reach the network, a database or another process,
and is not used by any other program file of the project. Everything it reads
comes from its command line and from local files, and the person who runs it
chose both. HTML it builds is worth a review, but no attacker input was shown
to reach it."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from skylos.rules.danger.project_source import project_source_snapshot
from skylos.rules.quality._test_code import is_python_test_file

_LOCAL_MODULES = frozenset(
    {
        "__future__", "abc", "argparse", "array", "ast", "atexit", "base64",
        "bisect", "bz2", "calendar", "collections", "colorsys", "concurrent",
        "configparser", "contextlib", "copy", "csv", "dataclasses",
        "datetime", "decimal", "difflib", "enum", "errno", "fnmatch",
        "fractions", "functools", "getopt", "glob", "gzip", "hashlib",
        "heapq", "html", "io", "itertools", "json", "keyword", "locale",
        "logging", "lzma", "math", "numbers", "operator", "os", "pathlib",
        "platform", "pprint", "queue", "random", "re", "secrets", "shutil",
        "signal", "stat", "statistics", "string", "struct", "sys",
        "tempfile", "textwrap", "threading", "time", "timeit", "tomllib",
        "traceback", "types", "typing", "unicodedata", "uuid", "warnings",
        "xml.etree", "zlib", "zoneinfo",
    }
)  # fmt: skip
_OUTSIDE_MEMBERS = re.compile(
    r"__import__|__builtins__|eval|exec|stdin|modules|popen|system|fork\w*"
    r"|startfile|spawn\w*|posix_spawn\w*|exec[lv]\w*"
)
_PROMPTS = frozenset({"input", "raw_input"})
# Variables a web server sets for a CGI program, and WSGI request keys.
_GATEWAY_KEYS = re.compile(
    r"QUERY_STRING|PATH_INFO|PATH_TRANSLATED|REQUEST_URI|REQUEST_METHOD"
    r"|SCRIPT_NAME|CONTENT_(?:TYPE|LENGTH)|REMOTE_\w+|HTTP_\w*|wsgi\.\w+"
)
# What a server or a cloud platform passes to the function it calls.
_HANDLER_PARAMETERS = (
    frozenset({"event", "context"}),
    frozenset({"environ", "start_response"}),
    frozenset({"scope", "receive", "send"}),
    frozenset({"request"}),
    frozenset({"req"}),
)
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_IMPORTS = (ast.Import, ast.ImportFrom)


def runs_only_in_local_script(
    function: ast.AST, tree: ast.AST, file_path, project_root
) -> bool:
    """Every call of ``function`` starts in a script that only its command
    line and local files can feed."""
    return (
        _has_main_guard(tree)
        and _is_called_from_the_script(function, tree)
        and not any(_reads_outside_data(node) for node in ast.walk(tree))
        and _is_only_run_directly(Path(str(file_path)), project_root)
    )


def _has_main_guard(tree: ast.AST) -> bool:
    return any(
        isinstance(node, ast.If) and _is_main_test(node.test)
        for node in getattr(tree, "body", ())
    )


def _is_called_from_the_script(function: ast.AST, tree: ast.AST) -> bool:
    """Follow the calls of a top-level function up to the module's own code.
    A function nobody calls here, or one handed on as a value, may have
    callers that this file does not show."""
    callers = _callers_by_name(tree)
    names = {node.name: node for node in tree.body if isinstance(node, _FUNCTIONS)}
    pending = [function]
    seen = set()
    while pending:
        current = pending.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        found = callers.get(getattr(current, "name", None))
        if names.get(getattr(current, "name", None)) is not current or not found:
            return False
        if any(caller is _HANDED_ON for caller in found):
            return False
        pending.extend(found)
    return True


_HANDED_ON = object()


def _callers_by_name(tree: ast.AST) -> dict:
    """The top-level definition each use of a name sits in: None for the
    module's own code, ``_HANDED_ON`` for a use that is not a plain call."""
    uses: dict = {}
    for statement in getattr(tree, "body", ()):
        owner = statement if isinstance(statement, (*_FUNCTIONS, ast.ClassDef)) else None
        called = {
            id(node.func) for node in ast.walk(statement) if isinstance(node, ast.Call)
        }
        for node in ast.walk(statement):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                use = owner if id(node) in called else _HANDED_ON
                uses.setdefault(node.id, []).append(use)
    return uses


def _is_main_test(test: ast.AST) -> bool:
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return False
    if not isinstance(test.ops[0], ast.Eq):
        return False
    sides = (test.left, test.comparators[0])
    return any(isinstance(side, ast.Name) and side.id == "__name__" for side in sides) and any(
        isinstance(side, ast.Constant) and side.value == "__main__" for side in sides
    )


def _reads_outside_data(node: ast.AST) -> bool:
    if isinstance(node, _IMPORTS):
        return _imports_outside_data(node)
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str) and bool(_GATEWAY_KEYS.fullmatch(node.value))
    if isinstance(node, _FUNCTIONS):
        names = {arg.arg for arg in (*node.args.posonlyargs, *node.args.args)}
        return any(handler <= names for handler in _HANDLER_PARAMETERS)
    if isinstance(node, ast.Name):
        return node.id in _PROMPTS or bool(_OUTSIDE_MEMBERS.fullmatch(node.id))
    return isinstance(node, ast.Attribute) and bool(_OUTSIDE_MEMBERS.fullmatch(node.attr))


def _imports_outside_data(node: ast.Import | ast.ImportFrom) -> bool:
    names = [alias.name for alias in node.names]
    if isinstance(node, ast.Import):
        return not all(map(_is_local_module, names))
    return (
        bool(node.level)
        or not _is_local_module(node.module or "")
        or any(name == "*" or _OUTSIDE_MEMBERS.fullmatch(name) for name in names)
    )


def _is_local_module(dotted: str) -> bool:
    parts = dotted.split(".")
    return parts[0] in _LOCAL_MODULES or ".".join(parts[:2]) in _LOCAL_MODULES


def _is_only_run_directly(path: Path, project_root) -> bool:
    """No other program file imports or launches the script. A project that
    was not read completely proves nothing."""
    sources, complete = project_source_snapshot(project_root)
    try:
        path = path.resolve()
    except (OSError, RuntimeError):
        return False
    if not complete or path not in sources:
        return False
    mention = re.compile(rf"(?<!\w){re.escape(path.stem)}(?!\w)")
    return not any(
        _mentions(tree, mention) and not is_python_test_file(other, project_root)
        for other, tree in sources.items()
        if other != path
    )


def _mentions(tree: ast.AST, mention: re.Pattern) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, _IMPORTS):
            texts = [alias.name for alias in node.names]
            texts.append(getattr(node, "module", None) or "")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            texts = [node.value]
        else:
            continue
        if any(mention.search(text) for text in texts):
            return True
    return False
