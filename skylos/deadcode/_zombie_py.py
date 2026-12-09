"""Python AST extractor for test-only zombie dead code analysis."""

from __future__ import annotations

import ast
from pathlib import Path

import tomllib

from skylos.analysis.ast_cache import MODE_IGNORE, load_python_module
from skylos.deadcode._reachability_bindings import bound_names
from skylos.deadcode._zombie_common import (
    KIND_CLASS,
    KIND_FUNCTION,
    KIND_METHOD,
    LANG_PYTHON,
    ExtractedProject,
    ProdSymbol,
    is_test_file,
    read_text_safe,
    rel_str,
)
from skylos.rules.danger.cfg_taint import _dotted_name

_PY_ROUTE_ATTRS = frozenset(
    {
        "route",
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "options",
        "head",
        "websocket",
        "api_route",
        "middleware",
        "before_request",
        "after_request",
        "command",
        "task",
        "shared_task",
        "receiver",
        "validator",
        "field_validator",
        "model_validator",
        "fixture",
        "hookimpl",
        "on_event",
        "exception_handler",
        "register",
        "callback",
    }
)
_PY_NON_ROOT_DEC_NAMES = frozenset(
    {
        "staticmethod",
        "classmethod",
        "property",
        "lru_cache",
        "cache",
        "cached_property",
        "overload",
        "override",
        "final",
        "dataclass",
    }
)
_PY_NON_ROOT_DEC_ATTRS = frozenset(
    {
        "setter",
        "getter",
        "deleter",
        "lru_cache",
        "cache",
        "wraps",
        "dataclass",
        "abstractmethod",
    }
)
_PY_ENTRY_FILENAMES = frozenset(
    {"main.py", "app.py", "wsgi.py", "asgi.py", "manage.py", "cli.py", "server.py"}
)
_KEY_PROJECT = "project"


def _collect_script_targets(mapping: object, out: set[str]) -> None:
    if not isinstance(mapping, dict):
        return
    for target in mapping.values():
        if isinstance(target, str) and ":" in target:
            out.add(target.split(":", 1)[1].strip())


def _parse_pyproject_entries(pyproject: Path) -> tuple[bool, set[str]]:
    raw = read_text_safe(pyproject)
    if not raw:
        return False, set()
    try:
        data = tomllib.loads(raw)
    except (tomllib.TOMLDecodeError, ValueError):
        return False, set()
    if not isinstance(data, dict):
        return False, set()

    has_build = "build-system" in data or _KEY_PROJECT in data
    proj = data.get(_KEY_PROJECT)
    if not isinstance(proj, dict):
        return has_build, set()

    entries: set[str] = set()
    _collect_script_targets(proj.get("scripts"), entries)
    _collect_script_targets(proj.get("gui-scripts"), entries)
    eps = proj.get("entry-points")
    if isinstance(eps, dict):
        for group in eps.values():
            _collect_script_targets(group, entries)
    return has_build, entries


def _has_py_main_guard(py_files: list[Path], root: Path) -> bool:
    for p in py_files:
        if is_test_file(p, root):
            continue
        if p.name in _PY_ENTRY_FILENAMES:
            return True
        txt = read_text_safe(p)
        if txt and ('__name__ == "__main__"' in txt or "__name__ == '__main__'" in txt):
            return True
    return False


def python_is_library_project(
    root: Path, py_files: list[Path]
) -> tuple[bool | None, set[str]]:
    """Identify a library or app from packaging or entry-point evidence."""
    has_setup = (root / "setup.py").is_file() or (root / "setup.cfg").is_file()
    pp_build, entry_modules = _parse_pyproject_entries(root / "pyproject.toml")
    has_build = has_setup or pp_build
    has_app_entry = _has_py_main_guard(py_files, root)
    if not has_build:
        return (False if has_app_entry else None), entry_modules
    has_pkg_init = any(
        not is_test_file(p, root) and p.name == "__init__.py" for p in py_files
    )

    return (has_pkg_init or not has_app_entry), entry_modules


def _py_decorator_is_root(dec: ast.AST) -> bool:
    node = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(node, ast.Name):
        return node.id in _PY_ROUTE_ATTRS or node.id not in _PY_NON_ROOT_DEC_NAMES
    if isinstance(node, ast.Attribute):
        return node.attr in _PY_ROUTE_ATTRS or node.attr not in _PY_NON_ROOT_DEC_ATTRS
    return True


def _collect_all_export_names(stmt: ast.Assign, exported: set[str]) -> None:
    if not any(isinstance(t, ast.Name) and t.id == "__all__" for t in stmt.targets):
        return
    if not isinstance(stmt.value, (ast.List, ast.Tuple, ast.Set)):
        return
    for elt in stmt.value.elts:
        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
            exported.add(elt.value)


def _collect_file_reexports(
    tree: ast.Module, is_init: bool, exported: set[str]
) -> None:
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            _collect_all_export_names(stmt, exported)
        elif is_init and isinstance(stmt, ast.ImportFrom):
            for alias in stmt.names:
                exported.add(alias.asname or alias.name)
                exported.add(alias.name)


def py_reexported_names(py_files: list[Path], root: Path) -> set[str]:
    exported: set[str] = set()
    for p in py_files:
        if is_test_file(p, root):
            continue
        _, tree = load_python_module(p, MODE_IGNORE)
        if tree is not None:
            _collect_file_reexports(tree, p.name == "__init__.py", exported)
    return exported


def _py_tokens_in_node(node: ast.AST) -> set[str]:
    tokens: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
            tokens.add(sub.id)
        elif isinstance(sub, ast.Attribute) and isinstance(sub.ctx, ast.Load):
            tokens.add(sub.attr)
    return tokens


def _py_has_dynamic_lookup(tree: ast.Module) -> bool:
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)):
            continue
        if n.func.id in {"globals", "locals", "eval", "exec"}:
            return True
        if n.func.id == "getattr" and (
            len(n.args) < 2 or not isinstance(n.args[1], ast.Constant)
        ):
            return True
    return False


def _is_dunder(name: str) -> bool:
    return name.startswith("__") and name.endswith("__")


def _is_function_entry(stmt, entry_funcs, is_entry_file):
    return (
        stmt.name in entry_funcs
        or (stmt.name == "main" and is_entry_file)
        or any(_py_decorator_is_root(d) for d in stmt.decorator_list)
    )


def _record_py_func(
    stmt: ast.FunctionDef | ast.AsyncFunctionDef,
    path: Path,
    rel: str,
    cfg: tuple[bool, set[str], set[str], bool],
    out: ExtractedProject,
) -> None:
    is_library, entry_funcs, reexported, is_entry_file = cfg
    name = stmt.name
    is_dunder = _is_dunder(name)
    is_priv = name.startswith("_") and not is_dunder
    is_pub_api = is_dunder or (not is_priv and (is_library or name in reexported))
    is_entry = _is_function_entry(stmt, entry_funcs, is_entry_file)
    end_line = stmt.end_lineno or stmt.lineno
    key = f"py:{rel}:{name}"
    out.symbols[key] = ProdSymbol(
        key=key,
        name=name,
        simple_name=name,
        kind=KIND_FUNCTION,
        language=LANG_PYTHON,
        file=str(path),
        line=stmt.lineno,
        end_line=end_line,
        loc=max(1, end_line - stmt.lineno + 1),
        is_public_api=is_pub_api,
        is_prod_root=is_pub_api or is_entry,
        is_private=is_priv,
        body_tokens=_py_tokens_in_node(stmt) - {name},
    )


_PY_SKIP_METHOD_DECS = frozenset(
    {"property", "abstractmethod", "override", "setter", "getter", "deleter"}
)


def _method_has_skip_or_root_dec(
    method: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[bool, bool]:
    skip = False
    is_root = False
    for dec in method.decorator_list:
        node = dec.func if isinstance(dec, ast.Call) else dec
        dname = (
            node.id
            if isinstance(node, ast.Name)
            else (node.attr if isinstance(node, ast.Attribute) else "")
        )
        if dname in _PY_SKIP_METHOD_DECS:
            skip = True
        elif _py_decorator_is_root(dec):
            is_root = True
    return skip, is_root


def _record_py_class_methods(
    stmt: ast.ClassDef, path: Path, rel: str, out: ExtractedProject
) -> set[str]:
    class_tokens: set[str] = set()
    for item in stmt.body:
        if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            class_tokens.update(_py_tokens_in_node(item))
            continue
        mname = item.name
        is_dunder = _is_dunder(mname)
        skip_dec, root_dec = _method_has_skip_or_root_dec(item)
        if is_dunder or skip_dec:
            class_tokens.update(_py_tokens_in_node(item))
            continue
        end_line = item.end_lineno or item.lineno
        key = f"py:{rel}:{stmt.name}.{mname}"
        out.symbols[key] = ProdSymbol(
            key=key,
            name=f"{stmt.name}.{mname}",
            simple_name=mname,
            kind=KIND_METHOD,
            language=LANG_PYTHON,
            file=str(path),
            line=item.lineno,
            end_line=end_line,
            loc=max(1, end_line - item.lineno + 1),
            is_public_api=False,
            is_prod_root=root_dec,
            is_private=mname.startswith("_") or stmt.name.startswith("_"),
            body_tokens=_py_tokens_in_node(item) - {mname},
        )
    return class_tokens


def _dataclass_names(tree: ast.Module) -> set[str]:
    counts = bound_names(tree.body).counts
    names = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.ImportFrom) and (stmt.level, stmt.module) == (
            0,
            "dataclasses",
        ):
            names.update(
                alias.asname or alias.name
                for alias in stmt.names
                if alias.name == "dataclass" and counts[alias.asname or alias.name] == 1
            )
    return names


def _class_has_runtime_bindings(stmt: ast.ClassDef, dataclasses: set[str]) -> bool:
    if stmt.keywords:
        return True
    for decorator in stmt.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if _dotted_name(target) not in dataclasses:
            return True
    return any(
        not (isinstance(base, ast.Name) and base.id == "object") for base in stmt.bases
    )


def _record_py_class(
    stmt: ast.ClassDef,
    path: Path,
    rel: str,
    cfg: tuple[bool, set[str], set[str]],
    out: ExtractedProject,
) -> None:
    is_library, reexported, dataclasses = cfg
    name = stmt.name
    is_priv = name.startswith("_")
    has_runtime_bindings = _class_has_runtime_bindings(stmt, dataclasses)
    is_pub_api = not is_priv and (is_library or name in reexported)
    end_line = stmt.end_lineno or stmt.lineno
    key = f"py:{rel}:{name}"
    if not (is_library or is_pub_api or has_runtime_bindings):
        tokens = _record_py_class_methods(stmt, path, rel, out) - {name}
    else:
        tokens = _py_tokens_in_node(stmt) - {name}
    out.symbols[key] = ProdSymbol(
        key=key,
        name=name,
        simple_name=name,
        kind=KIND_CLASS,
        language=LANG_PYTHON,
        file=str(path),
        line=stmt.lineno,
        end_line=end_line,
        loc=max(1, end_line - stmt.lineno + 1),
        is_public_api=is_pub_api,
        is_prod_root=is_pub_api or has_runtime_bindings,
        is_private=is_priv,
        body_tokens=tokens,
    )


def _record_py_test_tokens(tree: ast.Module, rel: str, out: ExtractedProject) -> None:
    toks = _py_tokens_in_node(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            toks.update(
                alias.name
                for alias in node.names
                if (alias.asname or alias.name) in toks
            )
    out.test_file_tokens[rel] = toks


def extract_python_file(
    path: Path,
    root: Path,
    *,
    is_library: bool,
    entry_funcs: set[str],
    reexported: set[str],
    out: ExtractedProject,
) -> None:
    _, tree = load_python_module(path, MODE_IGNORE)
    if tree is None:
        out.incomplete_languages.add(LANG_PYTHON)
        return
    rel = rel_str(path, root)
    if is_test_file(path, root):
        _record_py_test_tokens(tree, rel, out)
        return

    out.prod_file_paths.add(rel)
    if _py_has_dynamic_lookup(tree):
        out.incomplete_languages.add(LANG_PYTHON)
    top_tokens: set[str] = set()
    cfg = (is_library, entry_funcs, reexported, path.name in _PY_ENTRY_FILENAMES)
    class_cfg = (is_library, reexported, _dataclass_names(tree))
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _record_py_func(stmt, path, rel, cfg, out)
        elif isinstance(stmt, ast.ClassDef):
            _record_py_class(stmt, path, rel, class_cfg, out)
        elif isinstance(stmt, ast.ImportFrom):
            top_tokens.update(alias.name for alias in stmt.names)
        elif not isinstance(stmt, ast.Import):
            top_tokens.update(_py_tokens_in_node(stmt))
    out.prod_top_tokens[rel] = top_tokens
