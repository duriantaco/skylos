"""Resolve local documentation and build hooks without running the project."""

from __future__ import annotations

import ast
from pathlib import Path

from skylos.analysis.pyproject_entrypoints import hatch_build_hooks
from skylos.deadcode._reachability_bindings import bound_names
from skylos.deadcode.python_proofs import qualified_name, scope_bindings


def _extension_names(tree):
    # A single literal binding with no other access rules out aliases and mutations.
    uses = [
        n for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id == "extensions"
    ]
    if len(uses) != 1 or bound_names(tree.body).counts["extensions"] != 1:
        return None
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and stmt.targets == uses:
            seq = stmt.value
            if isinstance(seq, (ast.List, ast.Tuple)) and all(
                isinstance(e, ast.Constant) and isinstance(e.value, str)
                for e in seq.elts
            ):
                return [e.value for e in seq.elts]
    return None


def _config_dir(expr, path, bindings):
    """Accept str(Path(__file__).parent ... / 'literal') only."""
    if not (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "str"
        and "str" not in bindings
        and len(expr.args) == 1
        and not expr.keywords
    ):
        return None
    node = expr.args[0]
    suffix = ""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        if not isinstance(node.right, ast.Constant) or not isinstance(
            node.right.value, str
        ):
            return None
        node, suffix = node.left, node.right.value
        if Path(suffix).is_absolute() or ".." in Path(suffix).parts:
            return None
    while isinstance(node, ast.Attribute) and node.attr == "parent":
        path, node = path.parent, node.value
    if (
        isinstance(node, ast.Call)
        and qualified_name(node.func, bindings) == "pathlib.Path"
        and not node.keywords
        and len(node.args) == 1
        and isinstance(node.args[0], ast.Name)
        and node.args[0].id == "__file__"
        and "__file__" not in bindings
    ):
        return path / suffix
    return None


def _search_dirs(path, tree):
    bindings = scope_bindings(tree.body)
    dirs = set()
    paths = {
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Attribute) and qualified_name(n, bindings) == "sys.path"
    }
    for stmt in tree.body:
        if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
            continue
        call = stmt.value
        if not isinstance(call.func, ast.Attribute) or call.func.value not in paths:
            continue
        if call.keywords or len(call.args) != {"insert": 2, "append": 1}.get(
            call.func.attr
        ):
            return set()
        folder = _config_dir(call.args[-1], path, bindings)
        if folder is None:
            return set()
        paths.remove(call.func.value)
        dirs.add(folder)
    return set() if paths else dirs


def _sphinx_modules(modules):
    for path, tree in modules.items():
        if path.name != "conf.py" or not (
            {"master_doc", "root_doc", "html_theme"}
            & bound_names(tree.body).counts.keys()
        ):
            continue
        names = _extension_names(tree)
        if names is None:
            continue
        yield path
        folders = _search_dirs(path, tree)
        for name in names:
            parts = name.split(".")
            if not all(part.isidentifier() for part in parts):
                continue
            matches = {
                candidate
                for folder in folders
                for module in [folder.joinpath(*parts)]
                for candidate in (module.with_suffix(".py"), module / "__init__.py")
                if candidate in modules
            }
            if len(matches) == 1:
                yield matches.pop()


def _hatch_class(tree):
    bindings = scope_bindings(tree.body)
    if "*" in bindings or "get_build_hook" in bindings:
        return None
    interface = "hatchling.builders.hooks.plugin.interface.BuildHookInterface"
    classes = [
        n
        for n in tree.body
        if isinstance(n, ast.ClassDef)
        and any(qualified_name(base, bindings) == interface for base in n.bases)
    ]
    if len(classes) == 1 and not classes[0].decorator_list:
        return classes[0]
    return None


def find_build_hooks(definitions, parsed, root):
    modules = {file.path: file.tree for file in parsed}
    targets = {}
    for path in _sphinx_modules(modules):
        tree = modules[path]
        if bound_names(tree.body).counts["setup"] == 1:
            for node in tree.body:
                if (
                    isinstance(node, ast.FunctionDef)
                    and node.name == "setup"
                    and (node.args.args or node.args.posonlyargs)
                ):
                    targets[path, node.lineno] = "sphinx_extension"
    for path in hatch_build_hooks(root):
        if path not in modules:
            continue
        cls = _hatch_class(modules[path])
        if cls and bound_names(modules[path].body).counts[cls.name] == 1:
            targets[path, cls.lineno] = "hatch_build_hook"
            for method in cls.body:
                if isinstance(method, ast.FunctionDef) and method.name in {
                    "initialize",
                    "finalize",
                    "clean",
                }:
                    targets[path, method.lineno] = "hatch_build_hook"
    if targets:
        for d in definitions.values():
            if d.type in {"function", "class", "method"}:
                reason = targets.get((Path(d.filename), d.line))
                if reason:
                    yield d, reason
