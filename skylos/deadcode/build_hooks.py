"""Resolve local documentation and build hooks without running the project."""

from __future__ import annotations

import ast
from pathlib import Path

from skylos.analysis.pyproject_entrypoints import hatch_build_hooks
from skylos.deadcode._reachability_bindings import bound_names
from skylos.deadcode.python_proofs import qualified_name, scope_bindings


_EXTENSIONS_VAR = "extensions"


def _literal_string_sequence(expr):
    if isinstance(expr, (ast.List, ast.Tuple)) and all(
        isinstance(e, ast.Constant) and isinstance(e.value, str) for e in expr.elts
    ):
        return [e.value for e in expr.elts]
    return None


def _parent_map(tree):
    return {
        child: parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }


def _extensions_stmt_binding(stmt):
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
        target = stmt.targets[0]
        if isinstance(target, ast.Name) and target.id == _EXTENSIONS_VAR:
            return target, stmt.value
    elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
        target = stmt.target
        if isinstance(target, ast.Name) and target.id == _EXTENSIONS_VAR:
            return target, stmt.value
    return None


def _initial_extensions_binding(tree):
    matches = [
        binding
        for stmt in tree.body
        if (binding := _extensions_stmt_binding(stmt)) is not None
    ]
    if len(matches) != 1:
        return None
    target, value = matches[0]
    names = _literal_string_sequence(value)
    return (target, names) if names is not None else None


def _in_nested_scope(node, parents) -> bool:
    current = parents.get(node)
    while current is not None:
        if isinstance(
            current,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda),
        ):
            return True
        current = parents.get(current)
    return False


def _call_added_extensions(call, attr: str):
    if attr == "append":
        arg = call.args[0]
        return [arg.value] if isinstance(arg, ast.Constant) and isinstance(arg.value, str) else None
    if attr == "extend":
        return _literal_string_sequence(call.args[0])
    return None


def _is_single_arg_stmt_call(call, func_node, parents) -> bool:
    return (
        isinstance(call, ast.Call)
        and call.func is func_node
        and not call.keywords
        and len(call.args) == 1
        and isinstance(parents.get(call), ast.Expr)
    )


def _additive_extension_names(name_node, parents):
    if _in_nested_scope(name_node, parents):
        return None
    parent = parents.get(name_node)
    if (
        isinstance(parent, ast.AugAssign)
        and parent.target is name_node
        and isinstance(parent.op, ast.Add)
    ):
        return _literal_string_sequence(parent.value)
    if isinstance(parent, ast.Attribute) and parent.value is name_node:
        call = parents.get(parent)
        if _is_single_arg_stmt_call(call, parent, parents):
            return _call_added_extensions(call, parent.attr)
    return None


def _extension_names(tree):
    # Accept one literal binding plus purely additive literal mutations so no
    # extension entry can be aliased away or removed statically.
    binding = _initial_extensions_binding(tree)
    if binding is None:
        return None
    target, names = binding
    uses = [
        n for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id == _EXTENSIONS_VAR
    ]
    parents = _parent_map(tree)
    collected = list(names)
    for use in uses:
        if use is target:
            continue
        added = _additive_extension_names(use, parents)
        if added is None:
            return None
        collected.extend(added)
    return collected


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


def _is_sphinx_conf(path, tree, names):
    if path.name != "conf.py":
        return False
    if {"master_doc", "root_doc", "html_theme"} & bound_names(tree.body).counts.keys():
        return True
    return any(name.startswith("sphinx.ext.") for name in names)


def _accepts_positional_arity(args: ast.arguments, count: int) -> bool:
    positional = len(args.posonlyargs) + len(args.args)
    required_positional = positional - len(args.defaults)
    if required_positional > count:
        return False
    if any(default is None for default in args.kw_defaults):
        return False
    return args.vararg is not None or positional >= count


def _project_extension_dirs(root) -> set[Path]:
    root_path = Path(root).resolve()
    dirs = {root_path}
    src_dir = root_path / "src"
    if src_dir.is_dir():
        dirs.add(src_dir)
    return dirs


def _sphinx_local_extensions(path, tree, names, modules, root):
    folders = _search_dirs(path, tree) | _project_extension_dirs(root)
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


def _mark_sphinx_setup(path, tree, targets):
    if bound_names(tree.body).counts["setup"] != 1:
        return
    for node in tree.body:
        if (
            isinstance(node, ast.FunctionDef)
            and node.name == "setup"
            and (node.args.args or node.args.posonlyargs)
        ):
            targets[path, node.lineno] = "sphinx_extension"


def _mark_sphinx_linkcode(path, tree, targets):
    if bound_names(tree.body).counts["linkcode_resolve"] != 1:
        return
    for node in tree.body:
        if (
            isinstance(node, ast.FunctionDef)
            and node.name == "linkcode_resolve"
            and _accepts_positional_arity(node.args, 2)
        ):
            targets[path, node.lineno] = "sphinx_linkcode"


def _collect_sphinx_hooks(modules, targets, root):
    for path, tree in modules.items():
        names = _extension_names(tree)
        if names is None or not _is_sphinx_conf(path, tree, names):
            continue
        _mark_sphinx_setup(path, tree, targets)
        if "sphinx.ext.linkcode" in names:
            _mark_sphinx_linkcode(path, tree, targets)
        for ext_path in _sphinx_local_extensions(path, tree, names, modules, root):
            _mark_sphinx_setup(ext_path, modules[ext_path], targets)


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
    _collect_sphinx_hooks(modules, targets, root)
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
