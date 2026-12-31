"""Resolve the classes a Gunicorn config file names by dotted path."""

from __future__ import annotations

import ast
from pathlib import Path

from skylos.deadcode.framework_liveness import _eager_nodes, _module_name

# Gunicorn passes both settings to ``gunicorn.util.load_class``.
_CLASS_SETTINGS = {"worker_class", "logger_class"}


def is_gunicorn_config_path(filename):
    normalized = Path(str(filename)).stem.lower().replace(".", "_").replace("-", "_")
    parts = set(filter(None, normalized.split("_")))
    if normalized == "gunicorn":
        return True
    return "gunicorn" in parts and bool(parts & {"conf", "config"})


def _assignments(statement):
    """Yield ``(setting, value)`` for each class setting the statement binds."""
    for node in _eager_nodes(statement):
        targets = ()
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets = [node.target]
        for target in targets:
            if isinstance(target, ast.Name) and target.id in _CLASS_SETTINGS:
                yield target.id, node.value


def _class_paths(tree):
    """Dotted strings that can be the final value of a class setting."""
    paths = {}
    for statement in tree.body:
        for setting, value in _assignments(statement):
            found = {
                node.value
                for node in ast.walk(value)
                if isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and "." in node.value
            }
            # A branch may not run, so it keeps the earlier value.
            if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                paths[setting] = found
            else:
                paths.setdefault(setting, set()).update(found)
    return sorted(set().union(*paths.values()))


def _named_classes(index, root, path, name):
    """The working directory Gunicorn imports from is unknown, so try each parent."""
    for directory in path.parents:
        prefix = _module_name(directory / "__init__.py", root)
        definition = index.class_or_function(f"{prefix}.{name}" if prefix else name)
        if getattr(definition, "type", "") == "class":
            yield definition
        if directory == root:
            return


def find_gunicorn_class_targets(index, parsed_files, root):
    for module in parsed_files:
        if not is_gunicorn_config_path(module.path):
            continue
        path = index._resolve_path(module.path)
        for name in _class_paths(module.tree):
            for definition in _named_classes(index, root, path, name):
                yield definition, "gunicorn_config_class"
