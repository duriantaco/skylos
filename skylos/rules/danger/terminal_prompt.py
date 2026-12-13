"""Recognise text typed by the person running a Python program.

``input("File: ")`` writes its prompt to the terminal and waits for a line.
Like ``sys.argv``, that line belongs to whoever started the program, and the
function that asks does not change who answers. ``input()`` without a prompt
can also read a piped protocol or request body, so it proves nothing here.
"""

from __future__ import annotations

import ast

TERMINAL_INPUT_CALLS = frozenset({"builtins.input", "builtins.raw_input"})
_INPUT_NAMES = frozenset({"input", "raw_input"})
_BUILTINS_MODULES = frozenset({"builtins", "__builtin__"})
_BUILTINS_NAME = "__builtins__"
_ATTRIBUTE_READERS = frozenset({"getattr", "hasattr"})


def is_terminal_prompt(call: ast.Call) -> bool:
    """``call`` (already resolved to ``input``) shows the user a prompt."""
    if len(call.args) != 1 or call.keywords:
        return False
    prompt = call.args[0]
    if isinstance(prompt, ast.Starred):
        return False
    return not (isinstance(prompt, ast.Constant) and not prompt.value)


def replaces_terminal_input(tree: ast.AST) -> bool:
    """The module can make ``input()`` read something other than the terminal.

    True for a write to ``builtins.input`` or ``sys.stdin``, and whenever the
    ``builtins`` module object is used in a way that could hide one: aliased,
    passed on, indexed, or reached by name through a string."""
    parents = {
        id(child): parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }
    builtins_names, sys_names = _module_aliases(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in builtins_names:
            if _exposes_builtins(node, parents):
                return True
        elif isinstance(node, ast.Constant) and _names_builtins(node.value):
            return True
        elif isinstance(node, ast.ImportFrom) and node.module in _BUILTINS_MODULES:
            if any(alias.name == "*" for alias in node.names):
                return True
        elif _writes_sys_stdin(node, sys_names):
            return True
    return False


def _module_aliases(tree):
    builtins_names = {_BUILTINS_NAME}
    sys_names = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Import):
            continue
        for alias in node.names:
            if alias.name in _BUILTINS_MODULES:
                builtins_names.add(alias.asname or alias.name)
            elif alias.name == "sys":
                sys_names.add(alias.asname or alias.name)
    return builtins_names, sys_names


def _names_builtins(value):
    return isinstance(value, str) and value.split(".", 1)[0] in _BUILTINS_MODULES


def _exposes_builtins(node, parents):
    parent = parents.get(id(node))
    if isinstance(parent, ast.Attribute):
        if parent.attr.startswith("__"):
            return True
        return parent.attr in _INPUT_NAMES and not isinstance(parent.ctx, ast.Load)
    return not (
        isinstance(parent, ast.Call)
        and parent.args
        and parent.args[0] is node
        and isinstance(parent.func, ast.Name)
        and parent.func.id in _ATTRIBUTE_READERS
    )


def _writes_sys_stdin(node, sys_names):
    if isinstance(node, ast.Attribute):
        return (
            node.attr == "stdin"
            and not isinstance(node.ctx, ast.Load)
            and isinstance(node.value, ast.Name)
            and node.value.id in sys_names
        )
    if not (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in {"setattr", "delattr"}
        and len(node.args) > 1
        and isinstance(node.args[0], ast.Name)
        and node.args[0].id in sys_names
    ):
        return False
    name = node.args[1]
    return not isinstance(name, ast.Constant) or name.value == "stdin"
