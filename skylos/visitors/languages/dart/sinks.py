"""Dart calls that start a process, send a request or open a file."""

from __future__ import annotations

import re

from .fixed_values import CLOSURES, first_child, text
from .rule_levels import COMMAND, PATH, URL
from .value_syntax import flatten, operands

MESSAGES = {
    COMMAND: "Process execution receives tainted input; validate or allowlist the command.",
    URL: "User-controlled URL reaches an outbound request sink.",
    PATH: "User-controlled path reaches a filesystem sink without path validation.",
}
_VERBS = ("get", "post", "put", "patch", "delete", "head")
# (names before the arguments) -> (rule, position of the checked argument or
# None for all of them). "()" stands for the call of a constructor.
_CALLS = {
    **{
        ("Process", name): (COMMAND, None)
        for name in ("run", "runSync", "start", "startDetached")
    },
    **{("http", name): (URL, 0) for name in _VERBS},
    **{("Dio", "()", name): (URL, 0) for name in _VERBS},
    ("HttpClient", "()", "getUrl"): (URL, 0),
    ("HttpClient", "()", "openUrl"): (URL, 1),
    ("File",): (PATH, 0),
    ("Directory",): (PATH, 0),
    ("FileImage",): (PATH, 0),
    ("rootBundle", "loadString"): (PATH, 0),
}
SINK_WORDS = {
    rule: re.compile(
        rb"\b(?:%s)\b"
        % b"|".join(
            sorted({names[0].encode() for names in _CALLS if _CALLS[names][0] == rule})
        )
    )
    for rule in MESSAGES
}
_CREATIONS = frozenset({"const_object_expression", "new_expression"})


def _checked(names, arguments):
    """(rule, nodes that choose what the call acts on), or None."""
    target = next(
        (_CALLS[names[-size:]] for size in (3, 2, 1) if names[-size:] in _CALLS), None
    )
    if target is None:
        return None
    rule, position = target
    given = [child for child in arguments.named_children if child.type != "comment"]
    if position is None:
        return rule, given
    plain = [child for child in given if child.type == "argument"]
    return rule, plain[position : position + 1]


def _arguments(node):
    """The ``(..)`` of a call."""
    return node if node.type == "arguments" else first_child(node, "arguments")


def _calls(base, operations):
    """(names, arguments) of every call in one chain, such as ``("http", "get")``
    for ``http.get(..)``."""
    names = (text(base),)
    if base.type in _CREATIONS:
        names = (text([c for c in base.children if c.type == "type_identifier"][-1]),)
        yield names, first_child(base, "arguments")
        names += ("()",)
    for kind, name, node in operations:
        names += (name,) if name is not None else ()
        if kind == "call" and _arguments(node) is not None:
            yield names, _arguments(node)
            names += ("()",)


def sinks(nodes, env, levels):
    """The sinks in sibling nodes, each with what is known where it runs. The
    body of a closure is not part of the expression: it runs with variables of
    its own."""
    for group in operands(nodes):
        base, operations = flatten(group)
        for names, arguments in _calls(base, operations):
            found = _checked(names, arguments)
            if found is not None:
                yield *found, env
        for part in (base, *(node for _kind, _name, node in operations)):
            yield from _sinks_inside(part, env, levels)


def _sinks_inside(node, env, levels):
    for nodes, state in () if node.type in CLOSURES else levels.branches(node, env):
        yield from sinks(nodes, state, levels)
