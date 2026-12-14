"""Follows typed requests through the statements of a Dart function."""

from __future__ import annotations

import re

from .fixed_values import text
from .named_checks import call_chains
from .rule_checks import content
from .rule_levels import COMMAND, TEXT
from .unread_checks import CHECKS
from .value_flow import Flow
from .value_syntax import flatten, operands

_SHELLS = re.compile(r"(?:.*[/\\])?(?:ba|da|k|z|)sh|cmd(?:\.exe)?|(?:powershell|pwsh)(?:\.exe)?")
_IN_SHELL = re.compile(r"runInShell\s*:(?!\s*false\b)")
_FILE_VALUES = frozenset({"Directory", "File"})
_PATH_TESTS = frozenset({"equals", "isWithin", "startsWith"})


class RequestFlow(Flow):
    def run(self, body, env):
        words = [child.type for child in body.children]
        if "=>" not in words:
            super().run(body, env)
            return
        self.scopes.append({})
        self.current = body
        self.children(body.children, env)
        self.report(body, body.children[words.index("=>") + 1 :], env)
        self.scopes.pop()

    def reported(self, node, env):
        continuing = super().reported(node, env)
        if node.type == "expression_statement":
            checked = self.levels.settled(self.levels.checked_by(node), env)
            env.update(checked)
        return continuing

    def assign(self, name, value, env, *, before=None):
        tested = self.levels.tested(value, env)
        if tested:
            self.levels.answers[name] = tested
        super().assign(name, value, env, before=before)

    def item(self, name, items, state):
        level = self.levels.chain(items, state) if items else None
        self.declare(name, state)
        self.set(name, TEXT if level else None, state)

    def outdated(self, state):
        return ()

    def _parameters(self, node, env, state):
        super()._parameters(node, env, state)
        for name, level in self.levels.reads.parameters(node, self.levels.rule).items():
            self.declare(name, state)
            self.set(name, level or None, state)


def decisive(rule, nodes):
    """The arguments that choose what a call acts on. Without a shell, the
    arguments of a program are only data."""
    if rule != COMMAND or not nodes:
        return nodes
    shell = _SHELLS.fullmatch(content(nodes[0].children) or "")
    if shell or any(_IN_SHELL.match(text(node)) for node in nodes):
        return nodes
    return nodes[:1]


def checked_later(statement, body):
    """``final file = File(path);`` whose own path is checked after that."""
    if statement.type != "local_variable_declaration":
        return False
    definition = statement.named_children[0]
    groups = operands(definition.children_by_field_name("value"))
    if not groups or text(flatten(groups[0])[0]) not in _FILE_VALUES:
        return False
    name = re.escape(text(definition.child_by_field_name("name")))
    own_path = re.compile(rf"\b{name}\.(?:absolute|path|resolveSymbolicLinks|uri)")
    return any(
        base.start_byte >= statement.end_byte
        and any(kind == "call" for kind, _name, _node in operations)
        and _judges(own_path, base, operations)
        for base, operations in call_chains([body])
    )


def _judges(own_path, base, operations):
    written = "".join(map(text, (base, *(node for _kind, _name, node in operations))))
    if own_path.search(written) is None:
        return False
    names = [name or text(base) for kind, name, _node in operations if kind == "call"]
    return "resolveSymbolicLinks" in written or any(
        name in _PATH_TESTS or CHECKS.search(name) for name in names
    )
