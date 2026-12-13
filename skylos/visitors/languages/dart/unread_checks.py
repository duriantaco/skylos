"""Checks on request data whose code is not read.

``if (!_isAllowed(path)) return;`` may accept anything, but reporting the value
after it would mostly report code that does validate its input.
"""

from __future__ import annotations

import re

from .fixed_values import constant_text, descendants, first_child, text
from .rule_levels import CLEAN, HOST, PATH
from .value_guards import condition_nodes
from .value_syntax import flatten, operands

CHECKS = re.compile(
    r"allow|assert|auth(?!ors?\b)|check|ensure|forbid|guard|permit|prevent|reject"
    r"|require|safe|sanit|(?<!in)valid|verif|within",
    re.I,
)
# Calls that use a value without judging it.
_SAY_NOTHING = frozenset(
    """add addAll bool complete config debug debugPrint error fine finer finest info
    log print put putIfAbsent remove send severe shout trace warn warning write writeAll
    writeln""".split()
)
_FILE_TESTS = frozenset(
    """FileStat FileSystemEntity Directory File Link Platform Uri jsonDecode json utf8
    String""".split()
)
_WORDS = frozenset({"false", "null_literal", "true"})
_ITEM_TESTS = frozenset({"any", "every", "where"})
_TEXT_TESTS = frozenset({"allMatches", "contains", "endsWith", "startsWith"})


def call_chains(nodes):
    """(base, operations) of every expression in sibling nodes."""
    for group in operands(nodes):
        base, operations = flatten(group)
        yield base, operations
        for part in (base, *(node for _kind, _name, node in operations)):
            yield from call_chains(part.children)


class UnreadChecks:
    """Mixin of ``Levels``. ``answers`` maps a variable such as ``ok`` in
    ``final ok = _isAllowed(path);`` to the values that were checked."""

    def __init__(self, names, reads, rule):
        super().__init__(names, reads, rule)
        self.answers = {}

    def narrowed(self, condition, truth, env):
        env = super().narrowed(condition, truth, env)
        return self.settled(self.tested(condition, env), env)

    def chosen(self, node, truth, env):
        env = super().chosen(node, truth, env)
        return self.settled(self.tested(condition_nodes(node), env), env)

    def matched(self, subject, pattern, env):
        nodes = subject if isinstance(subject, list) else subject.children
        return super().matched(subject, pattern, self.settled(self.tested(nodes, env), env))

    def tested(self, nodes, env):
        """(name, proof) pairs of the values that a condition hands to a check."""
        found = set()
        for base, operations in call_chains(nodes):
            found |= self.answers.get(text(base), set())
            for index, (kind, name, node) in enumerate(operations):
                if kind == "call":
                    found |= self._judged(base, operations[:index], name, node)
        for node in nodes:
            for part in descendants(node):
                if part.type == "equality_expression":
                    found |= self._compared(part, env)
        return found

    def _judged(self, base, before, name, node):
        prefix_test = name == "startsWith" and self.rule == PATH
        if name in _TEXT_TESTS and (prefix_test or _literal_arguments(node)):
            return set()
        if name in _TEXT_TESTS | _ITEM_TESTS:
            return self._items(base, before) | self._handed(node)
        if self._only_reads(base, before, name, node):
            return set()
        return self._handed(node)

    def _items(self, base, before):
        """The variable or read that a method is called on."""
        subject = self.named(base, before)
        return {(subject, HOST)} if subject is not None else set()

    def _only_reads(self, base, before, name, node):
        owner = text(base)
        if before:
            return name in _SAY_NOTHING
        if self.reads.path_function(base, [("call", name, node)]) is not None:
            return True
        return (name or owner) in _SAY_NOTHING or owner in _FILE_TESTS

    def _handed(self, node):
        """The variables and reads in the arguments of a call."""
        found = set()
        for base, operations in call_chains([node]):
            whole = self.named(base, _up_to_call(operations))
            for subject in {self.named(base, []), whole} - {None}:
                found |= {(subject, HOST), (self.reads.parsed_from.get(subject), HOST)}
        return found

    def _compared(self, node, env):
        """``x == expected``, where ``expected`` is not a constant."""
        sides = operands(node.children)
        if len(sides) != 2 or any(map(self._says_nothing, sides)):
            return set()
        fixed = [self.chain(side, env) == CLEAN for side in sides]
        return {(self.subject(side), HOST) for side in sides} if any(fixed) else set()

    def _says_nothing(self, side):
        return side[0].type in _WORDS or self.constant(side)

    def checked_by(self, statement):
        """The values that a call such as ``_validate(path);`` stops on."""
        found = set()
        for base, operations in call_chains(statement.children):
            for kind, name, node in operations:
                if kind == "call" and CHECKS.search(name or text(base)):
                    found |= self._handed(node)
        return found


def _up_to_call(operations):
    """``headers.value('x')`` of ``headers.value('x').trim()``."""
    for index, (kind, name, _node) in enumerate(operations):
        if kind == "call" and index and name != "value":
            return operations[:index]
    return operations


def _literal_arguments(node):
    arguments = first_child(node, "arguments") or node
    given = [c for c in arguments.named_children if c.type == "argument"]
    return all(len(c.children) == 1 and constant_text(c.children[0]) for c in given)
