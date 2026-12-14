"""Functions whose name says that they check a value."""

from __future__ import annotations

import re
from functools import lru_cache

from .fixed_values import descendants, first_child, text
from .rule_checks import given
from .rule_levels import HOST
from .value_syntax import flatten, operands

_GOOD = r"(?:valid|safe|allowed|permitted|trusted|authori[sz]ed|within)"
_BAD = r"(?:invalid|unsafe|disallowed|forbidden|illegal|untrusted|unauthori[sz]ed)"
_ACCEPTS = re.compile(rf"_*(?:is|are|check|has)?_?{_GOOD}", re.I)
_REJECTS = re.compile(rf"_*(?:is|are|has)?_?(?:{_BAD}|not_?{_GOOD})", re.I)
_SAME_TEXT = frozenset(
    """debugPrint log print toLowerCase toString toUpperCase trim trimLeft
    trimRight""".split()
)
_CHOICES = frozenset({"switch_expression", "switch_statement", "throw_expression"})


def call_chains(nodes):
    """(base, operations) of every expression in sibling nodes."""
    for group in operands(nodes):
        base, operations = flatten(group)
        yield base, operations
        for part in (base, *(node for _kind, _name, node in operations)):
            yield from call_chains(part.children)


@lru_cache(maxsize=1)
def empty_checks(library):
    """Functions of the file that judge a value by nothing but its presence or
    length, such as ``bool isValid(String x) => x.isNotEmpty;``."""
    empty, judging = set(), set()
    for body in descendants(library.root):
        if body.type == "function_body" and body.prev_sibling is not None:
            name = _declared_name(body.prev_sibling)
            (judging if _judges(body) else empty).add(name)
    return frozenset(empty - judging)


def _declared_name(signature):
    while signature is not None and signature.type != "function_signature":
        signature = first_child(signature, "function_signature")
    return None if signature is None else text(signature.child_by_field_name("name"))


def _judges(body):
    """Whether a function calls other code or compares texts."""
    if any(
        kind == "call" and name not in _SAME_TEXT and text(base) not in _SAME_TEXT
        for base, operations in call_chains(body.children)
        for kind, name, _node in operations
    ):
        return True
    return any(
        part.type in _CHOICES
        or part.type == "equality_expression"
        and first_child(part, "string_literal") is not None
        for part in descendants(body)
    )


class NamedChecks:
    """Mixin of ``Guards``."""

    def named_checks(self, nodes, truth):
        """``x`` where a function such as ``isValidName(x)`` accepted it."""
        base, operations = flatten(nodes)
        if not operations or operations[-1][0] != "call":
            return set()
        _kind, name, node = operations[-1]
        called = name or text(base)
        if not (_ACCEPTS if truth else _REJECTS).match(called):
            return set()
        known = self.reads.path_function(base, operations) is not None
        if known or called in empty_checks(self.names.library):
            return set()
        return {(self.subject(argument), HOST) for argument in given(node)}
