"""Checks that stop a request flow although their effect cannot be read.

A scan of one function reports request data behind ``if (!isSafe(name)) return``
because it cannot tell what ``isSafe`` allows. A flow into another function is
weaker evidence, so there such a check is taken at its word.
"""

from __future__ import annotations

import re

from skylos.visitors.languages.kotlin._chains import chain_start
from skylos.visitors.languages.kotlin._conditions import (
    ConditionReader,
    Outcome,
    Scope,
    fixed,
    last_parenthesis,
)
from skylos.visitors.languages.kotlin._state import State
from skylos.visitors.languages.kotlin._syntax import IDENT, names_in

_CHECKING_NAME_RE = re.compile(
    r"_*(?:validate|verify|check|ensure|require|assert|guard|reject|enforce)(?![a-z])"
)
_NULL_CHECKS = {"requireNotNull", "checkNotNull", "assertNotNull"}
_REFUSING_NAME_RE = re.compile(
    r"(?i)invalid|unsafe|illegal|bad|forbidden|malicious|suspicious|disallowed|denied"
)
_NAME_BEFORE_RE = re.compile(rf"(?<![\w`])(?P<name>{IDENT})\s*$")


class CautiousConditionReader(ConditionReader):
    """Also accepts lists and project functions whose content is unknown."""

    def __init__(self, scanner, project_functions) -> None:
        super().__init__(scanner.lexed, scanner.values, scanner.assignments)
        self.project_functions = project_functions

    def _member_of(self, name: str, start: int, end: int, scope: Scope) -> Outcome:
        outcome = super()._member_of(name, start, end, scope)
        return Outcome(holds=fixed(name)) if outcome.holds else outcome

    def _call(self, start: int, end: int, scope: Scope) -> Outcome:
        outcome = super()._call(start, end, scope)
        if outcome.holds or outcome.fails:
            return outcome
        code = self.lexed.code
        opening = last_parenthesis(self.lexed, start, end)
        call = _NAME_BEFORE_RE.search(code, start, opening) if opening != -1 else None
        name = call.group("name").strip("`") if call else None
        if (
            name not in self.project_functions
            or chain_start(code, opening - 1, self.lexed) != start
        ):
            return Outcome()
        accepted = Outcome(
            frozenset(
                fact
                for subject in names_in(code[start:end]) - {name}
                for fact in fixed(subject)
            )
        )
        return accepted.negated() if _REFUSING_NAME_RE.search(name) else accepted


def accept_checked(code: str, statement: tuple[int, int], call, state: State) -> None:
    """Trust the values given to a statement such as ``validator.check(name)``."""
    start, end = statement
    if (
        call.name in _NULL_CHECKS
        or not _CHECKING_NAME_RE.match(call.name)
        or code[start : call.receiver_start].strip()
        or code[call.close_paren + 1 : end].strip()
    ):
        return
    for name in names_in(code[start:end]) & state.tainted.keys():
        state.assume(fixed(name))
