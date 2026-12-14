"""What a Kotlin condition proves about the names it tests."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from skylos.visitors.languages.kotlin._chains import chain_start
from skylos.visitors.languages.kotlin._fixed import FixedValues
from skylos.visitors.languages.kotlin._forms import WhenEntry, WhenForm
from skylos.visitors.languages.kotlin._lex import KotlinSource
from skylos.visitors.languages.kotlin._names import Assignments
from skylos.visitors.languages.kotlin._paths import PathReader
from skylos.visitors.languages.kotlin._syntax import (
    IDENT,
    Span,
    names_in,
    split_operator,
    split_spans,
    top_tokens,
    trim,
)
from skylos.visitors.languages.kotlin._words import WordReader

FIXED = "fixed"
WORDS = "words"
UNDER_ROOT = "path"
KNOWN_TARGET = "redirect"
# Letters, digits, "_" and "-" cannot leave the text they are put in, but they
# can still name another host.
WORD_SAFE_KINDS = frozenset({"sql", "cmd", "xss", "xss_attr", "code"})
_LOCAL_TARGET = ("starts /", "not starts //")

# A fact is about a name, or about a file expression such as ``File(base, name)``.
Fact = tuple[str, str]
Facts = frozenset[Fact]
NO_FACTS: Facts = frozenset()

_NAME_RE = re.compile(rf"(?P<name>{IDENT})\s*(?:!!)?")
_EVERY_RE = re.compile(r"\.\s*all\s*[({]")
_NEGATED_CALL_RE = re.compile(r"\s*\.\s*not\s*\(\s*\)$")
_LAST_CALL_RE = re.compile(r"\.\s*(?P<method>\w+)\s*$")
_EQUALITY = {"==": True, "===": True, "!=": False, "!==": False}


@dataclass(frozen=True)
class Outcome:
    """Facts that hold when a condition is true, and when it is false."""

    holds: Facts = NO_FACTS
    fails: Facts = NO_FACTS

    def negated(self) -> Outcome:
        return Outcome(self.fails, self.holds)

    def without(self, names: set[str]) -> Outcome:
        """Leave out what is said about names the condition itself changes."""
        if not names:
            return self
        return Outcome(
            frozenset(fact for fact in self.holds if not names_in(fact[0]) & names),
            frozenset(fact for fact in self.fails if not names_in(fact[0]) & names),
        )


@dataclass(frozen=True)
class Scope:
    """The flow knowledge a condition is read with.

    ``is_request_data(start, end, kind)`` tells whether an expression can hold
    request data that is not safe for ``kind``.
    """

    normalized: set[str]
    is_request_data: Callable[[int, int, str], bool]


def fixed(name: str) -> Facts:
    return frozenset({(name, FIXED), (name, UNDER_ROOT), (name, KNOWN_TARGET)})


def words(name: str) -> Facts:
    return frozenset({(name, WORDS), (name, UNDER_ROOT), (name, KNOWN_TARGET)})


def names_proven(facts: Facts, kind: str | None) -> set[str]:
    """Names whose facts make them safe for ``kind``; None asks for every kind."""
    wanted = {kind} if kind in (UNDER_ROOT, KNOWN_TARGET) else {FIXED}
    if kind in WORD_SAFE_KINDS:
        wanted.add(WORDS)
    return {name for name, fact in facts if fact in wanted}


def with_local_targets(facts: Facts) -> Facts:
    """Add the redirect fact for names proven to start with one slash only."""
    local = {
        (name, KNOWN_TARGET)
        for name, fact in facts
        if fact == _LOCAL_TARGET[0] and (name, _LOCAL_TARGET[1]) in facts
    }
    return facts | local


class ConditionReader:
    def __init__(
        self, lexed: KotlinSource, values: FixedValues, assignments: Assignments
    ) -> None:
        self.lexed = lexed
        self.values = values
        self.assignments = assignments
        self.paths = PathReader(lexed, values)
        self.words = WordReader(lexed, values)

    def read(self, start: int, end: int, scope: Scope) -> Outcome:
        changed = self.assignments.between(start, end)
        return self._read(start, end, scope).without(changed)

    def _read(self, start: int, end: int, scope: Scope) -> Outcome:
        start, end = self.values.unwrap(start, end)
        alternatives = split_operator(self.lexed, start, end, "||")
        if len(alternatives) > 1:
            return _any_of([self._read(*part, scope) for part in alternatives])
        required = split_operator(self.lexed, start, end, "&&")
        if len(required) > 1:
            parts = [self._read(*part, scope).negated() for part in required]
            return _any_of(parts).negated()
        return self._comparison(start, end, scope)

    def read_entry(self, form: WhenForm, entry: WhenEntry, scope: Scope) -> Outcome:
        """Read one ``when`` branch head, with or without a subject."""
        heads = split_spans(self.lexed.code, *entry.head)
        guarded = len(split_operator(self.lexed, *entry.head, "if")) > 1
        if not heads or guarded:
            return Outcome()
        changed = self.assignments.between(*entry.head)
        if form.subject is None:
            outcomes = [self._read(*head, scope) for head in heads]
            return _any_of(outcomes).without(changed)
        subject = form.subject_name or self._name(*form.subject)
        if subject is None:
            return Outcome()
        outcomes = [self._matches(subject, *head, scope) for head in heads]
        return _any_of(outcomes).without(changed)

    def _matches(self, subject: str, start: int, end: int, scope: Scope) -> Outcome:
        start, end = trim(self.lexed.code, start, end)
        tokens = [token for _, token in top_tokens(self.lexed, start, end)]
        if tokens[:1] == ["in"]:
            return self._member_of(subject, start + len("in"), end, scope)
        if tokens[:2] == ["!", "in"]:
            opening = self.lexed.code.index("in", start) + len("in")
            return self._member_of(subject, opening, end, scope).negated()
        if self.values.is_scalar(start, end):
            return Outcome(holds=fixed(subject))
        return Outcome()

    def _comparison(self, start: int, end: int, scope: Scope) -> Outcome:
        operators = []
        previous = ""
        for position, token in top_tokens(self.lexed, start, end):
            if token in _EQUALITY or token == "in":
                operators.append((position, token, previous))
            elif token == "matches" and previous not in {".", "?."}:
                operators.append((position, token, previous))
            previous = token
        if not operators:
            return self._call(start, end, scope)
        position, token, previous = operators[0]
        if len(operators) > 1:
            return Outcome()
        if token == "in":
            return self._membership(start, end, position, previous == "!", scope)
        if token == "matches":
            return self._full_match((start, position), (position + len(token), end))
        return self._equality(start, end, position, token, scope)

    def _equality(
        self, start: int, end: int, position: int, operator: str, scope: Scope
    ) -> Outcome:
        sides = ((start, position), (position + len(operator), end))
        outcome = Outcome()
        for this, other in (sides, sides[::-1]):
            text = self.lexed.code[slice(*other)].strip()
            name = self._name(*this)
            if name is not None and self.values.is_scalar(*other):
                outcome = Outcome(holds=fixed(name))
            elif name is None and text == "true":
                outcome = self._read(*this, scope)
            elif name is None and text == "false":
                outcome = self._read(*this, scope).negated()
        return outcome if _EQUALITY[operator] else outcome.negated()

    def _membership(
        self, start: int, end: int, position: int, negated: bool, scope: Scope
    ) -> Outcome:
        left_end = self.lexed.code.rindex("!", start, position) if negated else position
        name = self._name(start, left_end)
        if name is None:
            return Outcome()
        outcome = self._member_of(name, position + len("in"), end, scope)
        return outcome.negated() if negated else outcome

    def _member_of(self, name: str, start: int, end: int, scope: Scope) -> Outcome:
        is_member_test = self.values.origins.is_library_member("contains")
        if is_member_test and self.values.is_collection(start, end):
            return Outcome(holds=fixed(name))
        is_range = ".." in self.lexed.code[start:end]
        if is_range or scope.is_request_data(start, end, KNOWN_TARGET):
            return Outcome()
        return Outcome(holds=frozenset({(name, KNOWN_TARGET)}))

    def _call(self, start: int, end: int, scope: Scope) -> Outcome:
        code = self.lexed.code
        if code.startswith("!", start) and not code.startswith("!!", start):
            return self._read(start + 1, end, scope).negated()
        negated = _NEGATED_CALL_RE.search(code, start, end)
        if negated:
            return self._read(start, negated.start(), scope).negated()
        opening = last_parenthesis(self.lexed, start, end)
        method = _LAST_CALL_RE.search(code, start, opening) if opening != -1 else None
        if method is None or chain_start(code, opening - 1, self.lexed) != start:
            return self._letters_only(start, end)
        receiver = (start, _before_safe_call(code, start, method.start()))
        arguments = split_spans(code, opening + 1, end - 1)
        if len(arguments) != 1:
            return Outcome()
        if method.group("method") == "all":
            return self._letters_only(start, end)
        return self._method(method.group("method"), receiver, arguments[0], scope)

    def _method(
        self, method: str, receiver: Span, argument: Span, scope: Scope
    ) -> Outcome:
        if method in {"contains", "containsKey"}:
            name = self._name(*argument)
            return self._member_of(name, *receiver, scope) if name else Outcome()
        if method == "equals":
            return self._equal_call(receiver, argument)
        if not self.values.origins.is_library_member(method):
            return Outcome()
        if method == "matches":
            outcome = self._full_match(receiver, argument)
            return outcome if outcome.holds else self._full_match(argument, receiver)
        if method == "startsWith":
            return self._prefix(receiver, argument, scope)
        return Outcome()

    def _equal_call(self, receiver: Span, argument: Span) -> Outcome:
        for this, other in ((receiver, argument), (argument, receiver)):
            name = self._name(*this)
            if name is not None and self.values.is_scalar(*other):
                return Outcome(holds=fixed(name))
        return Outcome()

    def _prefix(self, receiver: Span, argument: Span, scope: Scope) -> Outcome:
        holds: set[Fact] = set()
        fails: set[Fact] = set()
        name = self._name(*receiver)
        literal = self._literal(argument)
        if name is not None and literal == "/":
            holds.add((name, _LOCAL_TARGET[0]))
        if name is not None and literal == "//":
            fails.add((name, _LOCAL_TARGET[1]))
        file = self.paths.file_of(*receiver)
        if (
            file is not None
            and self.paths.is_inside(receiver, argument, scope.normalized)
            and not scope.is_request_data(*argument, UNDER_ROOT)
        ):
            holds.add((file, UNDER_ROOT))
        return Outcome(frozenset(holds), frozenset(fails))

    def _full_match(self, tested: Span, pattern: Span) -> Outcome:
        """Read ``x.matches(Regex("[a-z]+"))``, which tests all of ``x``."""
        name = self._name(*tested)
        if name is None or not self.words.matches_words(pattern):
            return Outcome()
        return Outcome(holds=words(name))

    def _letters_only(self, start: int, end: int) -> Outcome:
        """Read ``x.all { it.isLetterOrDigit() }``."""
        test = _EVERY_RE.search(self.lexed.code, start, end)
        if test is None or self.lexed.close_of(test.end() - 1) != end - 1:
            return Outcome()
        name = self._name(start, test.start())
        if (
            name is None
            or not self.values.origins.is_library_member("all")
            or not self.words.tests_letters(test.end() - 1)
        ):
            return Outcome()
        return Outcome(holds=words(name))

    def _literal(self, span: Span) -> str | None:
        start, end = trim(self.lexed.code, *span)
        literal = self.lexed.string_at(start)
        if literal is None or literal.exprs or literal.end != end:
            return None
        return literal.literal_text

    def _name(self, start: int, end: int) -> str | None:
        start, end = self.values.unwrap(start, end)
        match = _NAME_RE.fullmatch(self.lexed.code, start, end)
        if match is None or self.values.is_scalar(start, end):
            return None
        return match.group("name").strip("`")


def _any_of(outcomes: list[Outcome]) -> Outcome:
    holds = with_local_targets(outcomes[0].holds)
    fails = outcomes[0].fails
    for outcome in outcomes[1:]:
        holds &= with_local_targets(outcome.holds)
        fails |= outcome.fails
    return Outcome(holds, with_local_targets(fails))


def last_parenthesis(lexed: KotlinSource, start: int, end: int) -> int:
    """The opener of the call that ends at ``end``, or -1."""
    last = -1
    for position, token in top_tokens(lexed, start, end):
        last = position if token == "(" else last
    return last if last != -1 and lexed.close_of(last) == end - 1 else -1


def _before_safe_call(code: str, start: int, dot: int) -> int:
    return dot - 1 if dot > start and code[dot - 1] == "?" else dot
