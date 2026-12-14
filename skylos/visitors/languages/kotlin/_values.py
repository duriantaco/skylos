"""Which parts of a Kotlin expression can end up in its value.

Conditions, subjects, lookup keys and parsed numbers choose or check a value;
they never become it. ``ValueReader`` lists those spans so that every rule that
asks about an expression ignores the same ones.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from skylos.visitors.languages.kotlin._chains import chain_start, receiver_start
from skylos.visitors.languages.kotlin._conditions import (
    NO_FACTS,
    ConditionReader,
    Facts,
    Scope,
    names_proven,
    with_local_targets,
    words,
)
from skylos.visitors.languages.kotlin._fixed import FixedValues
from skylos.visitors.languages.kotlin._forms import (
    Form,
    IfForm,
    TryForm,
    WhenForm,
    branch_end,
    form_at,
)
from skylos.visitors.languages.kotlin._lex import KotlinSource
from skylos.visitors.languages.kotlin._names import Assignments, Origins
from skylos.visitors.languages.kotlin._syntax import (
    GENERIC,
    IDENT,
    Span,
    occurrences,
    skip_space,
    split_operator,
    split_spans,
    statements,
    trim,
)

_CHOICE_RE = re.compile(r"(?<![\w.@])(?:if|when|try)\b")
_ELVIS_RE = re.compile(r"\?:")
_LEAVES_RE = re.compile(r"(?:return|throw|break|continue)\b(?:@(?P<label>\w+))?")
_RUN_RE = re.compile(r"run\s*\{")
_PLAIN_CALL_RE = re.compile(rf"(?P<name>{IDENT})\s*\(")
_NUMERIC_TOKEN_RE = re.compile(r"\d\w*(?:\.\d\w*)?|[^\W\d]\w*|\?:|\.\.<?|\S")
_ARITHMETIC = frozenset({"+", "-", "*", "/", "%", "(", ")", "?:"})
_RANGE_WORDS = frozenset({"..", "..<", "downTo", "step", "until"})
_POSITIONS_RE = re.compile(r"\.\s*indices\s*$")
_CHOOSING_FUNCTIONS = frozenset({"maxOf", "minOf"})
_NUMBER_MEMBER_RE = re.compile(
    r"(?:\?\s*)?\.\s*(?P<name>(?:toInt|toLong|toShort|toByte|toDouble|toFloat|toBoolean|"
    r"toBigDecimal|toBigInteger|toUInt|toULong)(?:OrNull)?)\s*\(\s*\d*\s*\)"
)
_PARSER_RE = re.compile(
    r"(?:(?P<package>\bjava\s*\.\s*(?:lang|util)\s*\.\s*)|(?<![\w.]))"
    r"(?P<owner>Integer|Long|Short|Byte|Double|Float|Boolean|UUID)"
    r"\s*\.\s*(?:parseInt|parseLong|parseShort|parseByte|parseDouble|parseFloat|"
    r"parseBoolean|valueOf|fromString)\s*\("
)
_ENUM_LOOKUP_RE = re.compile(
    rf"(?P<owner>\b{IDENT}(?:\s*\.\s*{IDENT})*)\s*\.\s*valueOf\s*\("
    rf"|\b(?P<generic>enumValueOf)\s*{GENERIC}\s*\("
)
_LOOKUP_RE = re.compile(
    r"(?:\?\s*)?\.\s*(?P<by_key>get|getValue|getOrDefault|getOrElse)\s*\("
    r"|(?:\?\s*)?\.\s*(?P<by_test>find|first|firstOrNull|last|lastOrNull|single|"
    r"singleOrNull)\s*\{"
    r"|\["
)
_FILTER_RE = re.compile(r"(?:\?\s*)?\.\s*(?P<method>takeIf|takeUnless)\s*\{")
_CALL_RE = re.compile(rf"(?P<dot>\.\s*)?(?<![\w`])(?P<name>{IDENT})\s*\(")
# Calls whose result still holds the text they were given. The result of any
# other call, such as a lookup by id, is the called code's own data.
_KEEPS_TEXT = frozenset(
    {
        "File",
        "Path",
        "String",
        "StringBuilder",
        "URI",
        "URL",
        "Url",
        "append",
        "arrayOf",
        "checkNotNull",
        "concat",
        "ifEmpty",
        "listOf",
        "listOfNotNull",
        "mutableListOf",
        "plus",
        "replace",
        "requireNotNull",
        "resolve",
        "setOf",
    }
)
_KEEPS_TEXT_ON_TYPES = frozenset({"create", "decode", "format", "get", "of", "valueOf"})
_TYPE_OR_TEXT_RE = re.compile(r"(?:(?:^|\.)\s*[A-Z]\w*|\")\s*$")
_WORDS_BEFORE_PARENTHESIS = frozenset({"as", "else", "in", "is", "return", "throw"})
_LAMBDA_NAME_RE = re.compile(rf"\s*(?P<name>{IDENT})\s*(?::[^{{}}\n]*?)?->")


class ValueReader:
    def __init__(
        self,
        lexed: KotlinSource,
        origins: Origins,
        values: FixedValues,
        conditions: ConditionReader,
        assignments: Assignments,
    ) -> None:
        self.lexed = lexed
        self.origins = origins
        self.values = values
        self.conditions = conditions
        self.assignments = assignments

    def ignored(
        self, start: int, end: int, kind: str | None, scope: Scope
    ) -> Iterator[Span]:
        """Yield the spans of an expression that its value cannot contain."""
        yield from self.parsed(start, end)
        yield from self._looked_up(start, end)
        yield from _Choices(self, (start, end), kind, scope).spans()

    def parsed(self, start: int, end: int) -> Iterator[Span]:
        """Yield calls that return a number, a UUID or an enum entry."""
        code = self.lexed.code
        for match in _NUMBER_MEMBER_RE.finditer(code, start, end):
            if self.origins.is_library_member(match.group("name")):
                yield receiver_start(self.lexed, match.start()), match.end()
        for match in _PARSER_RE.finditer(code, start, end):
            packages = ("java.util.",) if match.group("owner") == "UUID" else ()
            if match.group("package") or self.origins.is_library_type(
                match.group("owner"), packages
            ):
                yield from self._whole_call(match)
        for match in _ENUM_LOOKUP_RE.finditer(code, start, end):
            if self._is_enum_lookup(match):
                yield from self._whole_call(match)

    def is_number(
        self,
        start: int,
        end: int,
        numeric: set[str],
        extra: frozenset[str] = frozenset(),
    ) -> bool:
        """Whether an expression can only be a number, enum entry or UUID."""
        code = self.lexed.code
        text = list(code[start:end])
        for first, last in (*self.parsed(start, end), *self.left_behind(start, end)):
            for index in range(max(first, start), min(last, end)):
                text[index - start] = " "
            text[max(first, start) - start] = "0"
        words = _ARITHMETIC | numeric
        for name in _CHOOSING_FUNCTIONS:
            if self.origins.is_library_function(name, start):
                words |= {name, ","}
        tokens = _NUMERIC_TOKEN_RE.findall("".join(text))
        return bool(tokens) and all(
            token[0].isdigit() or token in words or token in extra for token in tokens
        )

    def counts(self, start: int, end: int, numeric: set[str]) -> bool:
        """Whether a ``for`` loop over this expression yields numbers only."""
        return bool(
            _POSITIONS_RE.search(self.lexed.code, start, end)
        ) or self.is_number(start, end, numeric, _RANGE_WORDS)

    def left_behind(self, start: int, end: int) -> Iterator[Span]:
        """Yield elvis operands that jump away, such as ``?: return``."""
        code = self.lexed.code
        for match in _ELVIS_RE.finditer(code, start, end):
            operand = skip_space(code, match.end())
            if self.jumps(operand, (start, end)):
                limit = self.lexed.template_end(match.start(), end)
                yield match.start(), branch_end(self.lexed, operand, limit)

    def results(self, start: int, end: int) -> list[Span]:
        """The expressions a value can come from, without those that jump away."""
        found = []
        waiting = [(start, end)]
        while waiting:
            start, end = self.values.unwrap(*waiting.pop())
            form = form_at(self.lexed, start, end)
            if form is not None and form.end == end:
                choices = _result_bodies(form)
            else:
                choices = split_operator(self.lexed, start, end, "?:")
            if len(choices) < 2:
                found.append((start, end))
                continue
            for choice in choices:
                first, last = self._last_expression(*choice)
                if first < last and not self.leaves(first):
                    waiting.append((first, last))
        return found

    def _last_expression(self, start: int, end: int) -> Span:
        if self.lexed.code.startswith("{", start):
            inner = statements(self.lexed, start + 1, end - 1)
            start, end = inner[-1] if inner else (start, start)
        return trim(self.lexed.code, start, end)

    def looked_up_by(self, start: int, end: int) -> Iterator[Span]:
        """Yield arguments that choose what a call returns but are not in it."""
        for match in _CALL_RE.finditer(self.lexed.code, start, end):
            closing = self.lexed.close_of(match.end() - 1)
            if closing != -1 and not self._keeps_text(match):
                yield match.end(), min(closing, end)

    def _keeps_text(self, match: re.Match) -> bool:
        name = match.group("name").strip("`")
        if name in _KEEPS_TEXT or name in _WORDS_BEFORE_PARENTHESIS:
            return True
        if name not in _KEEPS_TEXT_ON_TYPES or match.group("dot") is None:
            return False
        code = self.lexed.code
        first = chain_start(code, match.start() - 1, self.lexed)
        return bool(_TYPE_OR_TEXT_RE.search(code[first : match.start()]))

    def is_canonical(self, start: int, end: int, normalized: set[str]) -> bool:
        results = self.results(start, end)
        return bool(results) and all(
            self.conditions.paths.is_canonical(*result, normalized)
            for result in results
        )

    def leaves(self, position: int) -> bool:
        """Whether the statement at ``position`` never reaches the next one."""
        return self._exit_label(position) is not None

    def jumps(self, position: int, expression: Span) -> bool:
        """Whether the code at ``position`` leaves ``expression`` for good."""
        label = self._exit_label(position)
        if label is None:
            return False
        text = self.lexed.code[slice(*expression)]
        if label:
            return re.search(rf"(?<![\w@]){re.escape(label)}\b", text) is None
        return re.search(r"\bfun\b", text) is None

    def _exit_label(self, position: int) -> str | None:
        """The label a jump names, an empty one for a plain jump, else None."""
        code = self.lexed.code
        jump = _LEAVES_RE.match(code, position)
        if jump:
            return jump.group("label") or ""
        block = _RUN_RE.match(code, position)
        if block:
            return self._exit_of_run(position, block.end())
        call = _PLAIN_CALL_RE.match(code, position)
        stops = call and self.origins.never_returns(call.group("name"), position)
        return "" if stops else None

    def _exit_of_run(self, position: int, body: int) -> str | None:
        if not self.origins.is_library_function("run", position):
            return None
        for start, _ in statements(self.lexed, body, self.lexed.close_of(body - 1)):
            label = self._exit_label(skip_space(self.lexed.code, start))
            if label is not None:
                return None if label == "run" else label
        return None

    def _is_enum_lookup(self, match: re.Match) -> bool:
        if match.group("generic"):
            return self.origins.is_library_function("enumValueOf", match.start())
        segments = re.sub(r"[\s`]", "", match.group("owner")).split(".")
        return all(part[:1].isupper() for part in segments) and self.origins.is_enum(
            segments[-1]
        )

    def _whole_call(self, match: re.Match) -> Iterator[Span]:
        closing = self.lexed.close_of(match.end() - 1)
        if closing != -1:
            yield match.start(), closing + 1

    def _looked_up(self, start: int, end: int) -> Iterator[Span]:
        code = self.lexed.code
        for match in _LOOKUP_RE.finditer(code, start, end):
            opening = match.end() - 1
            closing = self.lexed.close_of(opening)
            method = match.group("by_key") or match.group("by_test")
            first = receiver_start(self.lexed, match.start())
            if (
                closing == -1
                or first >= match.start()
                or (method and not self.origins.is_library_member(method))
                or not self.values.has_fixed_elements(first, match.start())
            ):
                continue
            arguments = split_spans(code, opening + 1, closing)
            if method == "getOrDefault" and len(arguments) == 2:
                yield first, arguments[1][0]
            else:
                yield first, closing + 1


def _result_bodies(form: Form) -> list[Span]:
    if isinstance(form, IfForm):
        return [form.then, form.other] if form.other else []
    if isinstance(form, WhenForm):
        return [entry.body for entry in form.entries]
    if isinstance(form, TryForm):
        return [form.body, *(block for _, block in form.catches)]
    return []


class _Choices:
    """Reads the conditions inside one expression for one kind of sink."""

    def __init__(
        self, reader: ValueReader, expression: Span, kind: str | None, scope: Scope
    ) -> None:
        self.reader = reader
        self.lexed = reader.lexed
        self.expression = expression
        self.kind = kind
        self.scope = scope

    def spans(self) -> Iterator[Span]:
        yield from self._filtered()
        if names_proven(words("it"), self.kind):
            yield from self.reader.conditions.words.stripped(*self.expression)
        yield from self.reader.left_behind(*self.expression)
        for match in _CHOICE_RE.finditer(self.lexed.code, *self.expression):
            limit = self.lexed.template_end(match.start(), self.expression[1])
            form = form_at(self.lexed, match.start(), limit)
            if isinstance(form, IfForm):
                yield from self._if(form)
            elif isinstance(form, WhenForm):
                yield from self._when(form)
            elif isinstance(form, TryForm):
                yield from self._try(form)

    def _filtered(self) -> Iterator[Span]:
        code = self.lexed.code
        for match in _FILTER_RE.finditer(code, *self.expression):
            closing = self.lexed.close_of(match.end() - 1)
            first = receiver_start(self.lexed, match.start())
            if (
                closing != -1
                and first < match.start()
                and self.reader.origins.is_library_member(match.group("method"))
                and self._passes_only_safe((first, match.start()), match, closing)
            ):
                yield first, closing + 1

    def _passes_only_safe(self, receiver: Span, match: re.Match, closing: int) -> bool:
        named = _LAMBDA_NAME_RE.match(self.lexed.code, match.end(), closing)
        name = named.group("name") if named else "it"
        body = named.end() if named else match.end()
        if len(statements(self.lexed, body, closing)) != 1:
            return False
        outcome = self.reader.conditions.read(
            body, closing, self._inside(name, *receiver)
        )
        passes = outcome.holds if match.group("method") == "takeIf" else outcome.fails
        return name in names_proven(with_local_targets(passes), self.kind)

    def _inside(self, name: str, start: int, end: int) -> Scope:
        normalized = set(self.scope.normalized)
        known = self.reader.is_canonical(start, end, normalized)
        normalized.discard(name)
        if known:
            normalized.add(name)
        return Scope(normalized, self.scope.is_request_data)

    def _if(self, form: IfForm) -> Iterator[Span]:
        outcome = self.reader.conditions.read(*form.condition, self.scope)
        yield form.start, form.then[0]
        yield from self._branch(form.then, outcome.holds)
        if form.other:
            yield form.then[1], form.other[0]
            yield from self._branch(form.other, outcome.fails)

    def _when(self, form: WhenForm) -> Iterator[Span]:
        position = form.start
        missed = NO_FACTS
        ignored = []
        for entry in form.entries:
            holds = missed
            if not entry.is_else:
                outcome = self.reader.conditions.read_entry(form, entry, self.scope)
                holds = with_local_targets(missed | outcome.holds)
                missed = with_local_targets(missed | outcome.fails)
            ignored.append((position, entry.body[0]))
            ignored.extend(self._branch(entry.body, holds))
            position = entry.body[1]
        ignored.append((position, form.end))
        if form.subject_name and self._is_read(form.subject_name, form, ignored):
            ignored = ignored[1:]
        yield from ignored

    def _try(self, form: TryForm) -> Iterator[Span]:
        yield form.start, form.body[0]
        end = form.body[1]
        for _, block in form.catches:
            yield end, block[0]
            yield from self._branch(block, NO_FACTS)
            end = block[1]
        if form.last:
            yield end, form.last[1]

    def _is_read(self, name: str, form: WhenForm, ignored: list[Span]) -> bool:
        """Whether a branch returns the name bound in ``when (val name = ...)``."""
        return any(
            not any(start <= at < end for start, end in ignored)
            for at, _ in occurrences(self.lexed, {name}, (form.start, form.end))
        )

    def _branch(self, body: Span, facts: Facts) -> Iterator[Span]:
        if self._leaves(body):
            yield body
            return
        names = names_proven(facts, self.kind)
        if names and not names & self.reader.assignments.between(*body):
            yield from occurrences(self.lexed, names, body)

    def _leaves(self, body: Span) -> bool:
        code = self.lexed.code
        if not code.startswith("{", body[0]):
            return self.reader.jumps(body[0], self.expression)
        return any(
            self.reader.jumps(skip_space(code, start), self.expression)
            for start, _ in statements(self.lexed, body[0] + 1, body[1] - 1)
        )
