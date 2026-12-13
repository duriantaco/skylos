"""Follows known values through one C# body, statement by statement."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace

from .._statements import _parse_block, _Statement
from .changes import Changes, find_changes
from .closures import closure_changes
from .declared import declared_names
from .evaluator import Evaluator
from .facts import (
    FIXED,
    ITEMS,
    LISTING,
    LOOKED_UP,
    MAP,
    MUTABLE,
    NONE,
    Env,
    Facts,
    element_of,
    meet,
    meet_envs,
    root_of,
    surviving,
)
from .items import Item, statement_items
from .nodes import Node, access_path
from .parser import Expressions


@dataclass(frozen=True)
class Record:
    """An expression and what is known where it runs."""

    start: int
    end: int
    node: Node
    env: Env


class Knowledge:
    """Keeps facts only as long as no other code can have changed them."""

    def __init__(
        self,
        source: Expressions,
        evaluator: Evaluator,
        declared: Counter[str],
        types: dict[str, str],
    ) -> None:
        self.source = source
        self.evaluator = evaluator
        self.types = types
        self.own = set(types)
        self._declared = declared
        self._unstable = closure_changes(source, declared)
        everything = self.changes(0, len(source.tokens))
        self._shared = frozenset(everything.touched)
        for name in list(everything.written):
            if name not in self.own:
                everything.written[name] -= 1
        # What a lambda may rely on: names that never change again.
        self._settled = replace(everything, calls_self=True)

    def changes(self, first: int, last: int) -> Changes:
        return find_changes(self.source, first, last)

    def after(self, env: Env, changes: Changes) -> Env:
        kept = surviving(env, changes, self.own.__contains__, self._shared)
        for name in changes.written:
            # ``int n`` holds a number whatever is assigned to it.
            if name in env and self._declared[name] == 1:
                typed = self.evaluator.declared(self.types.get(name, ""))
                if typed:
                    kept[name] = typed
        return kept

    def after_range(self, env: Env, first: int, last: int) -> Env:
        return self.after(env, self.changes(first, last))

    def learned(self, env: Env, path: str, facts: Facts) -> Env:
        return self.stable({**env, path: facts})

    def stable(self, env: Env) -> Env:
        return surviving(env, self._unstable, lambda name: True)

    def in_closure(self, env: Env, parameters: Iterable[str]) -> Env:
        known = surviving(env, self._settled, self.own.__contains__)
        return {**known, **dict.fromkeys(parameters, NONE)}

    def assume(self, node: Node | None, env: Env, changes: Changes, *, truth: bool):
        """What holds after a condition turned out ``truth``."""
        before = self.after(env, changes)
        if node is None:
            return before
        learned = self.evaluator.checks.refine(node, before, truth=truth)
        kept = self.after(learned, changes)
        for name, facts in learned.items():
            if LOOKED_UP in facts and changes.written[name] == 1:
                kept[name] = FIXED
                self.own.add(name)
        return self.stable(kept)

    def outside(self, env: Env | None, first: int, last: int) -> Env | None:
        """``env`` after a block, without the variables the block declared."""
        if env is None:
            return None
        declared = declared_names(self.source, first, last)
        return {
            path: facts for path, facts in env.items() if not declared[root_of(path)]
        }


class Flow:
    """Walks the statements; an ``Env`` of ``None`` is code never reached."""

    def __init__(self, knowledge: Knowledge, masked: str) -> None:
        self.records: list[Record] = []
        self._knowledge = knowledge
        self._evaluator = knowledge.evaluator
        self._source = knowledge.source
        self._masked = masked
        self._switches: list[list[Env]] = []
        self._steps = {
            "block": self._block,
            "if": self._if,
            "loop": self._loop,
            "switch": self._switch,
            "try": self._try,
            "wrapper": self._wrapper,
            "decl": self._local_function,
        }

    def follow(self, env: Env) -> None:
        self._sequence(_parse_block(self._masked, 0, len(self._masked)), env)

    def _sequence(self, statements: list[_Statement], env: Env | None) -> Env | None:
        for statement in statements:
            # Unreachable code is still scanned, with nothing known about it.
            following = self._statement(statement, {} if env is None else env)
            env = None if env is None else following
        return env

    def _statement(self, statement: _Statement, env: Env) -> Env | None:
        first, last = self._source.span(statement.start, statement.end)
        if first >= last and statement.kind != "block":
            return env
        step = self._steps.get(statement.kind, self._plain)
        return step(statement, first, last, env)

    def _plain(self, statement: _Statement, first: int, last: int, env: Env):
        word = self._source.tokens[first].text
        if word == "break" and self._switches:
            self._switches[-1].append(env)
        if word in {"break", "continue"}:
            return None
        if statement.kind == "label":
            return env
        env = self._run(first, last, env)
        leaves = word == "yield" and self._source.tokens[last - 1].text == "break"
        return None if leaves or statement.kind == "exit" else env

    def _run(self, first: int, last: int, env: Env) -> Env:
        for item in statement_items(self._source, first, last):
            env = self._run_item(item, env)
        return env

    def _run_item(self, item: Item, env: Env) -> Env:
        node, name, facts = item.node, item.name, NONE
        if node is not None and node.kind == "assign":
            name = access_path(node.parts[0])
            for part in node.parts:
                self._record(part, env)
            facts = self._assigned(node, env)
        elif node is not None:
            self._record(node, env)
            facts = self._evaluator.known(node, env, item.type)
        env = self._knowledge.after_range(env, item.first, item.last)
        if item.name:
            self._knowledge.own.add(name)
            self._knowledge.types[name] = item.type
            facts |= self._evaluator.declared(item.type)
        return self._knowledge.learned(env, name, facts) if name else env

    def _assigned(self, node: Node, env: Env) -> Facts:
        target, value = node.parts
        path = access_path(target)
        if node.text == "=":
            stored = self._knowledge.types.get(path, "")
            facts = self._evaluator.known(value, env, stored)
        elif node.text == "+=":
            joined = Node("binary", target.start, value.end, (target, value), "+")
            facts = self._evaluator.known(joined, env)
        elif node.text == "??=":
            before = self._evaluator.facts(target, env)
            facts = meet(before, self._evaluator.facts(value, env)) or NONE
        else:
            facts = NONE
        return facts if path in self._knowledge.own else facts - MUTABLE

    def _record(self, node: Node, env: Env) -> None:
        span = self._source.span(node.start, node.end)
        changes = self._knowledge.changes(*span)
        if +changes.written:
            env = self._knowledge.after(env, changes)
        self.records.append(Record(node.start, node.end, node, env))
        self._closures(node, env, ())

    def _closures(self, node: Node, env: Env, hidden: tuple[str, ...]) -> None:
        if node.kind == "lambda":
            hidden = (*hidden, *filter(None, node.text.split(",")))
        for part in node.parts:
            if part.kind == "block":
                self._closure_body(part.start + 1, part.end - 1, env, hidden)
            else:
                self._closures(part, env, hidden)

    def _closure_body(
        self, start: int, end: int, env: Env, parameters: Iterable[str]
    ) -> None:
        switches, self._switches = self._switches, []
        self._sequence(
            _parse_block(self._masked, start, end),
            self._knowledge.in_closure(env, parameters),
        )
        self._switches = switches

    def _condition(
        self, first: int, last: int, env: Env
    ) -> tuple[Node | None, Changes]:
        node = self._source.parse_tokens(first, last)
        if node is not None:
            self._record(node, env)
        return node, self._knowledge.changes(first, last)

    def _block(self, statement: _Statement, first: int, last: int, env: Env):
        after = self._sequence(statement.parts, env)
        return self._knowledge.outside(after, first, last)

    def _if(self, statement: _Statement, first: int, last: int, env: Env):
        node, changes = self._condition(*_header(self._source, first, last), env)
        body, otherwise = statement.parts
        assume = self._knowledge.assume
        after = self._statement(body, assume(node, env, changes, truth=True))
        other: Env | None = assume(node, env, changes, truth=False)
        if otherwise is not None:
            other = self._statement(otherwise, other)
        return meet_envs(after, other)

    def _wrapper(self, statement: _Statement, first: int, last: int, env: Env):
        if self._source.tokens[first + 1].text != "{":
            env = self._run(*_header(self._source, first, last), env)
        after = self._statement(statement.parts[0], env)
        return self._knowledge.outside(after, first, last)

    def _loop(self, statement: _Statement, first: int, last: int, env: Env):
        """Nothing the loop changes is known at its start or after it."""
        word = self._source.tokens[first].text
        opening, closing = _header(self._source, first, last)
        if word == "for":
            stop = _semicolon(self._source, opening, closing)
            env = self._run(opening, stop, env)
            opening = min(stop + 1, closing)
        entry = self._knowledge.after_range(env, first, last)
        if word in {"foreach", "await"}:
            inside = self._each(opening, closing, env, entry)
        elif word == "do":
            inside = entry
            tail = self._source.span(statement.parts[0].end, statement.end)[0]
            self._condition(*_header(self._source, tail, last), entry)
        else:
            inside = self._loop_condition(opening, closing, entry)
        self._switches.append([])
        self._statement(statement.parts[0], inside)
        self._switches.pop()
        return self._knowledge.outside(entry, first, last)

    def _loop_condition(self, first: int, last: int, entry: Env) -> Env:
        stop = _semicolon(self._source, first, last)
        if first >= stop:
            return entry
        node, changes = self._condition(first, stop, entry)
        return self._knowledge.assume(node, entry, changes, truth=True)

    def _each(self, first: int, last: int, env: Env, entry: Env) -> Env:
        tokens = self._source.tokens
        position = first
        while position < last and tokens[position].text != "in":
            position += 1
        node = self._source.parse_tokens(position + 1, last)
        if node is None or tokens[position - 1].kind != "id":
            return entry
        self._record(node, env)
        listed = self._evaluator.known(node, env)
        name = tokens[position - 1].text
        kind = "".join(token.text for token in tokens[first : position - 1])
        self._knowledge.own.add(name)
        self._knowledge.types[name] = kind
        facts = self._evaluator.declared(kind)
        if ITEMS in listed and MAP not in listed:
            facts |= FIXED
        elif LISTING in listed:
            facts |= element_of(listed)
        return self._knowledge.learned(entry, name, facts)

    def _switch(self, statement: _Statement, first: int, last: int, env: Env):
        subject, changes = self._condition(*_header(self._source, first, last), env)
        env = self._knowledge.after(env, changes)
        outcomes: list[Env | None] = []
        self._switches.append(outcomes)
        has_default = False
        for labels, body in _sections(statement.parts):
            patterns = [_case_pattern(self._source, label) for label in labels]
            has_default |= None in patterns
            known = env
            if subject is not None and None not in patterns:
                known = self._evaluator.checks.matched(subject, patterns, env)
            outcomes.append(self._sequence(body, self._knowledge.stable(known)))
        self._switches.pop()
        result = None if has_default else env
        for outcome in outcomes:
            result = meet_envs(result, outcome)
        return self._knowledge.outside(result, first, last)

    def _try(self, statement: _Statement, first: int, last: int, env: Env):
        block, final, *handlers = statement.parts
        after = self._statement(block, env)
        span = self._source.span(block.start, block.end)
        failed = self._knowledge.after_range(env, *span)
        for handler in handlers:
            after = meet_envs(after, self._statement(handler, failed))
        if final is None:
            return after
        start, end = self._source.span(final.start, final.end)
        self._statement(final, self._knowledge.after_range(env, first, start))
        if after is None:
            return None
        return self._knowledge.after_range(after, start, end)

    def _local_function(self, statement: _Statement, first: int, last: int, env: Env):
        tokens = self._source.tokens
        brace = first
        while brace < last and tokens[brace].text != "{":
            brace = self._source.closers.get(brace, brace) + 1
        names = {token.text for token in tokens[first:brace] if token.kind == "id"}
        if brace < last:
            self._closure_body(tokens[brace].end, statement.end - 1, env, names)
        return env


def _header(source: Expressions, first: int, last: int) -> tuple[int, int]:
    """Token range inside the parentheses of ``if (...)``."""
    index = first
    while index < last and source.tokens[index].text != "(":
        index += 1
    return index + 1, source.closers.get(index, index + 1)


def _semicolon(source: Expressions, first: int, last: int) -> int:
    """Index of the ``;`` that ends a part of a ``for`` header, or ``last``."""
    while first < last and source.tokens[first].text != ";":
        first = source.closers.get(first, first) + 1
    return min(first, last)


def _case_pattern(source: Expressions, label: _Statement) -> Node | None:
    """Pattern of ``case X:``; ``None`` for ``default`` and unknown ones."""
    first, last = source.span(label.start, label.end)
    if source.tokens[first].text != "case":
        return None
    return source.pattern(first + 1, last - 1)


def _sections(
    parts: list[_Statement],
) -> Iterator[tuple[list[_Statement], list[_Statement]]]:
    labels: list[_Statement] = []
    body: list[_Statement] = []
    for part in parts:
        if part.kind != "label":
            body.append(part)
            continue
        if body:
            yield labels, body
            labels, body = [], []
        labels.append(part)
    if body:
        yield labels, body
