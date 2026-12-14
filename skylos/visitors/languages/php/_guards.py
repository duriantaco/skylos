"""What PHP conditions prove about the request data they test."""

from __future__ import annotations

from collections.abc import Callable

from . import _vocabulary as vocabulary
from . import models
from ._facts import KnownFacts, Outcomes, Proof, State, Syntax
from ._patterns import match_clears

_COMPARED = {"variable_name", "subscript_expression"}
_TRUE = {"true", "1"}
_ANSWERS = {"binary_expression", "unary_op_expression", "function_call_expression"}


class Guards:
    def __init__(
        self,
        syntax: Syntax,
        is_tainted: Callable,
        is_open: Callable,
        filter_clears: Callable,
    ) -> None:
        self.syntax = syntax
        self.is_tainted = is_tainted
        self.is_open = is_open
        self.filter_clears = filter_clears
        self.known = KnownFacts(syntax)
        self.comparisons = {
            "basename": self._is_own_name,
            "substr": self._starts_at_zero,
            "strncmp": self._starts_with,
            "strpos": self._found_first,
            "mb_strpos": self._found_first,
            "strcmp": self._are_same,
            "strcasecmp": self._are_same,
        }

    def effects(self, condition, state: State) -> Outcomes:
        """What holds when the condition is true, and when it is false."""
        node = self.syntax.unwrap(condition)
        if node is None:
            return set(), set()
        if node.type == "unary_op_expression":
            argument = node.child_by_field_name("argument")
            if self.syntax.operator(node) != "!" or argument is None:
                return set(), set()
            when_true, when_false = self.effects(argument, state)
            return when_false, when_true
        if node.type == "binary_expression":
            return self._binary(node, state)
        if node.type == "function_call_expression":
            return self._call(node, state), set()
        if node.type == "variable_name":
            return self.known.answers(node, state)
        return set(), set()

    def same(self, left, right, state: State, *, strict: bool) -> Proof:
        """What holds when two values are equal."""
        return self._equal(left, right, state, strict=strict)[0]

    def required(self, statement, state: State) -> Proof:
        """What holds after a statement such as ``ctype_digit($x) or die();``."""
        check = only_expression(statement)
        if check is None or check.type != "binary_expression":
            return set()
        left, right = self.syntax.sides(check)
        sign = self.syntax.operator(check)
        if sign not in {"or", "||", "and", "&&"} or not self._leaves(right):
            return set()
        return self.effects(left, state)[sign in {"and", "&&"}]

    def _leaves(self, node) -> bool:
        return node is not None and (
            node.type in {"throw_expression", "exit_statement"}
            or self.syntax.plain(node) in {"exit", "die"}
            or self.syntax.function(node) in models.TERMINATING_FUNCTIONS
        )

    def item_facts(self, name: str) -> State:
        """Facts about ``$name`` after one of its items was set."""
        return {}

    def facts(self, name: str, value, state: State) -> State:
        """Facts about ``$name`` after it was set to ``value``."""
        value = self.syntax.unwrap(value)
        answers: Outcomes = (set(), set())
        if value is not None and value.type in _ANSWERS:
            answers = self.effects(value, state)
        return self.known.about(name, value, state, answers)

    def _binary(self, node, state: State) -> Outcomes:
        left, right = self.syntax.sides(node)
        sign = self.syntax.operator(node)
        if left is None or right is None:
            return set(), set()
        if sign in {"&&", "and", "||", "or"}:
            first, second = self.effects(left, state), self.effects(right, state)
            if sign in {"&&", "and"}:
                return first[0] | second[0], first[1] & second[1]
            return first[0] & second[0], first[1] | second[1]
        if sign not in {"===", "==", "!==", "!="}:
            return set(), set()
        outcomes = self._equal(left, right, state, strict=len(sign) == 3)
        return outcomes if sign[0] == "=" else outcomes[::-1]

    def _equal(self, left, right, state: State, *, strict: bool) -> Outcomes:
        for known, other in ((left, right), (right, left)):
            proved = self._compared(known, other, state, strict)
            if proved:
                return proved, set()
            value = self.syntax.plain(known)
            if value in {"true", "false", "1", "0"}:
                outcomes = self.effects(other, state)
                return outcomes if value in _TRUE else outcomes[::-1]
            if self.syntax.literal_text(known) is None:
                continue
            target = self.target(other)
            if target is not None and target.type in _COMPARED:
                return {self.syntax.key(target)}, set()
        return set(), set()

    def _compared(self, known, other, state: State, strict: bool) -> Proof:
        """What holds when ``other`` equals the value ``known``."""
        other = self.syntax.unwrap(other)
        hosts = self.known.host_of(other, state)
        trusted = {
            proof
            for proof in hosts
            if not self.is_tainted(known, state, proof.partition("|")[0])
        }
        read = self.comparisons.get(self.syntax.function(other))
        if trusted or read is None:
            return trusted
        arguments = self.syntax.arguments(other)
        if not arguments or (len(arguments) < 2 and read != self._is_own_name):
            return set()
        return read(known, arguments, state, strict)

    def _is_own_name(self, known, arguments, state: State, strict: bool) -> Proof:
        """``basename($x) === $x``."""
        key = self.syntax.key(arguments[0])
        return {f"path|{key}"} if key == self.syntax.key(known) else set()

    def _starts_at_zero(self, known, arguments, state: State, strict: bool) -> Proof:
        """``substr($path, 0, 5) === '/srv/'``."""
        if self.syntax.plain(arguments[1]) != "0":
            return set()
        return self._under_folder(arguments[0], known, state)

    def _starts_with(self, known, arguments, state: State, strict: bool) -> Proof:
        if self.syntax.plain(known) != "0":
            return set()
        return self._under_folder(arguments[0], arguments[1], state)

    def _found_first(self, known, arguments, state: State, strict: bool) -> Proof:
        # ``strpos()`` gives false, which loosely equals 0, for a missing text.
        return self._starts_with(known, arguments, state, strict) if strict else set()

    def _are_same(self, known, arguments, state: State, strict: bool) -> Proof:
        if self.syntax.plain(known) != "0":
            return set()
        return self._equal(arguments[0], arguments[1], state, strict=True)[0]

    def _call(self, node, state: State) -> Proof:
        name = self.syntax.function(node)
        arguments = self.syntax.arguments(node)
        if not arguments:
            return set()
        if name == "isset":
            return self._has_key(arguments[0], state)
        if name == "filter_var":
            typed = self.filter_clears(node, "raw")
            return {self.syntax.key(arguments[0])} if typed else set()
        if name == "preg_match":
            return self._matches(arguments)
        if name == "str_starts_with" and len(arguments) > 1:
            return self._under_folder(arguments[0], arguments[1], state)
        if name in {"in_array", "array_key_exists"}:
            return self._listed(name, arguments, state)
        if name in models.GUARD_FUNCTIONS:
            return {self.syntax.key(arguments[0])}
        return set()

    def _has_key(self, node, state: State) -> Proof:
        node = self.syntax.unwrap(node)
        parts = node.named_children if node.type == "subscript_expression" else []
        if len(parts) != 2 or self.is_tainted(parts[0], state, "raw"):
            return set()
        return {self.syntax.key(parts[1])}

    def _matches(self, arguments) -> Proof:
        pattern = self.syntax.literal_text(arguments[0])
        if len(arguments) < 2 or pattern is None:
            return set()
        key = self.syntax.key(arguments[1])
        cleared = match_clears(pattern)
        if cleared == vocabulary.TAINT_CONTEXTS:
            return {key}
        return {f"{context}|{key}" for context in cleared}

    def _listed(self, name: str, arguments, state: State) -> Proof:
        if len(arguments) < 2:
            return set()
        allowed = arguments[1]
        if self.is_open(allowed, state) or self.is_tainted(allowed, state, "raw"):
            return set()
        # PHP compares loosely without the third argument: true equals every
        # text and, before PHP 8, 1 equals "1 OR 1". Two texts stay exact.
        if name == "in_array" and not (
            (len(arguments) > 2 and self.syntax.plain(arguments[2]) == "true")
            or self.known.is_word_list(allowed, state)
        ):
            return set()
        host = self.known.host_of(arguments[0], state)
        if host:
            return host
        target = self.target(arguments[0])
        return {self.syntax.key(target)} if target is not None else set()

    def target(self, node):
        """The value that a comparison tests, also through ``strtolower()``."""
        node = self.syntax.unwrap(node)
        while self.syntax.function(node) in models.CASE_FUNCTIONS:
            arguments = self.syntax.arguments(node)
            node = self.syntax.unwrap(arguments[0]) if arguments else None
        return node

    def _under_folder(self, value, folder, state: State) -> Proof:
        value = self.syntax.unwrap(value)
        if self.syntax.function(value) == "realpath":
            key = self.syntax.key(self.syntax.arguments(value)[0])
        else:
            key = self.syntax.key(value)
            if not self.known.is_real(key, state):
                return set()
        if not self.known.is_folder(folder, state) or self.is_tainted(
            folder, state, "raw"
        ):
            return set()
        return {f"path|{key}"}


def only_expression(statement):
    if statement.type != "expression_statement" or len(statement.named_children) != 1:
        return None
    return statement.named_children[0]
