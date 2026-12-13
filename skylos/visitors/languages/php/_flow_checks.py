"""Doubts that end a request flow into another function.

A scan of one function reports request data behind ``if (!$this->allowed($x))``
because it cannot tell what that allows. A flow into another function is weaker
evidence, so there any check of the value ends it, whatever the check finds.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from . import _vocabulary as vocabulary
from . import models
from ._clean_values import CleanValues
from ._facts import Proof, State, root_of
from ._guards import Guards, only_expression

# A variable or parameter that holds a list with more than request data.
MIXED = "#mixed"

_CALLS = {
    "function_call_expression": "function",
    "member_call_expression": "name",
    "nullsafe_member_call_expression": "name",
    "scoped_call_expression": "name",
}
# ``$_SERVER['argv']`` of a command-line script comes from its operator.
_COMMAND_LINE = "$_SERVER['argv']"
_CHECKING_NAME = re.compile(
    r"(?i)(?:^|_|(?<=[a-z]))(?:validat|verif|check|ensure|require|assert|guard|reject"
    r"|enforce|sanit|authori[sz]|filter)"
)
_CHECKING_CLASS = re.compile(r"(?i)assert|valid|guard")
# These look at a text without deciding where it may be used.
_OBSERVING = models.PURE_STRING_FUNCTIONS | frozenset(
    {
        "isset",
        "empty",
        "strlen",
        "mb_strlen",
        "count",
        "is_string",
        "is_array",
        "is_null",
        "is_object",
        "file_exists",
        "is_file",
        "is_dir",
        "is_readable",
        "is_writable",
        "function_exists",
        "defined",
        "parse_url",
        "filter_var",
        "realpath",
        "fopen",
        "file_get_contents",
    }
)
_TEXT_SEARCHES = frozenset(
    {
        "preg_match",
        "preg_match_all",
        "strpos",
        "stripos",
        "mb_strpos",
        "strncmp",
        "strncasecmp",
        "substr",
        "strstr",
        "str_contains",
        "str_starts_with",
        "str_ends_with",
        "fnmatch",
    }
)


class CautiousGuards(Guards):
    """Also accepts checks whose meaning is unknown."""

    def effects(self, condition, state: State) -> tuple[Proof, Proof]:
        when_true, when_false = super().effects(condition, state)
        node = self.syntax.unwrap(condition)
        tested = self._tested(node, state) if node is not None else set()
        return when_true | tested, when_false | tested

    def required(self, statement, state: State) -> Proof:
        proved = super().required(statement, state)
        call = only_expression(statement)
        if call is None or call.type not in _CALLS:
            return proved
        name = self.syntax.plain(call.child_by_field_name(_CALLS[call.type]))
        owner = call.child_by_field_name("scope")
        if _CHECKING_NAME.search(name) or (
            owner is not None and _CHECKING_CLASS.search(self.syntax.text(owner))
        ):
            proved = proved | set(
                self._values_in(call.child_by_field_name("arguments"))
            )
        return proved

    def facts(self, name: str, value, state: State) -> State:
        found = super().facts(name, value, state)
        value = self.syntax.unwrap(value)
        copied = f"{self.syntax.key(value)}[{MIXED}]" in state
        if value.type == "array_creation_expression" or copied:
            found.update(self.item_facts(name))
        return found

    def item_facts(self, name: str) -> State:
        return {f"${name}[{MIXED}]": set()}

    def _tested(self, node, state: State) -> Proof:
        """Values that a call inside the condition looks at."""
        tested: Proof = set()
        waiting = [node]
        while waiting:
            node = waiting.pop()
            waiting.extend(node.named_children)
            if node.type in _CALLS:
                tested |= self._tested_by(node, state)
        return tested

    def _tested_by(self, call, state: State) -> Proof:
        arguments = call.child_by_field_name("arguments")
        values = set(self._values_in(arguments))
        name = self.syntax.function(call)
        if name in _TEXT_SEARCHES:
            # ``strpos($url, 'http') === 0`` says nothing about the host.
            others = vocabulary.TAINT_CONTEXTS - {"ssrf"}
            return {f"{context}|{value}" for context in others for value in values}
        if name in {"in_array", "array_key_exists", "array_search"}:
            return values | self._hosts_in(arguments, state)
        return set() if name in _OBSERVING else values

    def _hosts_in(self, arguments, state: State) -> Proof:
        listed = self.syntax.unwrap(arguments.named_children[0])
        return self.known.host_of(listed, state) if listed is not None else set()

    def _values_in(self, node) -> Iterator[str]:
        waiting = [node] if node is not None else []
        while waiting:
            node = waiting.pop()
            if node.type in {"variable_name", "subscript_expression"}:
                yield self.syntax.key(node)
            waiting.extend(node.named_children)


class CautiousValues(CleanValues):
    """Follows request data only through calls that are known to keep it."""

    def carries(self, node, state: State, context: str) -> bool | None:
        if node.type in vocabulary.OBJECT_EXPRESSIONS:
            return False
        if node.type == "function_call_expression":
            if self.syntax.function(node) not in vocabulary.TEXT_KEEPING_FUNCTIONS:
                return False
        if node.type == "subscript_expression":
            key = self.syntax.key(node)
            if key.startswith(_COMMAND_LINE):
                return False
            if key not in state and f"{root_of(key)}[{MIXED}]" in state:
                return False
        return super().carries(node, state, context)
