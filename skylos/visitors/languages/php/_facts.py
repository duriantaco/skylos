"""What is known about PHP variables besides the uses they are unsafe for.

A state maps ``x`` to the uses for which ``$x`` is unsafe. Facts such as
``$real[#real]`` live in the same state, hold the variables they came from, and
end with the variable they describe.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterator
from dataclasses import dataclass

from . import _vocabulary as vocabulary
from . import models

State = dict[str, set[str]]
# ``$x`` is harmless everywhere, ``path|$x`` only for that use.
Proof = set[str]
Outcomes = tuple[Proof, Proof]

REAL = "#real"
HOST = "#host"
URL_PARTS = "#url"
WORDS = "#words"
NO_SEPARATOR = "#bare"
HOLDS = "#holds"
FAILS = "#fails"
NUMBERED = "#numbered"
TEXT = "#text"
SITE = "#site"
DECLARING_NODES = frozenset({"enum_declaration", "const_element"})
_FACT = "[#"
_SITE_USES = ("ssrf", "redirect")

_VARIABLE = re.compile(r"\$\w+")
_FOLDERS_WITHOUT_SEPARATOR = {"realpath", "dirname", "getcwd", "rtrim", "base_path"}


@dataclass(frozen=True)
class Syntax:
    """Reads one parsed file."""

    text: Callable
    unwrap: Callable
    literal_text: Callable
    arguments: Callable
    functions: dict[int, str]
    constants: dict[str, object]

    def function(self, node) -> str:
        if node is None or node.type != "function_call_expression":
            return ""
        return self.functions.get(node.start_byte, "")

    def operator(self, node) -> str:
        sign = node.child_by_field_name("operator")
        return self.text(sign).casefold() if sign is not None else ""

    def sides(self, node) -> tuple:
        return node.child_by_field_name("left"), node.child_by_field_name("right")

    def plain(self, node) -> str:
        return self.text(self.unwrap(node)).strip().casefold().lstrip("\\")

    def key(self, node) -> str:
        """One spelling for the same variable or array item."""
        node = self.unwrap(node)
        if node is None:
            return ""
        if node.type == "subscript_expression" and len(node.named_children) == 2:
            index = self.literal_text(node.named_children[1])
            if index is None:
                index = "".join(self.text(node.named_children[1]).split())
            return f"{self.key(node.named_children[0])}[{index!r}]"
        return "".join(self.text(node).split())

    def constant(self, node):
        """The value of a constant declared in this file."""
        node = self.unwrap(node)
        if node is None or node.type not in {
            "name",
            "class_constant_access_expression",
        }:
            return node
        return self.constants.get(self.text(node).rpartition("::")[2], node)


class KnownFacts:
    """Reads the facts of a state, and finds those of a new value."""

    def __init__(self, syntax: Syntax) -> None:
        self.syntax = syntax
        self.hosts = {
            "binary_expression": self._default_host,
            "function_call_expression": self._called_host,
            "variable_name": self._named_host,
            "subscript_expression": self._host_item,
        }

    def about(self, name: str, value, state: State, answers: Outcomes) -> State:
        """Facts about ``$name`` after it was set to ``value``."""
        found: State = dict(self._url_facts(value))
        for fact, holds in (
            (REAL, self.syntax.function(value) == "realpath"),
            (WORDS, self.is_word_list(value, state)),
            (NUMBERED, self.has_number_keys(value, state)),
            (NO_SEPARATOR, not self.is_folder(value, state)),
        ):
            if holds:
                found[fact] = set()
        for fact, proof in zip((HOLDS, FAILS), answers, strict=True):
            if proof:
                found[fact] = proof
        return {
            f"${name}[{fact}]": origins
            for fact, origins in found.items()
            if f"${name}" not in map(root_of, origins)
        }

    def answers(self, node, state: State) -> Outcomes:
        """What a check proved whose answer is kept in a variable."""
        key = self.syntax.key(node)
        holds, fails = (f"{key}[{fact}]" for fact in (HOLDS, FAILS))
        return set(state.get(holds, ())), set(state.get(fails, ()))

    def is_real(self, key: str, state: State) -> bool:
        return f"{key}[{REAL}]" in state

    def has_number_keys(self, node, state: State) -> bool:
        """``foreach (explode(',', $tags) as $index => $tag)``."""
        node = self.syntax.unwrap(node)
        if node is not None and node.type == "variable_name":
            return f"{self.syntax.key(node)}[{NUMBERED}]" in state
        return self.syntax.function(node) in vocabulary.NUMBERED_LIST_FUNCTIONS

    def _url_facts(self, value) -> State:
        if self.syntax.function(value) != "parse_url":
            return {}
        arguments = self.syntax.arguments(value)
        origin = self.syntax.key(arguments[0]) if arguments else ""
        if not origin.startswith("$"):
            return {}
        if self._asks_host(arguments):
            return {HOST: {origin}}
        return {URL_PARTS: {origin}} if len(arguments) == 1 else {}

    def host_of(self, node, state: State) -> Proof:
        """The URLs whose host is ``node``."""
        origins = self._urls_with_host(node, state)
        return {f"{use}|{origin}" for use in _SITE_USES for origin in origins}

    def _urls_with_host(self, node, state: State) -> Proof:
        node = self.syntax.unwrap(node)
        read = self.hosts.get(node.type) if node is not None else None
        return read(node, state) if read else set()

    def _default_host(self, node, state: State) -> Proof:
        """``$parts['host'] ?? ''``."""
        if self.syntax.operator(node) != "??":
            return set()
        return self._urls_with_host(self.syntax.sides(node)[0], state)

    def _called_host(self, node, state: State) -> Proof:
        arguments = self.syntax.arguments(node)
        if self.syntax.function(node) != "parse_url" or not self._asks_host(arguments):
            return set()
        return {self.syntax.key(arguments[0])}

    def _named_host(self, node, state: State) -> Proof:
        return state.get(f"{self.syntax.key(node)}[{HOST}]", set())

    def _host_item(self, node, state: State) -> Proof:
        base, *index = node.named_children
        if not index or self.syntax.literal_text(index[0]) != "host":
            return set()
        return state.get(f"{self.syntax.key(base)}[{URL_PARTS}]", set())

    def _asks_host(self, arguments) -> bool:
        return len(arguments) == 2 and self.syntax.plain(arguments[1]) == "php_url_host"

    def is_folder(self, node, state: State) -> bool:
        """Whether a prefix may end with a separator; "/srv/a" also fits "/srv/ab"."""
        node = self.syntax.constant(node)
        if node is None:
            return False
        if node.type == "binary_expression":
            return self.is_folder(self.syntax.sides(node)[1], state)
        if node.type == "variable_name":
            return f"{self.syntax.key(node)}[{NO_SEPARATOR}]" not in state
        ending = self.syntax.literal_text(node)
        if ending is None and node.type == "encapsed_string":
            ending = self.syntax.text(node.named_children[-1])
        if ending is not None:
            return ending.endswith(("/", "\\"))
        if self.syntax.function(node) in _FOLDERS_WITHOUT_SEPARATOR:
            return False
        return self.syntax.text(node) != "__DIR__"

    def is_word_list(self, node, state: State) -> bool:
        node = self.syntax.constant(node)
        if node is None:
            return False
        if node.type == "variable_name":
            return f"{self.syntax.key(node)}[{WORDS}]" in state
        return node.type == "array_creation_expression" and all(
            item.named_children
            and self.syntax.literal_text(item.named_children[-1]) is not None
            for item in node.named_children
            if item.type != "comment"
        )


def nodes_of(root, kinds: Collection[str]) -> dict[str, list]:
    """The nodes of each wanted type in one file."""
    found: dict[str, list] = {}
    waiting = [root]
    while waiting:
        node = waiting.pop()
        waiting.extend(node.named_children)
        if node.type in kinds:
            found.setdefault(node.type, []).append(node)
    return found


def declared_names(
    nodes: dict[str, list], text: Callable
) -> tuple[dict[str, object], frozenset[str]]:
    """Constants with one value in the file, and the names of its enums."""
    constants: dict[str, object] = {}
    for node in nodes.get("const_element", ()):
        if len(node.named_children) == 2:
            name = text(node.named_children[0])
            # Two classes can give the same name to different values.
            constants[name] = None if name in constants else node.named_children[1]
    enums = {
        text(node.child_by_field_name("name")).casefold()
        for node in nodes.get("enum_declaration", ())
    }
    return {name: node for name, node in constants.items() if node}, frozenset(enums)


def facts_in(state: State) -> Iterator[str]:
    return (key for key in state if _FACT in key)


def root_of(proof: str) -> str:
    """``$x`` for ``$x``, ``$x['a']`` and ``path|$x``."""
    return re.split(r"\[|->", proof.rpartition("|")[2], maxsplit=1)[0]


def clear(state: State, targets: Proof) -> None:
    """Record that each target is harmless, for every use or for one."""
    for target in targets:
        context, _, key = target.rpartition("|")
        name = key[1:] if _VARIABLE.fullmatch(key) else key
        if not key.startswith("$"):
            continue
        if not context:
            state[name] = set()
        elif name in state:
            state[name] = state[name] - {context}
        elif root_of(key) in models.REQUEST_SUPERGLOBALS:
            state[name] = set(vocabulary.TAINT_CONTEXTS) - {context}


def forget(state: State, name: str) -> None:
    """Drop what was known about the items of ``$name`` and what came from it."""
    root = f"${name}"
    for key in [
        key
        for key, origins in state.items()
        if key.startswith((f"{root}[", f"{root}->"))
        or (_FACT in key and root in map(root_of, origins))
    ]:
        del state[key]


def differing_facts(states: list[State]) -> set[str]:
    """Facts that do not hold in the same way on every path."""
    facts = {key for state in states for key in facts_in(state)}
    return {
        key
        for key in facts
        if any(state.get(key) != states[0].get(key) for state in states)
    }
