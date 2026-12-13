"""How much of a Dart value the sender of a request can choose.

The names that carry request data are still found by ``danger.py``. This module
only proves that an expression using one of them cannot carry its text. Every
expression it does not know keeps the level of its parts.
"""

from __future__ import annotations

import re
from functools import lru_cache

from .fixed_values import (
    ITEMS,
    constant_collection,
    constant_text,
    first_child,
    text,
)
from .rule_levels import (
    CLEAN,
    DIGITS,
    NUMBER,
    PATH,
    ROOTED,
    ROUTED,
    SETTLED,
    TEXT,
    placed,
)
from .value_guards import Guards, ternary
from .value_syntax import flatten, operands

NUMBER_TYPES = frozenset({"double", "int", "num"})
_SOURCE_HINTS = (
    "Platform.environment",
    "stdin.readLineSync",
    "Uri.base",
    "window.location",
)
_SANITIZER_HINTS = ("basename(", "path.basename", "Uri.https(")
# Nodes that hold values without computing a new one from them.
TRANSPARENT = frozenset(
    {
        "argument",
        "argument_part",
        "arguments",
        "await_expression",
        "expression_statement",
        "if_element",
        "list_literal",
        "named_argument",
        "pair",
        "parenthesized_expression",
        "return_statement",
        "set_or_map_literal",
        "spread_element",
        "unary_expression",
    }
)
_TRUTHS = frozenset(
    {
        "equality_expression",
        "logical_and_expression",
        "logical_or_expression",
        "relational_expression",
        "type_test_expression",
    }
)
_TRUTH_METHODS = frozenset({"contains", "containsKey", "endsWith", "startsWith"})
_TRUTH_MEMBERS = frozenset({"isEmpty", "isNotEmpty"})
SAME_TEXT = frozenset(
    {"toLowerCase", "toString", "toUpperCase", "trim", "trimLeft", "trimRight"}
)
_SAME_NUMBER = frozenset(
    {
        "abs",
        "ceil",
        "clamp",
        "floor",
        "remainder",
        "round",
        "toDouble",
        "toInt",
        "toStringAsFixed",
        "truncate",
    }
)
_PARSERS = frozenset({"parse", "tryParse"})
_PARSED_TYPES = NUMBER_TYPES | {"Uri", "bool"}
_ITEM_VIEWS = frozenset({"entries", "keys", "toList", "toSet", "values"})
_ONE_ITEM = frozenset({"elementAt", "firstWhere", "lastWhere", "singleWhere"})
_ADDRESS_PATHS = frozenset({ROOTED, ROUTED})
_LITERALS = frozenset({"decimal_floating_point_literal", "decimal_integer_literal"})
_QUOTES = re.compile(r"""r?('{3}|"{3}|'|")""")


@lru_cache(maxsize=256)
def names_pattern(names):
    return re.compile(rf"\b(?:{'|'.join(re.escape(name) for name in sorted(names))})\b")


def mentions_request_data(expression, names):
    """Whether the text of an expression names request data, by itself or
    through one of the variables in ``names``."""
    if not expression:
        return False
    compact = re.sub(r"\s+", "", expression)
    if any(hint in expression or hint in compact for hint in _SANITIZER_HINTS):
        return False
    if any(hint in expression for hint in _SOURCE_HINTS):
        return True
    return bool(names) and names_pattern(frozenset(names)).search(expression) is not None


class Levels(Guards):
    """Evaluates expressions for one rule. ``env`` maps the names that carry
    request data to the level their value is proven to have."""

    def __init__(self, names, reads, rule):
        self.names = names
        self.reads = reads
        self.rule = rule

    # --- collections of constants ---------------------------------------------

    def fixed_collection(self, base, operations):
        """Whether ``base`` and these member reads are constant items."""
        operations = list(operations)
        if constant_collection(base):
            kind = ITEMS
        elif base.type != "identifier":
            return False
        else:
            kind = self.names.kind(text(base))
            if kind is None and operations and operations[0][0] == "member":
                kind = self.names.member_kind(text(base), operations.pop(0)[1])
        return kind == ITEMS and all(
            operation in {"call", "member"} and name in _ITEM_VIEWS
            for operation, name, _node in operations
        )

    def constant(self, nodes):
        """A literal or a ``const`` name."""
        base, operations = flatten(nodes)
        if base.type != "identifier":
            return not operations and (base.type in _LITERALS or constant_text(base))
        name = text(base)
        if not operations:
            return self.names.kind(name) is not None
        if len(operations) == 1 and operations[0][0] == "member":
            return self.names.member_kind(name, operations[0][1]) is not None
        return False

    # --- expressions ------------------------------------------------------------

    def field(self, node, name, env):
        return self.chain(node.children_by_field_name(name), env)

    def combined(self, node, env):
        """The highest level of the parts of a node."""
        parts = [self.chain(part, env) for part in operands(node.children)]
        return max(parts, default=CLEAN)

    def chain(self, nodes, env):
        """The level of one operand: a primary expression and its selectors."""
        if not nodes or not self.mentioned(nodes, env):
            return CLEAN
        base, operations = flatten(nodes)
        if _is_source(base, operations):
            return TEXT
        level, read = self.start(base, operations, env)
        for index, (kind, name, node) in enumerate(operations[read:], read):
            if kind == "member":
                level = self.member(level, name, env)
            elif kind == "call":
                fixed = self.fixed_collection(base, operations[:index])
                target = base if index == 0 else None
                level = self.called((target, fixed, level), name, node, env)
            elif kind == "index" and self.fixed_collection(base, operations[:index]):
                level = CLEAN
            else:
                level = self.indexed(level, node, env)
        return level

    def indexed(self, level, node, env):
        """``value[key]``, and operations this module does not know."""
        return _opaque(max(level, self.combined(node, env)))

    def start(self, base, operations, env):
        """The level of the base, and how many of its operations it covers."""
        level = self.primary(base, env)
        if level and operations:
            address = self.reads.address(text(base), operations[0], self.rule)
            if address is not None:
                return address, 1
        return level, 0

    @staticmethod
    def mentioned(nodes, env):
        parent = nodes[0].parent
        start, end = nodes[0].start_byte, nodes[-1].end_byte
        written = parent.text[start - parent.start_byte : end - parent.start_byte]
        return mentions_request_data(written.decode("utf-8", "ignore"), env)

    def carried(self, nodes, env):
        """Whether a variable that is set to this value is followed. One that is
        set to a plain read of the environment, such as
        ``Platform.environment['X']``, is not."""
        written = " ".join(text(node) for node in nodes)
        return mentions_request_data(written, env)

    def primary(self, node, env):
        kind = node.type
        if kind in {"identifier", "identifier_dollar_escaped"}:
            return env.get(text(node), CLEAN)
        if ternary(node) is not None:
            return self.conditional(node, env)
        if kind in _TRUTHS:
            return CLEAN
        handler = {
            "additive_expression": self.sum,
            "if_null_expression": self.first_or_second,
            "multiplicative_expression": self.sum,
            "string_literal": self.string,
            "switch_expression": self.switch,
            "type_cast_expression": self.cast,
        }.get(kind)
        if handler is not None:
            return handler(node, env)
        if not node.children:
            return TEXT if self.mentioned([node], env) else CLEAN
        level = self.combined(node, env)
        return level if kind in TRANSPARENT else _opaque(level)

    @staticmethod
    def member(level, name, env):
        if name in env:
            return TEXT
        if name == "path" and level in _ADDRESS_PATHS:
            return level
        if name == "length" and level:
            return NUMBER
        return CLEAN if name in _TRUTH_MEMBERS else _opaque(level)

    def called(self, receiver, name, node, env):
        """A call on a type such as ``int``, on fixed items, or on any value."""
        target, fixed, level = receiver
        if name in _PARSERS and text(target) in _PARSED_TYPES - self.names.classes:
            return _parsed(text(target), self.combined(node, env))
        if fixed and name in _ONE_ITEM | _ITEM_VIEWS:
            return self.fallback(node, env)
        return self.method(level, name, self.combined(node, env), env)

    @staticmethod
    def method(level, name, arguments, env):
        if name in _TRUTH_METHODS:
            return CLEAN
        if name in SAME_TEXT and not arguments:
            return level
        if name in _SAME_NUMBER and max(level, arguments) == NUMBER:
            return NUMBER
        return TEXT if name in env else _opaque(max(level, arguments))

    def fallback(self, node, env):
        """``orElse: () => value`` of a search in a collection."""
        arguments = first_child(node, "arguments")
        named = [c for c in arguments.children if c.type == "named_argument"]
        return _opaque(max((self.combined(part, env) for part in named), default=CLEAN))

    # --- operators ----------------------------------------------------------------

    def first_or_second(self, node, env):
        return max(self.field(node, "first", env), self.field(node, "second", env))

    def conditional(self, node, env):
        results = ternary(node)
        return max(
            self.field(results, "consequence", self.chosen(node, True, env)),
            self.field(results, "alternative", self.chosen(node, False, env)),
        )

    def switch(self, node, env):
        subject = node.child_by_field_name("condition")
        levels = [CLEAN]
        for case in node.children:
            if case.type == "switch_expression_case":
                arrow = next(i for i, c in enumerate(case.children) if c.type == "=>")
                inside = self.matched(subject, case.children[:arrow], env)
                levels += [
                    self.chain(part, inside)
                    for part in operands(case.children[arrow + 1 :])
                ]
        return max(levels)

    def cast(self, node, env):
        target = first_child(first_child(node, "type_cast"), "type_identifier")
        level = self.combined(node, env)
        return min(level, NUMBER) if text(target) in NUMBER_TYPES else level

    def sum(self, node, env):
        """``a + b``, for numbers and for text."""
        parts = _summands(node)
        levels = [self.chain(part, env) for part in parts]
        highest = max(levels, default=CLEAN)
        if highest == NUMBER and all(
            level == NUMBER or part[0].type in _LITERALS
            for level, part in zip(levels, parts)
        ):
            return NUMBER
        return placed(self.rule, levels, _leading_text(parts, levels))

    def string(self, node, env):
        """Text with inserted values. A number behind a fixed host is only a
        part of the path; anywhere else it can be an address."""
        inserted = [
            (child, self.combined(child, env))
            for child in node.children
            if child.type == "template_substitution"
        ]
        levels = [level for _child, level in inserted]
        if len(inserted) == 1 and _content(node) == text(inserted[0][0]):
            return levels[0]
        return placed(self.rule, levels, _prefix(node, inserted))


def _leading_text(parts, levels):
    """What a sum of strings starts with, up to the first chosen value."""
    known = []
    for part, level in zip(parts, levels):
        if level:
            break
        constant = len(part) == 1 and constant_text(part[0])
        known.append(_content(part[0]) if constant else SETTLED)
    return "".join(known)


def _opaque(level):
    """The result of code this module does not know: a number can select any
    text, as in ``names[n]`` and ``String.fromCharCode(n)``."""
    return TEXT if level else CLEAN


def _parsed(receiver, level):
    if receiver == "Uri":
        return level
    return NUMBER if level and receiver != "bool" else CLEAN


def _is_source(base, operations):
    path = ".".join([text(base), *(name or "" for _kind, name, _node in operations)])
    return any(hint in path for hint in _SOURCE_HINTS)


def _prefix(node, inserted):
    """The text of a string before the first value a request can choose."""
    raw, pieces, position = node.text, [], 0
    for child, level in inserted:
        pieces.append(raw[position : child.start_byte - node.start_byte])
        if level:
            break
        pieces.append(SETTLED.encode())
        position = child.end_byte - node.start_byte
    leading = b"".join(pieces).decode("utf-8", "ignore")
    return leading[len(_opening(node)) :]


def _summands(node):
    """The operands of ``a + b + c``, from the first to the last."""
    parts = operands(node.children)
    while len(parts[0]) == 1 and parts[0][0].type == "additive_expression":
        parts[:1] = operands(parts[0][0].children)
    return parts


def _opening(node):
    found = _QUOTES.match(text(node))
    return "" if found is None else found[0]


def _content(node):
    """The text between the quotes of a string literal."""
    opening = _opening(node)
    closing = len(opening.removeprefix("r"))
    return text(node)[len(opening) : len(text(node)) - closing]
