"""Values that pass through Rust macros, whose arguments are only tokens."""

from __future__ import annotations

from . import sql, value_methods
from ._security_bindings import (
    FIXED_ITEMS,
    NUMBER,
    STRING_KINDS,
    UNKNOWN,
    Value,
    joined,
)
from .value_facts import appended, computed, fixed, number, proven, released
from .value_places import token_path
from .value_types import is_numeric_type

_COMMENTS = frozenset({"line_comment", "block_comment"})
_NAME, _TREE = "identifier", "token_tree"
PANICS = frozenset({"panic", "todo", "unimplemented", "unreachable"})
# Macros that only read their arguments.
_READING_MACROS = PANICS | {
    "assert",
    "assert_eq",
    "assert_ne",
    "bail",
    "dbg",
    "debug",
    "debug_assert",
    "ensure",
    "eprint",
    "eprintln",
    "error",
    "format",
    "format_args",
    "info",
    "json",
    "matches",
    "print",
    "println",
    "query",
    "query_as",
    "query_scalar",
    "trace",
    "vec",
    "warn",
}
_NUMBER_LITERALS = frozenset({"float_literal", "integer_literal"})
_FIXED_TOKENS = _NUMBER_LITERALS | {
    "char_literal",
    "raw_string_literal",
    "string_literal",
    ",",
    ";",
}
_ARITHMETIC = _NUMBER_LITERALS | {"+", "-", "*", "/", "%"}
_PARSE_CALL = [_NAME, ".", _NAME, "::", "<"]
_AFTER_PARSE = frozenset(
    {"expect", "to_string", "unwrap", "unwrap_or", "unwrap_or_default"}
)


def defined_macros(root):
    """Names of the ``macro_rules!`` in a file."""
    names, pending = set(), [root]
    while pending:
        node = pending.pop()
        if node.type == "macro_definition":
            names.add(node.child_by_field_name("name").text.decode("utf-8", "replace"))
        pending.extend(node.named_children)
    return names


def _method_names(tokens):
    """The names in ``.trim().to_string()``; None stands for anything else."""
    for index in range(0, len(tokens), 3):
        dot, name, arguments = (*tokens[index : index + 3], None, None)[:3]
        called = arguments is not None and not _tokens(arguments)
        plain = dot.type == "." and called and name.type == _NAME
        yield name if plain else None


def _tokens(tree):
    return [child for child in tree.children[1:-1] if child.type not in _COMMENTS]


class MacroValues:
    def standard_macro(self, node, name, state=None):
        frames = state.frames if state is not None else ()
        return (
            self.text(self.field(node, "macro")) == name
            and name not in self.local_macros
            and not any(name in frame for frame in frames)
        )

    def fixed_list(self, node, state):
        """``vec!["a", "b"]``."""
        tree = next((c for c in node.named_children if c.type == _TREE), None)
        if tree is None or not self.standard_macro(node, "vec", state):
            return None
        return Value(kind=FIXED_ITEMS) if self._fixed_tokens(tree, state) else None

    def _fixed_tokens(self, tree, state):
        tokens = _tokens(tree)
        return bool(tokens) and all(
            token.type in _FIXED_TOKENS
            or (token.type == _TREE and self._fixed_tokens(token, state))
            or (token.type == _NAME and fixed(state.get(self.text(token))))
            for token in tokens
        )

    def macro_changes(self, node, tree, state):
        """A macro can assign to the variables it is given."""
        name = self.text(self.field(node, "macro")).rsplit("::", 1)[-1]
        reads = name in _READING_MACROS and name not in self.local_macros
        self._release_tokens(_tokens(tree), reads, state)

    def _release_tokens(self, tokens, reads, state):
        for index, token in enumerate(tokens):
            if token.type == _TREE:
                self._release_tokens(_tokens(token), reads, state)
            elif token.type == _NAME:
                borrowed = index > 0 and tokens[index - 1].type == "mutable_specifier"
                old = state.get(self.text(token))
                if (borrowed or not reads) and proven(old):
                    state.assign(self.text(token), released(old))

    def write_into(self, tree, written, state):
        """``write!(text, ..)`` appends to ``text``."""
        target = next((t for t in _tokens(tree)[:3] if t.type == _NAME), None)
        old = state.get(self.text(target)) if target is not None else UNKNOWN
        if old.kind in STRING_KINDS or proven(old):
            state.assign(self.text(target), appended(old, [written]))

    def number_argument(self, tokens, state):
        """The number a macro argument computes, or None: only arithmetic and
        a direct ``parse::<T>()`` are read."""
        tokens = [token for token in tokens if token.type != "&"]
        if [token.type for token in tokens[:5]] == _PARSE_CALL:
            return self._parsed_argument(tokens, state)
        values = list(self._operands(tokens, state))
        if not values or any(value.kind != NUMBER for value in values):
            return None
        return number(joined(values))

    def chained_argument(self, tokens, state):
        """``&query.name`` or ``query.name.trim()`` as text, or None."""
        tokens = [t for t in tokens if t.type not in _COMMENTS | {"&"}]
        if not tokens or tokens[0].type != _NAME:
            return None
        names, end = token_path(tokens, 0)
        value = self.named_path([self.text(name) for name in names], state)
        for call in _method_names(tokens[end:]):
            value = self.text_method(value, call and self.text(call), state)
        return value if value.kind in STRING_KINDS and not value.items else None

    def length_argument(self, tokens, state):
        """``text.len()``: a byte count with no input text in it."""
        calls = list(_method_names(tokens[1:]))
        named = bool(tokens) and tokens[0].type == _NAME
        if not named or len(calls) != 1 or not calls[0] or self.text(calls[0]) != "len":
            return None
        receiver = state.get(self.text(tokens[0]))
        known = receiver.kind in sql.TEXT_KINDS and not receiver.items
        return number(receiver) if known else None

    def text_method(self, value, name, state):
        """``value.name()`` for a library function that returns text."""
        if name is None or value.items or not self.standard_method(name):
            return UNKNOWN
        if self.same_value(value, name, ()):
            return value
        known = sql.method(value, name, (), state)
        if known is None:
            known = value_methods.call(value, name, ())
            known = known and known[0]
        return known or UNKNOWN

    def _operands(self, tokens, state):
        index = 0
        while index < len(tokens):
            token, start = tokens[index], index
            index += 1
            if token.type in _ARITHMETIC:
                continue
            value = UNKNOWN
            if token.type == _NAME:
                names, index = token_path(tokens, start)
                value = self.named_path([self.text(name) for name in names], state)
            yield UNKNOWN if value.items else value

    def _parsed_argument(self, tokens, state):
        source = state.get(self.text(tokens[0]))
        if (
            self.text(tokens[2]) != "parse"
            or len(tokens) < 8
            or not is_numeric_type(tokens[5], state)
            or not self.standard_parse(source)
        ):
            return None
        after = [
            self.text(token)
            for token in tokens[8:]
            if token.type not in {".", "?", _TREE}
        ]
        return number(source) if _AFTER_PARSE.issuperset(after) else None

    def argument_source(self, names, state, *, alone):
        """A variable used in a macro argument. Inside a longer expression a
        number can select text, as in ``char::from(n)``."""
        value = self.named_path(names, state)
        return value if alone else computed(value, [value])
