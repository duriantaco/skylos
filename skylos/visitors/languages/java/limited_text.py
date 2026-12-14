"""Decide whether request text was limited before it is used.

``FilenameUtils.getName(x)`` has no folder, ``x.matches("[a-z]+")`` leaves only
letters, and text without a quote cannot end a quoted value.
"""

from __future__ import annotations

from .limiting_calls import LimitingCalls
from .text_kinds import (
    COMMAND,
    COMPOSED,
    EXTENSION,
    FILE_NAME,
    GUESSED,
    KINDS,
    NO_QUOTES,
    PLAIN_WORD,
    QUOTED,
    WORDS,
)

_CHECKED_PATH = "guarded_path_vars"

# Text that consists of the receiver and the arguments, or of parts of them.
_TEXT_METHODS = frozenset(
    {
        "concat",
        "format",
        "formatted",
        "join",
        "requireNonNull",
        "strip",
        "toLowerCase",
        "toString",
        "toUpperCase",
        "trim",
        "valueOf",
    }
)
# The same for paths.
_PATH_METHODS = frozenset(
    {
        "getAbsoluteFile",
        "getAbsolutePath",
        "getCanonicalFile",
        "getCanonicalPath",
        "getPath",
        "normalize",
        "resolve",
        "toAbsolutePath",
        "toFile",
        "toPath",
    }
)
_WHOLE = frozenset(
    {
        # ``x += y``
        "assignment_expression",
        "binary_expression",
        "cast_expression",
        "parenthesized_expression",
        "ternary_expression",
    }
)
_MAX_PARTS = 64


class LimitedText:
    def __init__(self, analyzer) -> None:
        self._analyzer = analyzer
        self._calls = LimitingCalls(analyzer)

    def kinds_of(self, node, state) -> list[str]:
        """The kinds of limited text that ``node`` is."""
        if not self._analyzer._expr_facts(node, state).tainted:
            return []
        holds = {
            WORDS: self.is_made_of_words(node, state),
            EXTENSION: self._consists_of(node, state, (WORDS, EXTENSION)),
            FILE_NAME: self._stays_in_folder(node, state, (WORDS, EXTENSION)),
            NO_QUOTES: self._is_one_of(node, state, (WORDS, NO_QUOTES)),
            QUOTED: self._is_between_quotes(node, state),
            COMPOSED: self._is_composed(node, state),
            PLAIN_WORD: self.is_plain_word(node, state),
            COMMAND: self._analyzer.commands.is_safe_text(node, state),
            GUESSED: self.is_guessed(node, state),
        }
        return [kind for kind in KINDS if holds[kind]]

    def is_limited(self, node, state) -> bool:
        return not {COMPOSED, GUESSED}.issuperset(self.kinds_of(node, state))

    def is_safe_path(self, node, state) -> bool:
        return self._stays_in_folder(node, state, (WORDS, EXTENSION, _CHECKED_PATH))

    def is_safe_query(self, node, state) -> bool:
        is_words = self.is_made_of_words(node, state)
        return is_words or self._is_between_quotes(node, state)

    def is_guessed(self, node, state) -> bool:
        """Whether no part of ``node`` was followed all the way from a request."""
        return self._consists_of(node, state, (GUESSED,))

    def is_made_of_words(self, node, state) -> bool:
        """Whether every part that a request picks is letters, digits, "_", "-"."""
        return self._consists_of(node, state, (WORDS,))

    def is_open_query(self, node, state) -> bool:
        """Whether request data can change the query ``node`` in the method that
        reads the data. Removed quotes are no proof here: a database can turn
        another character into a quote. One word alone is a whole query."""
        if self.is_made_of_words(node, state):
            return self._is_request_text(node, state)
        return True

    def is_safe_concatenation(self, node, state) -> bool:
        """Whether the program chose each part of the text, or a check left only
        words of it."""
        analyzer = self._analyzer
        if analyzer._expr_facts(node, state).fixed:
            return True
        return all(
            analyzer._expr_facts(part, state).fixed
            or self._is_word_of_request(part, state)
            for part in analyzer._concat_operands(node)
        )

    def _is_word_of_request(self, node, state) -> bool:
        facts = self._analyzer._expr_facts(node, state)
        return facts.tainted and self._is_one_of(node, state, (WORDS,))

    def is_plain_word(self, node, state) -> bool:
        node = self._analyzer._strip_parentheses(node)
        while node.type == "method_invocation" and self._calls.keeps_word(node):
            receiver = node.child_by_field_name("object")
            node = self._analyzer._strip_parentheses(receiver)
        return self._is_one_of(node, state, (PLAIN_WORD,))

    def _is_request_text(self, node, state) -> bool:
        """Whether nothing that the program wrote is added to the text."""
        node = self._analyzer._strip_parentheses(node)
        if node.type == "identifier":
            bindings = self._analyzer.values.bindings
            binding = bindings.binding(node)
            if binding is None or bindings.is_assigned(binding):
                return False
            if binding.value is None:
                return True
            return self._is_request_text(binding.value, state)
        is_call = node.type == "method_invocation"
        return is_call and not self._parts(node, state)

    def _consists_of(self, node, state, kinds: tuple[str, ...]) -> bool:
        return self._other_parts(node, state, kinds) == []

    def _stays_in_folder(self, node, state, kinds: tuple[str, ...]) -> bool:
        """One file name can only be ".." itself. After it, a second one could
        name any file of the folder above."""
        others = self._other_parts(node, state, kinds)
        if others is None or len(others) > 1:
            return False
        return all(self._is_one_of(part, state, (FILE_NAME,)) for part in others)

    def _other_parts(self, node, state, kinds: tuple[str, ...]) -> list | None:
        """The parts of ``node`` that a request picks and that are not limited to
        one of ``kinds``. ``None`` if it has too many parts."""
        analyzer = self._analyzer
        pending = [node]
        others = []
        for _ in range(_MAX_PARTS):
            if not pending:
                return others
            node = analyzer._strip_parentheses(pending.pop())
            if node is None or not analyzer._expr_facts(node, state).tainted:
                continue
            if self._is_one_of(node, state, kinds):
                continue
            # ``"" + (char) number`` is open text made of harmless parts.
            parts = [
                part
                for part in self._parts(node, state)
                if part is not None and analyzer._expr_facts(part, state).tainted
            ]
            pending.extend(parts)
            others += [] if parts else [node]
        return None

    def _is_composed(self, node, state) -> bool:
        parts = self._other_parts(node, state, ()) or []
        if any(part.type != "identifier" for part in parts):
            return False
        if len(parts) == 1 and self._is_one_of(parts[0], state, (COMPOSED,)):
            return True
        values = self._analyzer.values
        bindings = {values.bindings.binding(part) for part in parts}
        are_different = len(bindings) == len(parts)
        return are_different and all(map(self._is_given_text, bindings))

    def _is_given_text(self, binding) -> bool:
        """Whether the variable still holds what the caller passed."""
        values = self._analyzer.values
        return (
            binding is not None
            and values.is_text_parameter(binding)
            and not values.bindings.is_assigned(binding)
        )

    def _parts(self, node, state) -> list:
        """What ``node`` puts together, if that is all it does."""
        analyzer = self._analyzer
        if node.type in _WHOLE:
            return node.named_children
        if node.type == "object_creation_expression":
            is_file = analyzer._object_creation_type(node) == "File"
            return analyzer._object_creation_args(node) if is_file else []
        if node.type != "method_invocation":
            return []
        method = analyzer._call_name(node)
        owner = node.child_by_field_name("object")
        if COMPOSED in analyzer._result_marks(node, state):
            return analyzer._call_args(node)
        is_known = (
            method in _TEXT_METHODS
            or method in _PATH_METHODS
            or self._calls.is_path_factory(node)
        )
        return [owner, *analyzer._call_args(node)] if is_known else []

    def _is_one_of(self, node, state, kinds: tuple[str, ...]) -> bool:
        if node.type == "identifier":
            name = self._analyzer._text(node)
            return any(name in getattr(state, kind) for kind in kinds)
        if GUESSED in kinds and self._analyzer.guesses.is_guess(node, state):
            return True
        if node.type != "method_invocation":
            return False
        if not self._analyzer._result_marks(node, state).isdisjoint(kinds):
            return True
        return any(self._calls.returns(kind, node, state) for kind in kinds)

    def _is_between_quotes(self, node, state) -> bool:
        """``"... WHERE name = '" + x + "'"`` for a text without quotes.

        Two such texts are no proof: a backslash at the end of the first one
        joins the values in MySQL, and the second one is then read as SQL."""
        analyzer = self._analyzer
        node = analyzer._strip_parentheses(node)
        if node.type != "binary_expression":
            return self._is_one_of(node, state, (QUOTED,))
        quotes = open_parts = 0
        for part in analyzer._concat_operands(node):
            quotes += (analyzer._crypto_algorithm(part, state) or "").count("'")
            if self._is_open(part, state):
                open_parts += 1
                if quotes % 2:
                    is_text = self._is_one_of(part, state, (NO_QUOTES,))
                else:
                    is_text = self._is_between_quotes(part, state)
                if not is_text:
                    return False
        return open_parts == 1

    def _is_open(self, part, state) -> bool:
        """Whether a request or another caller picks this part of a query."""
        analyzer = self._analyzer
        if analyzer._expr_facts(part, state).tainted:
            return not self._consists_of(part, state, (WORDS,))
        if part.type != "identifier":
            return False
        binding = analyzer.values.bindings.binding(part)
        return binding is not None and analyzer.values.is_text_parameter(binding)
