"""Decide whether request text was limited before it is used.

``FilenameUtils.getName(x)`` has no folder, ``x.matches("[a-z]+")`` leaves only
letters, and text without a quote cannot end a quoted value.
"""

from __future__ import annotations

import re

from .form_fields import is_checked_field

# Each kind is the name of the set of variables that hold such text, and the mark
# of a helper that returns it.
WORDS = "word_vars"
EXTENSION = "extension_vars"
FILE_NAME = "file_name_vars"
NO_QUOTES = "no_quote_vars"
QUOTED = "quoted_vars"
# Puts parameters of the method together, each of them once, and nothing else that
# a request picks. The result of such a helper is as limited as its arguments.
COMPOSED = "composed_vars"
KINDS = (WORDS, EXTENSION, FILE_NAME, NO_QUOTES, QUOTED, COMPOSED)
_CHECKED_PATH = "guarded_path_vars"

_FILES = "com.google.common.io.Files"
_IO_NAMES = "org.apache.commons.io.FilenameUtils"
_SPRING_NAMES = "org.springframework.util.StringUtils"
# Calls whose result has no folder in it. It can still be "..".
_LAST_PART = {
    "getBaseName": (_IO_NAMES,),
    "getFilename": (_SPRING_NAMES,),
    "getName": (_IO_NAMES,),
    "getNameWithoutExtension": (_FILES,),
}
# Calls whose result has neither a folder nor a dot in it.
_EXTENSION = {
    "getExtension": (_IO_NAMES,),
    "getFileExtension": (_FILES,),
    "getFilenameExtension": (_SPRING_NAMES,),
}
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
_PATH_FACTORIES = frozenset({("Path", "of"), ("Paths", "get")})
_WHOLE = frozenset(
    {
        "binary_expression",
        "cast_expression",
        "parenthesized_expression",
        "ternary_expression",
    }
)
_QUOTE = re.compile(r"\\?'")
# In a replacement, ``$0`` is the quote again.
_PUTS_QUOTE_BACK = re.compile(r"['$\\]")
_MAX_PARTS = 64


class LimitedText:
    def __init__(self, analyzer) -> None:
        self._analyzer = analyzer

    def kinds_of(self, node, state) -> list[str]:
        """The kinds of limited text that ``node`` is."""
        if not self._analyzer._expr_facts(node, state).tainted:
            return []
        holds = {
            WORDS: self._consists_of(node, state, (WORDS,)),
            EXTENSION: self._consists_of(node, state, (WORDS, EXTENSION)),
            FILE_NAME: self._stays_in_folder(node, state, (WORDS, EXTENSION)),
            NO_QUOTES: self._is_one_of(node, state, (WORDS, NO_QUOTES)),
            QUOTED: self._is_between_quotes(node, state),
            COMPOSED: self._is_composed(node, state),
        }
        return [kind for kind in KINDS if holds[kind]]

    def is_safe_path(self, node, state) -> bool:
        return self._stays_in_folder(node, state, (WORDS, EXTENSION, _CHECKED_PATH))

    def is_safe_query(self, node, state) -> bool:
        is_words = self._consists_of(node, state, (WORDS,))
        return is_words or self._is_between_quotes(node, state)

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
            parts = self._parts(node, state)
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
            or self._is_path_factory(node)
        )
        return [owner, *analyzer._call_args(node)] if is_known else []

    def _is_one_of(self, node, state, kinds: tuple[str, ...]) -> bool:
        if node.type == "identifier":
            name = self._analyzer._text(node)
            return any(name in getattr(state, kind) for kind in kinds)
        if node.type != "method_invocation":
            return False
        if not self._analyzer._result_marks(node, state).isdisjoint(kinds):
            return True
        return any(self._returns(kind, node, state) for kind in kinds)

    def _returns(self, kind: str, call, state) -> bool:
        """Whether the result of a known library call or getter is of ``kind``."""
        if kind == EXTENSION:
            return self._calls(call, _EXTENSION)
        if kind == FILE_NAME:
            return self._is_last_part(call, state)
        if kind == NO_QUOTES:
            return self._removes_quotes(call)
        return kind == WORDS and is_checked_field(self._analyzer, call)

    def _calls(self, call, methods: dict[str, tuple[str, ...]]) -> bool:
        analyzer = self._analyzer
        owner = call.child_by_field_name("object")
        if owner is None or len(analyzer._call_args(call)) != 1:
            return False
        known = methods.get(analyzer._call_name(call), ())
        return any(analyzer._resolves_to(analyzer._text(owner), k) for k in known)

    def _is_last_part(self, call, state) -> bool:
        analyzer = self._analyzer
        owner = analyzer._strip_parentheses(call.child_by_field_name("object"))
        if owner is None or analyzer._call_args(call):
            return self._calls(call, _LAST_PART)
        method = analyzer._call_name(call)
        if method == "toString":
            is_name = owner.type == "method_invocation"
            return is_name and self._is_last_part(owner, state)
        if method == "getFileName" and self._is_path_factory(owner):
            return True
        types = {"getName": "File", "getFileName": "Path"}
        return method in types and analyzer._expr_type(owner, state) == types[method]

    def _is_path_factory(self, node) -> bool:
        """``Paths.get(x)`` and ``Path.of(x)``"""
        analyzer = self._analyzer
        if node.type != "method_invocation":
            return False
        owner = analyzer._text(node.child_by_field_name("object"))
        return (owner, analyzer._call_name(node)) in _PATH_FACTORIES

    def _removes_quotes(self, call) -> bool:
        """``x.replace("'", "")``. Doubling them is no proof: MySQL reads the
        first one of ``\\''`` as a character and the second one as the end."""
        analyzer = self._analyzer
        args = analyzer._call_args(call)
        if analyzer._call_name(call) not in {"replace", "replaceAll"} or len(args) != 2:
            return False
        if any(not arg.type.endswith("_literal") for arg in args):
            return False
        old, new = (analyzer._text(arg)[1:-1] for arg in args)
        return bool(_QUOTE.fullmatch(old)) and not _PUTS_QUOTE_BACK.search(new)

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
