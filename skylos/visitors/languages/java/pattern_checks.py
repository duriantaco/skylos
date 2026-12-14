"""Recognize checks that compare a whole text with a regular expression."""

from __future__ import annotations

from . import regex_text
from .constant_collections import is_never_reassigned


class PatternChecks:
    def __init__(self, analyzer, values) -> None:
        self._analyzer = analyzer
        self._values = values

    def matched(self, call, state) -> tuple:
        """The text that ``call``, a call of ``matches``, compares, and the kind
        of text it lets through (see ``regex_text``)."""
        pattern, checked = self._operands(call)
        if pattern is None or checked is None:
            return None, None
        source = self._analyzer._crypto_algorithm(pattern, state)
        return checked, regex_text.matched_text(source) if source else None

    def left_by(self, call, state) -> str | None:
        """The kind of text that ``x.replaceAll(R, "")`` leaves, also written as
        ``COMPILED.matcher(x).replaceAll("")``."""
        analyzer = self._analyzer
        if analyzer._call_name(call) != "replaceAll":
            return None
        args = analyzer._call_args(call)
        receiver = analyzer._strip_parentheses(call.child_by_field_name("object"))
        if len(args) == 2:
            args = args if self._is_text(receiver) else []
        elif args:
            args = [self._of_matcher(receiver)[0], *args]
        if len(args) != 2 or args[0] is None:
            return None
        texts = [analyzer._crypto_algorithm(arg, state) for arg in args]
        if any(text is None for text in texts):
            return None
        return regex_text.left_text(*texts)

    def _is_text(self, receiver) -> bool:
        if receiver is None or receiver.type != "identifier":
            return receiver is not None
        binding = self._values.bindings.binding(receiver)
        raw = "" if binding is None else self._values.declared_type(binding)
        return raw in {"", "var"} or self._values.types.known_type(raw) == "String"

    def _operands(self, call) -> tuple:
        """The expression and the text in ``x.matches(R)``,
        ``Pattern.matches(R, x)`` and ``COMPILED.matcher(x).matches()``"""
        args = self._analyzer._call_args(call)
        receiver = call.child_by_field_name("object")
        if self._values.types.static_owner(call) == "Pattern":
            return tuple(args) if len(args) == 2 else (None, None)
        if len(args) == 1:
            return args[0], receiver
        return self._of_matcher(self._analyzer._strip_parentheses(receiver))

    def _of_matcher(self, matcher) -> tuple:
        analyzer = self._analyzer
        if matcher is None or matcher.type != "method_invocation":
            return None, None
        args = analyzer._call_args(matcher)
        if analyzer._call_name(matcher) != "matcher" or len(args) != 1:
            return None, None
        return self._expression_of(matcher.child_by_field_name("object")), args[0]

    def _expression_of(self, compiled):
        """``R`` for ``Pattern.compile(R)`` or a constant with that value. A
        flag as second argument can let other text through."""
        if compiled is not None and compiled.type == "identifier":
            compiled = self._value_of(compiled)
        if compiled is None or compiled.type != "method_invocation":
            return None
        args = self._analyzer._call_args(compiled)
        is_plain = (
            len(args) == 1
            and self._analyzer._call_name(compiled) == "compile"
            and self._values.types.static_owner(compiled) == "Pattern"
        )
        return args[0] if is_plain else None

    def _value_of(self, name_node):
        bindings = self._values.bindings
        binding = bindings.binding(name_node)
        if binding is None or not is_never_reassigned(
            self._analyzer, bindings, binding
        ):
            return None
        return binding.value
