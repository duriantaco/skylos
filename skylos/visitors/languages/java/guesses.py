"""Tell request data that was followed from request data that is only suspected.

The result of a call counts as request data if an argument does. In the method
that reads the request this is a useful guess. A finding in another method needs
more: the code of every project method on the way has to show that the result
holds the argument, and an object that holds several values says nothing about
the one that is read from it later.
"""

from __future__ import annotations

from .text_kinds import GUESSED


class Guesses:
    def __init__(self, analyzer) -> None:
        self._analyzer = analyzer

    def is_guess(self, node, state) -> bool:
        """Whether it is only suspected that the result of this call or ``new``
        holds request data."""
        analyzer = self._analyzer
        if node.type not in {"method_invocation", "object_creation_expression"}:
            return False
        key = (node.id, id(state), GUESSED)
        with analyzer.remembered_facts() as known:
            if key not in known:
                known[key] = (self._is_guess(node, state), state)
            return known[key][0]

    def _is_guess(self, node, state) -> bool:
        analyzer = self._analyzer
        args = analyzer._call_args(node)
        receiver = analyzer._strip_parentheses(node.child_by_field_name("object"))
        tainted = [
            part
            for part in (*args, receiver)
            if part is not None and analyzer._expr_facts(part, state).tainted
        ]
        if all(analyzer.limited.is_guessed(part, state) for part in tainted):
            return bool(tainted)
        if node.type == "object_creation_expression":
            return self._mixes_values(node, args, state)
        return receiver not in tainted and self._is_unread(node, receiver, state)

    def _mixes_values(self, creation, args: list, state) -> bool:
        """``new User(name, password)`` if only one of them is open"""
        analyzer = self._analyzer
        raw_type = analyzer._text(creation.child_by_field_name("type"))
        return self._is_project_type(raw_type) and any(
            not analyzer._expr_facts(arg, state).tainted
            or analyzer.limited.is_limited(arg, state)
            for arg in args
        )

    def _is_project_type(self, raw_type: str) -> bool:
        raw_type = raw_type.partition("<")[0]
        if raw_type in self._analyzer._file_type_names():
            return True
        sources = self._analyzer.helper_sinks.sources
        return sources is not None and sources.has_file(raw_type)

    def _is_unread(self, call, receiver, state) -> bool:
        """Whether ``call`` runs a project method whose code does not show that
        it returns its arguments."""
        analyzer = self._analyzer
        if receiver is None or receiver.type in {"this", "super"}:
            return not any(
                self._returns_arguments(analyzer, owner, call)
                for owner in analyzer._enclosing_class_names(call)
            )
        sinks = analyzer.helper_sinks
        raw_type = sinks.receiver_type(call, receiver, state).partition("<")[0]
        if not raw_type:
            return receiver.type == "method_invocation" and self._is_on_project(
                receiver, state
            )
        if not self._is_project_type(raw_type):
            return False
        if raw_type in analyzer._file_type_names():
            return not self._returns_arguments(analyzer, raw_type, call)
        # A summary may not depend on other files, and reading them takes time.
        return analyzer.summarizing or not any(
            self._returns_arguments(owner.analyzer, name, call)
            for owner, name in sinks.sources.sink_owners(raw_type)
        )

    def _is_on_project(self, call, state) -> bool:
        """``Mail.builder().to(x)``: the type of a result of project code."""
        receiver = self._analyzer._strip_parentheses(call.child_by_field_name("object"))
        if receiver is None:
            return True
        sinks = self._analyzer.helper_sinks
        raw_type = sinks.receiver_type(call, receiver, state)
        if raw_type or receiver.type != "method_invocation":
            return bool(raw_type) and self._is_project_type(raw_type)
        return self._is_on_project(receiver, state)

    def _returns_arguments(self, analyzer, owner: str | None, call) -> bool:
        name = self._analyzer._call_name(call)
        arity = len(self._analyzer._call_args(call))
        methods = analyzer.methods_of(owner, name, arity)
        if len(methods) != 1 or methods[0].child_by_field_name("body") is None:
            return False
        summary = analyzer.helper_summaries.get((owner, name, arity))
        if summary is None:
            return True
        return summary.returns_arg_taint and GUESSED not in summary.marks
