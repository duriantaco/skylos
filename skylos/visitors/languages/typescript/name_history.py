"""What a name of one function can hold where it is used: the guards it passed
and every value assigned to it on the way."""

from __future__ import annotations

from dataclasses import replace

from .express_taint import _contains, _Event, _subject
from .function_scopes import enclosing_function


class NameHistory:
    def __init__(self, proof) -> None:
        self.proof = proof
        self.ctx = proof.ctx
        self.scopes = proof.scopes
        self.source = proof.source

    def is_checked(self, node, name: str, sink) -> bool:
        """A guard that returns or throws, or the branch, allows only known text."""
        subject = _subject(self.source, node)
        inner = sink
        function = enclosing_function(sink)
        while function is not None:
            for fact in self.scopes.assignments(function).facts_at(inner):
                if (
                    fact.subject == subject
                    and fact.kind in {"strict", "in_list"}
                    and not self._changes_after(function, name, fact.guard_end, inner, sink)
                ):
                    return True
            if self.scopes.declares(function, name):
                return False
            inner = function
            function = enclosing_function(function)
        return False

    def _changes_after(self, function, name: str, guard_end: int, inner, sink) -> bool:
        """``name`` can hold another value by the time ``sink`` runs. A sink in
        a nested function, or in a loop, also runs after later assignments."""
        taint = self.scopes.assignments(function)
        repeats = inner.id != sink.id or bool(taint._loops(sink))
        last = function.end_byte if repeats else inner.end_byte
        return (
            name in self.ctx.mutated
            or taint.reassigned_between(name, guard_end, last)
            or not self._is_own_code(function, name)
        )

    def _is_own_code(self, function, name: str) -> bool:
        """No function nested in ``function`` assigns ``name``."""
        return all(
            enclosing_function(event.node).id == function.id
            for event in self.scopes.assignments(function).events.get(name, ())
        )

    def is_always_assigned_fixed(self, function, name: str, node, at) -> bool:
        taint = self.scopes.assignments(function)
        if enclosing_function(node).id == function.id and self._is_own_code(function, name):
            events, complete = taint._selected_events(name, node)
            if not complete and not any(self._declares_item(e, node) for e in events):
                return False
        elif name in self.scopes.parameters(function):
            return False
        else:
            # A nested function reads or writes it, at a time that is not known.
            events = taint.events[name]
        return all(self._assigns_fixed(event, at) for event in events)

    def _declares_item(self, event: _Event, use) -> bool:
        """``for (const x of xs)`` declares ``x`` for the body that uses it."""
        return (
            event.mode == "forof"
            and event.node.child_by_field_name("kind") is not None
            and _contains(event.node.child_by_field_name("body"), use)
        )

    def _assigns_fixed(self, event: _Event, at) -> bool:
        if event.mode == "decl" and event.value is None:
            return event.node.type == "variable_declarator"  # ``let x;``
        here = replace(at, sink=event.node)
        if event.mode == "forof":
            return self.proof.items(event.value, here)
        return event.mode in {"decl", "assign", "aug"} and self.proof.value(event.value, here)
