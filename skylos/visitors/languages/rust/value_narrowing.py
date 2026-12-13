"""What a check proves about the variables and fields it reads."""

from __future__ import annotations

from ._security_bindings import FIXED, NUMBER, STRING_KINDS
from .value_facts import allowed
from .value_guards import literal_pattern, proven_names, subject
from .value_places import changed_names


class Narrowing:
    def narrow(self, condition, truth_value, state):
        for name in proven_names(self, condition, truth_value, state):
            self.settle(name, state)

    def settle(self, name, state):
        """Other types can have an equality that ignores part of the value."""
        names = name.split(".")
        value = self.named_path(names, state)
        if value.kind not in STRING_KINDS | {None, FIXED, NUMBER}:
            return
        if len(names) == 1:
            state.assign(name, allowed(value))
        elif names[0] not in self.changed_fields():
            state.prove_place(name, allowed(value))

    def changed_fields(self):
        """Variables whose fields the current function can change."""
        function = self.owner()
        if function.start_byte not in self.changed_in:
            self.changed_in[function.start_byte] = changed_names(function)
        return self.changed_in[function.start_byte]

    def narrow_arm(self, subject_node, pattern, state):
        """Inside a match arm for literals, the subject is one of them."""
        if self.text(pattern) in {"true", "false"}:
            self.narrow(subject_node, self.text(pattern) == "true", state)
        if literal_pattern(pattern):
            name = subject(self, subject_node)
            if name is not None:
                self.settle(name, state)
        guard = self.field(pattern, "condition")
        self.expression(guard, state)
        self.narrow(guard, True, state)
