"""Calls on constants: Ruby libraries and the classes of the project."""

from __future__ import annotations

from dataclasses import replace

from .library import (
    ADDRESSES,
    CLASS,
    COMMAND_LIBRARIES,
    CONNECTIONS,
    DECODERS,
    INSTANCE,
    KERNEL_COMMANDS,
    LIBRARY,
    OBJECT_LOADERS,
    RECORD_SET,
    SQL_LITERALS,
    URL_LIBRARIES,
    YAML_LIBRARIES,
)
from .syntax import CONSTANTS
from .values import EVERY_RULE, UNKNOWN, Taint, Value, all_taints

_JOB_STARTS = frozenset({"perform_async", "perform_later", "perform_now"})
_SINKS = {
    **dict.fromkeys(SQL_LITERALS, "sql"),
    **dict.fromkeys(OBJECT_LOADERS, "objects"),
    **{(library, "unsafe_load"): "yaml" for library in YAML_LIBRARIES},
    ("Object", "const_get"): "class_name",
}


class LibraryCalls:
    """Mixin of ``Evaluation`` for receivers that name a class or a library."""

    def library_call(self, call, receiver, arguments, state) -> Value | None:
        if not receiver.kind.startswith(LIBRARY):
            return None
        library = receiver.kind.removeprefix(LIBRARY)
        if call.name in COMMAND_LIBRARIES.get(library, ()):
            return self._library_command(call, library, arguments, state)
        if library == "Kernel":
            self.coverage.unresolved(call.node, "dynamic Kernel selector is unsupported")
            return UNKNOWN
        if library == "ActiveRecord.Base":
            return self.record_call(call, Value(kind=LIBRARY), arguments, state)
        if call.name in URL_LIBRARIES.get(library, ()) and arguments.positional:
            self.address(call.node, arguments.first())
            self.run_block(call, state, [UNKNOWN])
            return UNKNOWN
        return self._library_value(call, (library, call.name), arguments)

    def _library_command(self, call, library: str, arguments, state) -> Value:
        reason = self.flows.replaces_command(self.unit, call.name, library)
        if call.receiver.type not in CONSTANTS:
            reason = "Kernel provider alias is unsupported"
        self.run_command(call, arguments, reason)
        self.run_block(call, state, [UNKNOWN])
        return UNKNOWN

    def _library_value(self, call, target: tuple, arguments) -> Value | None:
        first = arguments.first()
        sink = _SINKS.get(target)
        if sink is not None:
            if arguments.positional:
                getattr(self, sink)(call.node, first)
            return Value(known=first.known and target in SQL_LITERALS)
        if target in CONNECTIONS:
            return Value(kind=CONNECTIONS[target])
        if target in DECODERS:
            return _decoded(first)
        if target in ADDRESSES:
            return _address_of(call.name, arguments.positional or [UNKNOWN])
        return None

    def project_call(self, call, receiver, arguments, state) -> Value | None:
        prefix, separator, owner = receiver.kind.partition(":")
        if f"{prefix}{separator}" not in {CLASS, INSTANCE}:
            return None
        singleton = f"{prefix}{separator}" == CLASS
        method = self.flows.project.method(owner, call.name, singleton=singleton)
        if method is not None:
            if owner == "Kernel" and call.name in KERNEL_COMMANDS:
                self.coverage.unresolved(call.node, "visible Kernel provider override")
            return self.invoke(method, call, arguments, state, receiver=receiver)
        if singleton:
            return self._class_call(call, owner, arguments, state)
        if self.flows.project.reads_variable(owner, call.name):
            return receiver.field(f"@{call.name}") or UNKNOWN
        target = self.flows.project.association(owner, call.name)
        return Value(kind=f"{RECORD_SET}{target}") if target else None

    def _class_call(self, call, owner: str, arguments, state) -> Value | None:
        project = self.flows.project
        if call.name in _JOB_STARTS:
            method = project.method(owner, "perform", singleton=False)
            if method is not None:
                return self.invoke(method, call, arguments, state)
        if call.name == "new" and not project.is_record(owner):
            return self._new_object(call, owner, arguments, state)
        return None

    def _new_object(self, call, owner: str, arguments, state) -> Value:
        """A new object with the instance variables that ``initialize`` sets."""
        method = self.flows.project.method(owner, "initialize", singleton=False)
        fields = None
        if method is not None:
            fields = self.invoke_constructor(method, call, arguments, state)
        return Value(kind=f"{INSTANCE}{owner}", truthy=True, fields=fields)


def _address_of(name: str, values: list[Value]) -> Value:
    if name == "join" and len(values) > 1:
        # A full address in a later part replaces the first one.
        return Value(frozenset().union(*(all_taints(value) for value in values)))
    return replace(values[0], kind="", literal=None)


def _decoded(value: Value) -> Value:
    """Decoding brings back characters that an earlier check did not see."""
    return Value(
        frozenset(
            Taint(taint.source, text=taint.text)
            for taint in all_taints(value)
            if EVERY_RULE not in taint.cleared
        )
    )
