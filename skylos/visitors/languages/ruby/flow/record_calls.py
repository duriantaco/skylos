"""Active Record classes, relations and database handles."""

from __future__ import annotations

from .library import (
    CLASS,
    INSTANCE,
    LIBRARY,
    QUERY_METHODS,
    RECORD_CONNECTIONS,
    RECORD_SET,
    RECORDS,
    RELATIONS,
    SQL_METHODS,
)
from .values import UNKNOWN, Value


class RecordCalls:
    """Mixin of ``Evaluation`` for receivers that reach a database."""

    def record_call(self, call, receiver, arguments, state) -> Value | None:
        if receiver.kind in QUERY_METHODS:
            return self._query(call, receiver, arguments, state)
        prefix, separator, owner = receiver.kind.partition(":")
        prefix += separator
        if prefix == RECORD_SET or receiver.kind == LIBRARY:
            return self._relation_call(call, owner, arguments, state)
        if prefix not in {CLASS, INSTANCE} or not self.flows.project.is_record(owner):
            return None
        if prefix == CLASS:
            return self._relation_call(call, owner, arguments, state)
        return Value(kind="connection") if call.name in RECORD_CONNECTIONS else None

    def _query(self, call, receiver, arguments, state) -> Value | None:
        if call.name in QUERY_METHODS[receiver.kind] and arguments.positional:
            self.sql(call.node, arguments.first())
            self.run_block(call, state, [UNKNOWN])
            return Value(kind="dataset") if receiver.kind == "dataset" else UNKNOWN
        return None

    def _relation_call(self, call, owner: str, arguments, state) -> Value | None:
        if call.name in RECORD_CONNECTIONS:
            return Value(kind="connection")
        method = self.flows.project.method(owner, call.name, singleton=True) if owner else None
        if method is not None:
            return self.invoke(method, call, arguments, state)
        if call.name in SQL_METHODS:
            self._condition(call, arguments)
        if call.name == "with_connection":
            self.run_block(call, state, [Value(kind="connection")])
            return UNKNOWN
        record = Value(kind=f"{INSTANCE}{owner}")
        if call.name in RELATIONS:
            self.run_block(call, state, [record])
            return Value(kind=f"{RECORD_SET}{owner}", truthy=True)
        return record if call.name in RECORDS else None

    def _condition(self, call, arguments) -> None:
        """The argument that Active Record puts into the statement as it is."""
        position = 1 if call.name == "calculate" else 0
        for value in arguments.positional[position : position + 1]:
            if value.kind != "symbol":
                self.sql(call.node, value)
