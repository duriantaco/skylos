"""Which values cannot carry text an outsider chose.

``db.query(`... ${x} ...`)`` and ``child_process.exec(x)`` are reported on their
shape alone, so this proof decides when the shape is harmless: every part must
be a fixed string, a number, an entry of a fixed list, or built only from those.
A value whose origin is not visible is never proven.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, replace
from typing import Any

from .constant_objects import ConstantObjects
from .declared_types import DeclaredTypes
from .express_taint import (
    _FileContext,
    _chain_root,
    _member_path,
    _subject,
    _text,
    _unwrap,
)
from .fixed_calls import FixedCalls
from .fixed_lists import FixedLists
from .function_scopes import FunctionScopes, enclosing_function, static_key
from .name_history import NameHistory
from .typed_parameters import TypedParameters

_MAX_DEPTH = 24
_MAX_STEPS = 4_000
_LITERALS = frozenset({"string", "number", "true", "false", "null", "undefined"})
_FIXED_GLOBALS = frozenset({"undefined", "NaN", "Infinity"})
# ``+x``, ``-x``, ``!x``, ``typeof x`` and ``x++`` are never free text.
_NUMBER_NODES = frozenset({"unary_expression", "update_expression"})
_NON_TEXT_OPERATORS = frozenset(
    {"-", "*", "/", "%", "**", "|", "&", "^", "<<", ">>", ">>>", "==", "===", "!=",
     "!==", "<", "<=", ">", ">=", "in", "instanceof"}
)  # fmt: skip
_SEALED_FIELD = re.compile(
    r"(?:(?:static|override|declare)\s+)*(?:private\b|#|(?:(?:public|protected)\s+)?readonly\b)"
)


@dataclass(frozen=True)
class _At:
    """Where a value is used: the call it reaches, and which parameters of the
    helpers on the way are proven for that call."""

    sink: Any
    env: dict[tuple[int, str], bool] = field(default_factory=dict)
    depth: int = 0


class FixedValueProof:
    """``sql=True`` also accepts what is harmless only in a query: identifiers
    quoted by the driver, and names the operator configures in ``process.env``."""

    def __init__(self, source: bytes, root, file_path: str, *, sql: bool) -> None:
        self.sql = sql
        self.source = source
        self.ctx = _FileContext(source, root, file_path)
        self.scopes = FunctionScopes(self.ctx)
        self.types = DeclaredTypes(self.ctx)
        self.objects = ConstantObjects(self.scopes)
        self.parameters = TypedParameters(self.scopes, self.types, self._is_proven)
        self.lists = FixedLists(self)
        self.calls = FixedCalls(self)
        self.names = NameHistory(self)
        self._steps = 0
        self._active: set[tuple[int, str]] = set()
        self._handlers = {
            "template_string": self._template,
            "await_expression": self._awaited,
            "binary_expression": self._binary,
            "ternary_expression": self._ternary,
            "identifier": self._identifier,
            "shorthand_property_identifier": self._identifier,
            "member_expression": self._member,
            "subscript_expression": self._subscript,
            "call_expression": self.calls.is_fixed,
        }

    def is_fixed(self, node, sink) -> bool:
        """``node``, an argument of the call ``sink``, is proven."""
        self._steps = 0
        return self._is_proven(node, sink)

    def _is_proven(self, node, sink) -> bool:
        return self.value(node, _At(sink))

    def value(self, node, at: _At) -> bool:
        return self._follow("value", self._value_of, node, at)

    def items(self, node, at: _At) -> bool:
        """``node`` is a list and every item of it is proven."""
        return self._follow("items", self.lists.holds_only_fixed, node, at)

    def _follow(self, question: str, answer, node, at: _At) -> bool:
        node = _unwrap(node)
        self._steps += 1
        if node is None or at.depth > _MAX_DEPTH or self._steps > _MAX_STEPS:
            return False
        key = (node.id, question)
        if key in self._active:
            return False
        self._active.add(key)
        try:
            return answer(node, replace(at, depth=at.depth + 1))
        finally:
            self._active.discard(key)

    def _value_of(self, node, at: _At) -> bool:
        if node.type in _LITERALS or node.type in _NUMBER_NODES:
            return True
        handler = self._handlers.get(node.type)
        return handler is not None and handler(node, at)

    # -- expressions ---------------------------------------------------------

    def _template(self, node, at: _At) -> bool:
        return all(
            self.value(child, at)
            for substitution in node.named_children
            if substitution.type == "template_substitution"
            for child in substitution.named_children
            if child.type != "comment"
        )

    def _awaited(self, node, at: _At) -> bool:
        return self.value(next(iter(node.named_children), None), at)

    def _binary(self, node, at: _At) -> bool:
        operator = _text(self.source, node.child_by_field_name("operator"))
        if operator in _NON_TEXT_OPERATORS:
            return True
        if not self.value(node.child_by_field_name("right"), at):
            return False
        # ``x && y`` returns ``x`` only when it is falsy: '', 0, null, false.
        return operator == "&&" or self.value(node.child_by_field_name("left"), at)

    def _ternary(self, node, at: _At) -> bool:
        return all(
            self._is_checked_branch(node, name, truth)
            or self.value(node.child_by_field_name(name), at)
            for name, truth in (("consequence", True), ("alternative", False))
        )

    def _is_checked_branch(self, node, name: str, truth: bool) -> bool:
        """``ALLOWED.includes(x) ? x : 'id'``"""
        function = enclosing_function(node)
        branch = _unwrap(node.child_by_field_name(name))
        if function is None or branch.type != "identifier":
            return False
        subject = _subject(self.source, branch)
        facts = self.scopes.assignments(function)._condition_facts(
            node.child_by_field_name("condition"), truth, 0
        )
        return any(
            fact.kind in {"strict", "in_list"} and fact.subject == subject
            for fact in facts
        )

    # -- names ---------------------------------------------------------------

    def _identifier(self, node, at: _At) -> bool:
        name = _text(self.source, node)
        if name in _FIXED_GLOBALS or self.names.is_checked(node, name, at.sink):
            return True
        binding = self.scopes.binding(node, name)
        if binding is not None and (binding.function.id, name) in at.env:
            return at.env[binding.function.id, name]
        value = self.ctx.constant_at(node)
        if value is not None and name not in self.ctx.assigned:
            return self.value(value, replace(at, sink=value))
        if binding is None:
            return self._is_imported_constant(node)
        if binding.parameter is not None:
            return self.parameters.is_fixed(binding, name) or (
                self.parameters.is_always_passed_fixed(binding)
            )
        return self.names.is_always_assigned_fixed(binding.function, name, node, at)

    def _is_imported_constant(self, node) -> bool:
        binding = self.ctx.named_import(node)
        if binding is None or binding[1] in {"default", "*"}:
            return False
        from .project_helpers import exported_constant_string, nearest_project_root

        importer = os.path.realpath(self.ctx.file_path)
        project = nearest_project_root(importer)
        return project is not None and (
            exported_constant_string(project, importer, *binding) is not None
        )

    # -- members and entries -------------------------------------------------

    def _member(self, node, at: _At) -> bool:
        member = _text(self.source, node.child_by_field_name("property"))
        if member == "length":
            return self._is_count(_unwrap(node.child_by_field_name("object")), at)
        path = _member_path(self.source, node)
        if path is None:
            return False
        if path[:2] == ["process", "env"]:
            if self.ctx.is_global(_chain_root(self.source, node)):
                return self.sql
        if self.names.is_checked(node, path[0], at.sink):
            return True
        if len(path) != 2:
            return False
        if path[0] == "this":
            return self._is_sealed_field(node, member, at)
        return (
            self.types.is_enum(path[0])
            or self.entry(path[0], member, at)
            or self._is_typed_member(node, path[0], member)
        )

    def _is_count(self, owner, at: _At) -> bool:
        """``x.length`` is a number when ``x`` is a list or text. A JSON body can
        hold an object with its own ``length``, so ``x`` must be shown to be one."""
        if owner.type in {"array", "string", "template_string"}:
            return True
        if owner.type == "identifier":
            binding = self.scopes.binding(owner, _text(self.source, owner))
            if binding is not None and binding.parameter is not None:
                return self.parameters.is_list(binding)
        return self.items(owner, at) or self.value(owner, at)

    def _is_typed_member(self, node, owner: str, member: str) -> bool:
        binding = self.scopes.binding(node, owner)
        return (
            binding is not None
            and binding.parameter is not None
            and owner not in self.ctx.mutated
            and self.parameters.is_fixed_member(binding, member)
        )

    def _is_sealed_field(self, node, name: str, at: _At) -> bool:
        """A ``readonly`` or private class field that only its initializer sets."""
        owner = node.parent
        while owner is not None and owner.type != "class_body":
            owner = owner.parent
        written = rf"\.\s*{re.escape(name)}\s*(?:[-+*/%|&^?]|\*\*|\|\||&&|\?\?)?=(?!=)"
        if owner is None or re.search(written.encode(), self.source):
            return False
        for declared in owner.named_children:
            key = declared.child_by_field_name("name") or declared.child_by_field_name(
                "property"
            )
            if key is not None and _text(self.source, key) == name:
                value = declared.child_by_field_name("value")
                return bool(_SEALED_FIELD.match(_text(self.source, declared))) and (
                    self.value(value, replace(at, sink=value))
                )
        return False

    def _subscript(self, node, at: _At) -> bool:
        owner = _unwrap(node.child_by_field_name("object"))
        if owner.type == "object":
            return self._holds_fixed_entries(owner, None, at)
        name = _text(self.source, owner)
        return (
            self.types.is_enum(name) or self.entry(name, None, at) or self.items(owner, at)
        )

    def entry(self, name: str, key: str | None, at: _At) -> bool:
        """``COLUMNS[x]`` of a constant object that holds only proven values."""
        value = self.objects.get(name)
        return value is not None and self._holds_fixed_entries(value, key, at)

    def _holds_fixed_entries(self, node, key: str | None, at: _At) -> bool:
        pairs = [child for child in node.named_children if child.type != "comment"]
        if any(pair.type != "pair" for pair in pairs):
            return False
        wanted = [
            pair
            for pair in pairs
            if key in (None, static_key(self.source, pair.child_by_field_name("key")))
        ]
        return bool(wanted) and all(
            self.value(pair.child_by_field_name("value"), replace(at, sink=pair))
            for pair in wanted
        )
