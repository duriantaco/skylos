"""Decide which Java calls can only yield fixed text."""

from __future__ import annotations

import re

from . import models
from .safe_expressions import number_picks_host
from .value_facts import FIXED, JavaTaint, only_if_fixed

# The result is one of the arguments, or text made of all of them.
_TEXT_OF_ARGUMENTS = frozenset(
    {
        ("List", "of"),
        ("Map", "of"),
        ("Objects", "requireNonNullElse"),
        ("Objects", "toString"),
        ("Set", "of"),
        ("String", "format"),
        ("String", "join"),
        ("String", "valueOf"),
    }
)

# The argument that the result is, or consists of.
_ARGUMENT_RESULTS = {("Collections", "nCopies"): 1, ("Objects", "requireNonNull"): 0}

# Methods of the immutable JDK types that keep fixed text fixed.
_TEXT_METHODS = frozenset(
    {
        "add",
        "concat",
        "doubleValue",
        "intValue",
        "intern",
        "longValue",
        "multiply",
        "repeat",
        "replace",
        "strip",
        "substring",
        "subtract",
        "toLowerCase",
        "toString",
        "toUpperCase",
        "trim",
    }
)

_NUMBER_METHODS = frozenset(
    {
        "compareTo",
        "contains",
        "containsKey",
        "endsWith",
        "equalsIgnoreCase",
        "indexOf",
        "isBlank",
        "isEmpty",
        "lastIndexOf",
        "length",
        "matches",
        "size",
        "startsWith",
    }
)

_SIZED_TYPES = models.LIST_AND_SET_TYPES | models.MAP_TYPES | {"String"}
_RADIX_METHODS = frozenset({"toString", "toUnsignedString"})
_CHARACTER_FORMAT = re.compile(r"%[^a-zA-Z%]*[cC]")


class CallFacts:
    def __init__(self, analyzer, values) -> None:
        self._analyzer = analyzer
        self._values = values

    def call(self, call, state) -> JavaTaint | None:
        method = self._analyzer._call_name(call)
        owner = self._values.types.named_type(call.child_by_field_name("object"))
        facts = self._static_call(call, owner, method, state) if owner else None
        if facts is None and call.child_by_field_name("object") is not None:
            facts = self._instance_call(call, method, state)
        return facts

    def _static_call(self, call, owner, method, state) -> JavaTaint | None:
        args = self._analyzer._call_args(call)
        known = self._values.types.known_type(owner)
        if known in models.JDK_SCALAR_PACKAGES or known == "Math":
            number = JavaTaint.number_from(self._values.all_facts(args, state))
            # The digits of a large base can spell words.
            has_base = method in _RADIX_METHODS and len(args) > 1
            return number.as_free_text() if has_base else number
        if (known, method) in _TEXT_OF_ARGUMENTS:
            return self._text_of(args, state)
        position = _ARGUMENT_RESULTS.get((known, method))
        if position is not None and position < len(args):
            return only_if_fixed(self._values.facts_of(args[position], state))
        if method == "valueOf":
            return self._enum_constant(call, known, owner, state)
        return None

    def _text_of(self, args, state) -> JavaTaint | None:
        facts = [
            FIXED
            if self._values.collections.holds(arg)
            else self._values.facts_of(arg, state)
            for arg in args
        ]
        combined = JavaTaint.combine_text(facts)
        if combined.request_number:
            pattern = self._analyzer._text(args[0])
            if _CHARACTER_FORMAT.search(pattern):
                return combined.as_free_text()
            if number_picks_host(pattern.split("%", 1)[0], combined):
                return JavaTaint(tainted=True)
        return only_if_fixed(combined)

    def _enum_constant(self, call, known, owner, state) -> JavaTaint | None:
        """``Kind.valueOf(x)`` and ``Enum.valueOf(Kind.class, x)`` throw for a
        text that is not the name of a constant."""
        args = self._analyzer._call_args(call)
        if known == "Enum" and len(args) == 2 and args[0].type == "class_literal":
            owner = self._analyzer._text(args[0].named_children[0])
        elif known is not None or len(args) != 1:
            return None
        facts = self._values.facts_of(args[-1], state)
        search = self._values.may_search(state, tainted=facts.tainted)
        if self._values.types.is_plain_enum(owner, search_project=search):
            return FIXED
        is_enum = self._values.types.is_enum(owner, search_project=search)
        return JavaTaint() if is_enum or known == "Enum" else None

    def _instance_call(self, call, method, state) -> JavaTaint | None:
        analyzer = self._analyzer
        receiver = analyzer._strip_parentheses(call.child_by_field_name("object"))
        args = analyzer._call_args(call)
        if method in {"get", "getOrDefault"} and args:
            if self._values.collections.holds(receiver):
                defaults = self._values.all_facts(args[1:], state)
                return JavaTaint.combine_text([FIXED, *defaults])
        read = None if args else self._read_value(receiver, method, state)
        if read is not None:
            return read
        if self._returns_number(method, args, receiver):
            return JavaTaint.number_from(
                self._values.all_facts([receiver, *args], state)
            )
        if method == "collect":
            return self._joined_stream(call, args, state)
        if method == "formatted":
            return self._text_of([receiver, *args], state)
        return self._fixed_text(call, state)

    def _fixed_text(self, call, state) -> JavaTaint | None:
        """Text methods on fixed text. Chains of calls can be long, so the links
        are followed here one by one."""
        analyzer = self._analyzer
        links = []
        while (
            call.type == "method_invocation"
            and analyzer._call_name(call) in _TEXT_METHODS
            and call.child_by_field_name("object") is not None
        ):
            links.append(call)
            call = analyzer._strip_parentheses(call.child_by_field_name("object"))
        facts = self._values.facts_of(call, state) if links else JavaTaint()
        while links and facts.fixed:
            link = links.pop()
            facts = self._text_result(
                analyzer._call_name(link), facts, analyzer._call_args(link), state
            )
        return facts if not links and (facts.fixed or facts.tainted) else None

    def _text_result(self, method, facts, args, state) -> JavaTaint:
        if method == "repeat":
            return facts
        if method == "toString" and args:
            return facts.as_free_text()
        added = self._values.all_facts(args, state)
        if any(fact.request_number for fact in added):
            return JavaTaint()
        return JavaTaint.combine_text([facts, *added])

    def _read_value(self, receiver, method, state) -> JavaTaint | None:
        """``kind.name()`` of an enum, and ``form.getAge()`` of a project class
        that declares ``int getAge()``"""
        if method in {"name", "ordinal"} and self._is_enum(receiver, state):
            return FIXED
        if receiver.type != "identifier":
            return None
        binding = self._values.bindings.binding(receiver)
        raw = "" if binding is None else self._values.declared_type(binding)
        search = self._values.may_search(
            state, tainted=self._analyzer._text(receiver) in state.tainted_vars
        )
        is_scalar = bool(raw) and self._values.types.has_scalar_accessor(
            raw, method, search_project=search
        )
        return JavaTaint(fixed=True, request_number=True) if is_scalar else None

    def _is_enum(self, node, state) -> bool:
        if node.type == "identifier":
            binding = self._values.bindings.binding(node)
            search = self._values.may_search(
                state, tainted=self._analyzer._text(node) in state.tainted_vars
            )
            raw = "" if binding is None else self._values.declared_type(binding)
            return bool(raw) and self._values.types.is_enum(raw, search_project=search)
        if node.type == "field_access":
            return self._values.types.is_enum_constant(
                node, search_project=state.search_project
            )
        if node.type != "method_invocation":
            return False
        owner = self._values.types.named_type(node.child_by_field_name("object"))
        if not owner or self._analyzer._call_name(node) != "valueOf":
            return False
        known = self._values.types.known_type(owner)
        return self._enum_constant(node, known, owner, state) is not None

    def _returns_number(self, method, args, receiver) -> bool:
        if (method, len(args)) in {("equals", 1), ("hashCode", 0)}:
            return True
        if method not in _NUMBER_METHODS:
            return False
        if receiver.type == "string_literal":
            return True
        if receiver.type != "identifier":
            return False
        binding = self._values.bindings.binding(receiver)
        if binding is None:
            return False
        return (
            self._values.types.known_type(self._values.declared_type(binding))
            in _SIZED_TYPES
        )

    def _joined_stream(self, call, args, state) -> JavaTaint | None:
        """``ids.stream().map(id -> "?").collect(Collectors.joining(","))``"""
        analyzer = self._analyzer
        mapped = call.child_by_field_name("object")
        if (
            len(args) != 1
            or args[0].type != "method_invocation"
            or self._values.types.static_owner(args[0]) != "Collectors"
            or analyzer._call_name(args[0]) != "joining"
            or mapped.type != "method_invocation"
            or analyzer._call_name(mapped) not in {"map", "mapToObj"}
        ):
            return None
        functions = analyzer._call_args(mapped)
        if len(functions) != 1 or functions[0].type != "lambda_expression":
            return None
        element = functions[0].child_by_field_name("body")
        parts = [element, *analyzer._call_args(args[0])]
        return only_if_fixed(
            JavaTaint.combine_text(self._values.all_facts(parts, state))
        )
