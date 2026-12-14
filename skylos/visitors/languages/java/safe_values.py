"""Decide which Java expressions can only yield fixed text.

The answers feed ``JavaTaint.fixed``, so every rule that asks for the facts of a
value gets the same one. An expression this module does not know is left to the
taint analysis, which keeps reporting it.
"""

from __future__ import annotations

from .bindings import java_bindings
from .constant_collections import ConstantCollections, is_never_reassigned
from .narrowing import Narrowing
from .safe_calls import CallFacts
from .safe_expressions import ExpressionFacts
from .type_names import JavaTypeNames
from .value_facts import FIXED, JavaTaint

_REQUEST_TEXT_GETTERS = frozenset(
    {"getHeader", "getParameter", "getPathInfo", "getQueryString"}
)


class SafeValues:
    def __init__(self, analyzer, constants_state) -> None:
        self._analyzer = analyzer
        self._constants_state = constants_state
        self.bindings = java_bindings(analyzer.root_node, analyzer.source)
        self.types = JavaTypeNames(analyzer, self.bindings)
        self.collections = ConstantCollections(
            analyzer, self.bindings, self.types, self.is_constant
        )
        self.narrowing = Narrowing(analyzer, self)
        self._constants: dict[int, bool] = {}
        self._handlers = {
            **ExpressionFacts(analyzer, self).handlers,
            "identifier": self._variable,
            "method_invocation": CallFacts(analyzer, self).call,
        }

    def facts(self, node, state) -> JavaTaint | None:
        """The facts of ``node``, or ``None`` if it has to be traced instead."""
        handler = self._handlers.get(node.type)
        return None if handler is None else handler(node, state)

    def is_constant(self, node) -> bool:
        """Whether ``node`` has the same fixed value in every run."""
        facts = self.facts_of(node, self._constants_state)
        return facts.fixed and not facts.request_number

    def can_prove(self, binding) -> bool:
        """Whether the flow analysis sees every write to the variable."""
        return not binding.is_field and not self.bindings.assigned_in_expression(
            binding
        )

    def is_string(self, binding) -> bool:
        raw = self.declared_type(binding)
        if raw != "var":
            return self.types.known_type(raw) == "String"
        value = binding.value
        if value is None or value.type != "method_invocation":
            return False
        if self._analyzer._call_name(value) not in _REQUEST_TEXT_GETTERS:
            return False
        return self._receiver_type(value) in {"HttpServletRequest", "ServletRequest"}

    def settle(self, name_node, facts: JavaTaint, state) -> None:
        """Record that the variable ``name_node`` now has ``facts``."""
        binding = self.bindings.binding(name_node)
        if binding is None or binding.is_field:
            return
        state.fixed_locals.discard(binding.key)
        state.request_numbers.discard(binding.key)
        if facts.fixed and self.can_prove(binding):
            state.fixed_locals.add(binding.key)
        if facts.request_number:
            state.request_numbers.add(binding.key)

    def has_fixed_type(self, binding, *, search_project: bool) -> bool:
        raw = self.declared_type(binding)
        if not raw:
            return False
        return self.types.is_scalar(raw) or self.types.is_plain_enum(
            raw, search_project=search_project
        )

    def facts_of(self, node, state) -> JavaTaint:
        return self._analyzer._expr_facts(node, state)

    def all_facts(self, nodes, state) -> list[JavaTaint]:
        return [self.facts_of(node, state) for node in nodes]

    def declared_type(self, binding) -> str:
        if binding.is_array:
            return ""
        return self._analyzer._text(binding.declaration.child_by_field_name("type"))

    def is_text_parameter(self, binding) -> bool:
        """Whether callers pick the text that the variable holds."""
        is_parameter = binding.declaration.type.endswith("_parameter")
        return is_parameter and not self.types.is_scalar(self.declared_type(binding))

    def may_search(self, state, *, tainted: bool) -> bool:
        """Whether the answer is worth reading other files of the project for.
        A helper's summary is not: its callers know the facts of what they pass."""
        return state.search_project or (tainted and not self._analyzer.summarizing)

    def _receiver_type(self, call) -> str:
        receiver = call.child_by_field_name("object")
        if receiver is None or receiver.type != "identifier":
            return ""
        binding = self.bindings.binding(receiver)
        return "" if binding is None else self.declared_type(binding)

    def _variable(self, node, state) -> JavaTaint | None:
        binding = self.bindings.binding(node)
        return None if binding is None else self.binding_facts(binding, state)

    def binding_facts(self, binding, state) -> JavaTaint | None:
        search = self.may_search(state, tainted=binding.name in state.tainted_vars)
        picked = binding.key in state.request_numbers
        if binding.key in state.fixed_locals:
            return JavaTaint(fixed=True, request_number=picked)
        if self._is_constant_variable(binding):
            return FIXED
        if self.has_fixed_type(binding, search_project=search):
            return JavaTaint(fixed=True, request_number=picked or state.only_constants)
        return None

    def _is_constant_variable(self, binding) -> bool:
        if binding.key not in self._constants:
            self._constants[binding.key] = False
            self._constants[binding.key] = (
                binding.value is not None
                and is_never_reassigned(self._analyzer, self.bindings, binding)
                and self.is_constant(binding.value)
            )
        return self._constants[binding.key]
