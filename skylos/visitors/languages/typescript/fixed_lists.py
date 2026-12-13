"""Lists whose every item is proven, and what ``map`` and ``join`` make of them."""

from __future__ import annotations

from dataclasses import replace

from .express_taint import (
    _FUNCTION_TYPES,
    _call_args,
    _contains,
    _param_nodes,
    _param_pattern,
    _pattern_names,
    _text,
    _unwrap,
)

_SAME_ITEMS_METHODS = frozenset({"slice", "filter", "sort", "reverse", "toSorted", "toReversed"})
_WRITERS = frozenset({"push", "unshift"})
_READERS = _SAME_ITEMS_METHODS | {
    "join", "map", "length", "forEach", "some", "every", "includes", "indexOf", "at",
}  # fmt: skip
_READING_PARENTS = frozenset({"spread_element", "for_in_statement", "subscript_expression"})


class FixedLists:
    def __init__(self, proof) -> None:
        self.proof = proof
        self.ctx = proof.ctx
        self.source = proof.source

    def holds_only_fixed(self, node, at) -> bool:
        if node.type == "array":
            return all(
                self._item(child, at)
                for child in node.named_children
                if child.type != "comment"
            )
        if node.type == "ternary_expression":
            return all(
                self.proof.items(node.child_by_field_name(field), at)
                for field in ("consequence", "alternative")
            )
        if node.type == "identifier":
            return self._named(node, at)
        if node.type == "new_expression":
            return _text(self.source, node.child_by_field_name("constructor")) == "Array"
        return node.type == "call_expression" and self._call(node, at)

    def _item(self, node, at) -> bool:
        if node.type == "spread_element":
            return self.proof.items(next(iter(node.named_children), None), at)
        return self.proof.value(node, at)

    def _named(self, node, at) -> bool:
        name = _text(self.source, node)
        value = self.ctx.const_values.get(name)
        if value is None or name in self.ctx.assigned:
            binding = self.proof.scopes.binding(node, name)
            return (
                binding is not None
                and binding.parameter is not None
                and self.proof.parameters.is_fixed_list(binding)
            )
        return (
            name not in self.ctx.mutated
            and self.proof.items(value, replace(at, sink=value))
            and all(
                self._keeps_fixed(use, value, at) for use in self.proof.scopes.uses(name)
            )
        )

    def _keeps_fixed(self, use, value, at) -> bool:
        """This use reads the list or adds a proven item to it."""
        parent = use.parent
        if parent.type == "variable_declarator":
            return _contains(parent, value)
        if parent.type in _READING_PARENTS:
            return True
        if parent.type != "member_expression":
            return False
        method = _text(self.source, parent.child_by_field_name("property"))
        if method not in _WRITERS:
            return method in _READERS
        call = parent.parent
        return call.type == "call_expression" and all(
            self._item(argument, replace(at, sink=call)) for argument in _call_args(call)
        )

    def _call(self, node, at) -> bool:
        callee = _unwrap(node.child_by_field_name("function"))
        args = _call_args(node)
        if callee.type == "identifier":
            return _text(self.source, callee) == "Array" and self.ctx.is_global("Array")
        if callee.type != "member_expression":
            return False
        method = _text(self.source, callee.child_by_field_name("property"))
        owner = _unwrap(callee.child_by_field_name("object"))
        owner_name = _text(self.source, owner)
        if owner_name in {"Array", "Object"}:
            return self._static_call(f"{owner_name}.{method}", args, at)
        if method == "fill":
            return len(args) == 1 and self.proof.value(args[0], at)
        if method == "map":
            return bool(args) and self._mapped(
                args[0], at, items=self.proof.items(owner, at)
            )
        return method in _SAME_ITEMS_METHODS and self.proof.items(owner, at)

    def _static_call(self, name: str, args, at) -> bool:
        if name == "Array.from":
            return len(args) == 2 and self._mapped(args[1], at, items=False)
        if len(args) != 1:
            return False
        constant = _text(self.source, _unwrap(args[0]))
        if name == "Object.values":
            return self.proof.entry(constant, None, at)
        return name == "Object.keys" and self.proof.objects.has_fixed_keys(constant)

    def _mapped(self, callback, at, *, items: bool) -> bool:
        """``xs.map((x, i) => `$${i + 1}`)``: the index is always a number."""
        function = _unwrap(callback)
        if function.type == "identifier":
            return self.ctx.is_global("Number") and _text(self.source, function) == "Number"
        if function.type not in _FUNCTION_TYPES:
            return False
        known = {}
        for index, parameter in enumerate(_param_nodes(function)):
            pattern = _param_pattern(parameter)
            proven = pattern.type == "identifier" and (index == 1 or (index == 0 and items))
            for name in _pattern_names(self.source, pattern):
                known[function.id, name] = proven
        return self.proof.calls.returns_fixed(function, replace(at, env={**at.env, **known}))
