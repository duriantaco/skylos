"""Constant objects of one file that nothing in the file writes to."""

from __future__ import annotations

from .express_taint import _call_args, _member_path, _text, _unwrap
from .function_scopes import FunctionScopes

_READING_PARENTS = frozenset(
    {"member_expression", "subscript_expression", "unary_expression",
     "export_specifier", "type_query"}
)  # fmt: skip
_READING_OPERATORS = frozenset({"in", "instanceof", "==", "===", "!=", "!=="})
_OBJECT_READERS = frozenset(
    {"keys", "values", "entries", "freeze", "hasOwn", "call", "getOwnPropertyNames"}
)


class ConstantObjects:
    def __init__(self, scopes: FunctionScopes) -> None:
        self.ctx = scopes.ctx
        self.source = scopes.ctx.source
        self.scopes = scopes

    def get(self, name: str):
        """The literal ``const name = {...}`` holds, when it always holds it."""
        value = self._literal(_unwrap(self.ctx.const_values.get(name)))
        changed = (self.ctx.mutated, self.ctx.assigned, self.ctx.extended)
        if value is None or any(name in names for names in changed):
            return None
        return value if all(map(self._only_reads, self.scopes.uses(name))) else None

    def has_fixed_keys(self, name: str) -> bool:
        value = self.get(name)
        return value is not None and all(
            child.type == "comment"
            or (
                child.type == "pair"
                and child.child_by_field_name("key").type != "computed_property_name"
            )
            for child in value.named_children
        )

    def _literal(self, node):
        if node is not None and node.type == "call_expression":
            args = _call_args(node)
            path = _member_path(self.source, node.child_by_field_name("function"))
            node = _unwrap(args[0]) if path == ["Object", "freeze"] and args else None
        return node if node is not None and node.type == "object" else None

    def _only_reads(self, use) -> bool:
        """This use does not hand the object to code that could write to it."""
        parent = use.parent
        if parent.type == "variable_declarator":
            return parent.child_by_field_name("name") == use
        if parent.type == "object":
            target = parent.parent.child_by_field_name("left")
            return target is not None and _text(self.source, target) == "module.exports"
        if parent.type == "binary_expression":
            operator = parent.child_by_field_name("operator")
            return _text(self.source, operator) in _READING_OPERATORS
        if parent.type == "arguments":
            callee = parent.parent.child_by_field_name("function")
            path = _member_path(self.source, callee) or [""]
            return path[0] == "Object" and path[-1] in _OBJECT_READERS
        return parent.type in _READING_PARENTS
