"""Scope-aware names of a TS/JS file: which declaration an identifier refers
to where it is used, and which module (``import`` or ``require``) it is bound
to. Built on ``danger._JsBindings``; any doubt (``with``, ``eval``, a name
assigned anywhere, two declarations in one scope) gives None."""

from __future__ import annotations

_WRAPPERS = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "non_null_expression",
        "satisfies_expression",
        "type_assertion",
    }
)
_FUNCTIONS = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "function",
        "generator_function",
        "arrow_function",
        "method_definition",
    }
)
_SIGNATURES = frozenset(
    {
        "method_signature",
        "abstract_method_signature",
        "function_signature",
        "call_signature",
        "construct_signature",
        "function_type",
        "constructor_type",
    }
)
_HOISTED_DECLARATIONS = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "class_declaration",
        "abstract_class_declaration",
        "enum_declaration",
        "internal_module",
        "module",
    }
)
_NAMED_EXPRESSIONS = frozenset(
    {"function_expression", "function", "generator_function", "class"}
)
_BLOCK_SCOPES = frozenset(
    {
        "program",
        "statement_block",
        "switch_body",
        "for_statement",
        "for_in_statement",
        "class_static_block",
    }
)
_VARIABLES = frozenset({"const", "let", "var"})
_IDENTIFIER = "identifier"


def unwrap(node):
    """The expression inside parentheses and type assertions."""
    while node is not None and node.type in _WRAPPERS:
        inner = next(
            (child for child in node.named_children if child.type != "comment"),
            None,
        )
        if inner is None:
            return node
        node = inner
    return node


def call_arguments(call) -> list:
    args = call.child_by_field_name("arguments")
    if args is None:
        return []
    return [child for child in args.named_children if child.type != "comment"]


def _contains(outer, inner) -> bool:
    return outer.start_byte <= inner.start_byte and inner.end_byte <= outer.end_byte


def _enclosing(node, types):
    while node is not None and node.type not in types:
        node = node.parent
    return node


def _parameter_scope(declared):
    parent = declared.parent
    if parent is not None and parent.type in _FUNCTIONS | _SIGNATURES:
        return parent
    return None


def _declaration_scope(declared):
    parent = declared.parent
    if parent is None:
        return None
    if parent.type in _NAMED_EXPRESSIONS:
        return parent
    if parent.type in _HOISTED_DECLARATIONS:
        return _enclosing(parent.parent, _BLOCK_SCOPES)
    return None


def _loop_scope(declared):
    loop = declared.parent
    if loop is None or loop.type != "for_in_statement":
        return None
    keywords = {child.type for child in loop.children[: loop.children.index(declared)]}
    if "var" in keywords:
        return _enclosing(loop.parent, _FUNCTIONS | {"program"})
    if keywords & {"let", "const"}:
        return loop
    return None


_SCOPES = {
    "parameter": _parameter_scope,
    "import": lambda declared: _enclosing(declared, {"program"}),
    "catch": lambda declared: declared.parent,
    "loop": _loop_scope,
    "declaration": _declaration_scope,
    "var": lambda declared: _enclosing(declared.parent, _FUNCTIONS | {"program"}),
    "const": lambda declared: _enclosing(declared.parent, _BLOCK_SCOPES),
    "let": lambda declared: _enclosing(declared.parent, _BLOCK_SCOPES),
}


def _scope(kind: str, declared):
    """The node a declaration is visible in, or None when that is unknown."""
    scope_of = _SCOPES.get(kind)
    return None if scope_of is None else scope_of(declared)


def _imported_member(source: str | None, imported: str | None):
    if not source or imported is None:
        return None
    return source, "*" if imported in {"*", "default"} else imported


def _writes_member(node) -> bool:
    target = unwrap(
        node.child_by_field_name("left") or node.child_by_field_name("argument")
    )
    return target is not None and target.type in {
        "member_expression",
        "subscript_expression",
    }


class JsModuleNames:
    """Declarations and module bindings of one TS/JS file."""

    def __init__(self, source: bytes, bindings):
        self.source = source
        self.bindings = bindings

    def text(self, node) -> str:
        return self.source[node.start_byte : node.end_byte].decode("utf-8", "replace")

    def binding(self, ident, *, allow_assigned: bool = False):
        """(kind, value, source, imported, declared) for the one declaration
        of an identifier visible at its use, or None when that is unsure."""
        name = self.text(ident)
        if self.bindings.dynamic_scope:
            return None
        found = self._visible_binding(ident, name)
        if found is None or allow_assigned or not self._is_written(name, found):
            return found
        return None

    def _is_written(self, name: str, found) -> bool:
        """An assignment to the same name in a scope of its own is no write."""
        for node in self.bindings.assignment_nodes.get(name, ()):
            target = self._visible_binding(node, name)
            if target is None or target[-1] == found[-1]:
                return True
        return False

    def is_top_level(self, ident) -> bool:
        """Whether an identifier refers to a variable of the file itself."""
        found = self._visible_binding(ident, self.text(ident))
        return found is not None and _scope(found[0], found[-1]).type == "program"

    def is_same_binding(self, one, other) -> bool:
        """Whether two uses of a name surely or possibly mean one variable."""
        ours = self._visible_binding(one, self.text(one))
        theirs = self._visible_binding(other, self.text(other))
        return ours is None or theirs is None or ours[-1] == theirs[-1]

    def _visible_binding(self, ident, name: str):
        table = self.bindings
        best = None
        for entry, declared in zip(
            table.bindings.get(name, ()), table.declaration_nodes.get(name, ())
        ):
            scope = _scope(entry[0], declared)
            if scope is None:
                return None
            if not _contains(scope, ident):
                continue
            if best is not None and _contains(scope, best[0]):
                if _contains(best[0], scope):
                    return None
                continue
            best = (scope, (*entry, declared))
        return None if best is None else best[1]

    def is_global(self, name: str) -> bool:
        table = self.bindings
        return not table.dynamic_scope and table.unbound(name)

    def is_global_at(self, ident, *, allow_member_writes: bool = False) -> bool:
        """Whether an identifier can only refer to a global at this use."""
        name = self.text(ident)
        table = self.bindings
        if table.dynamic_scope or self._global_reassigned(name, allow_member_writes):
            return False
        for entry, declared in zip(
            table.bindings.get(name, ()), table.declaration_nodes.get(name, ())
        ):
            scope = _scope(entry[0], declared)
            if scope is None or _contains(scope, ident):
                return False
        return True

    def _global_reassigned(self, name: str, allow_member_writes: bool) -> bool:
        return any(
            self._visible_binding(node, name) is None
            and not (allow_member_writes and _writes_member(node))
            for node in self.bindings.assignment_nodes.get(name, ())
        )

    def string(self, node) -> str | None:
        """The value of a string literal without escape sequences."""
        node = unwrap(node)
        if node is None or node.type != "string":
            return None
        parts = []
        for child in node.named_children:
            if child.type != "string_fragment":
                return None
            parts.append(self.text(child))
        return "".join(parts)

    def _required_module(self, node) -> str | None:
        node = unwrap(node)
        if node is None or node.type != "call_expression":
            return None
        callee = unwrap(node.child_by_field_name("function"))
        args = call_arguments(node)
        if (
            callee is None
            or callee.type != _IDENTIFIER
            or self.text(callee) != "require"
            or not self.is_global("require")
            or len(args) != 1
        ):
            return None
        return self.string(args[0])

    def required_member(self, value) -> tuple[str, str] | None:
        value = unwrap(value)
        member = "*"
        if value is not None and value.type == "member_expression":
            prop = value.child_by_field_name("property")
            if prop is None or prop.type != "property_identifier":
                return None
            member = self.text(prop)
            value = value.child_by_field_name("object")
        module = self._required_module(value)
        return None if module is None else (module, member)

    def _pattern_key(self, pattern, name: str) -> str | None:
        for child in pattern.named_children:
            if child.type == "shorthand_property_identifier_pattern":
                if self.text(child) == name:
                    return name
                continue
            if child.type != "pair_pattern":
                continue
            key = child.child_by_field_name("key")
            value = child.child_by_field_name("value")
            if (
                key is not None
                and key.type == "property_identifier"
                and value is not None
                and value.type == _IDENTIFIER
                and self.text(value) == name
            ):
                return self.text(key)
        return None

    def _destructured_member(self, declared, ident) -> tuple[str, str] | None:
        """``const { tmpdir } = require('os')``."""
        declarator = declared.parent
        if declared.type != "object_pattern" or declarator is None:
            return None
        module = self._required_module(declarator.child_by_field_name("value"))
        key = self._pattern_key(declared, self.text(ident))
        return None if module is None or key is None else (module, key)

    def import_binding(self, ident) -> tuple[str, str] | None:
        """Resolve a runtime import, keeping default and namespace imports distinct."""
        found = self.binding(ident)
        if found is None:
            return None
        kind, value, source, imported, declared = found
        if kind == "import":
            return (source, imported) if source and imported is not None else None
        if kind not in _VARIABLES:
            return None
        if value is not None:
            return self.required_member(value)
        return self._destructured_member(declared, ident)

    def module_member(self, ident) -> tuple[str, str] | None:
        """(module, member) an identifier is bound to by ``import`` or
        ``require``; member ``*`` is the module object itself."""
        bound = self.import_binding(ident)
        return _imported_member(*bound) if bound is not None else None

    def bound_value(self, ident):
        """The initial value of a variable visible at this identifier."""
        found = self.binding(ident)
        if found is None or found[0] not in _VARIABLES:
            return None
        return found[1]

    def module_object(self, node, modules) -> bool:
        """``fs`` from ``import * as fs from 'fs'`` or ``require('fs')``."""
        node = unwrap(node)
        if node is None or node.type != _IDENTIFIER:
            return False
        bound = self.module_member(node)
        return bound is not None and bound[0] in modules and bound[1] == "*"

    def module_function(self, callee, modules, name: str) -> bool:
        """``tmpdir`` imported from a module, or ``os.tmpdir``."""
        target = self.invoked_member(callee)
        return target is not None and target[0] in modules and target[1] == name

    def invoked_member(self, callee) -> tuple[str, str] | None:
        """Resolve a direct imported call or a member of a module object."""
        callee = unwrap(callee)
        if callee is None:
            return None
        if callee.type == _IDENTIFIER:
            return self.module_member(callee)
        if callee.type != "member_expression":
            return None
        obj = unwrap(callee.child_by_field_name("object"))
        prop = callee.child_by_field_name("property")
        bound = (
            self.module_member(obj)
            if obj is not None and obj.type == _IDENTIFIER
            else None
        )
        if prop is None or bound is None or bound[1] != "*":
            return None
        return bound[0], self.text(prop)
