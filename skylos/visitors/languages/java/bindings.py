"""Find the declaration a simple Java name refers to.

A field, a lambda parameter and two locals in separate blocks may share one
name, and a check of one says nothing about the others. A lookup answers ``None``
whenever the file alone does not settle it: a field that may be inherited, a
pattern variable, or a file that does not parse.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from weakref import WeakValueDictionary

_NO_LIMIT = 1 << 62

TYPE_DECLARATIONS = frozenset(
    {
        "class_declaration",
        "interface_declaration",
        "enum_declaration",
        "record_declaration",
        "annotation_type_declaration",
    }
)
_LOCAL_SCOPES = frozenset(
    {
        "block",
        "catch_clause",
        "compact_constructor_declaration",
        "constructor_body",
        "constructor_declaration",
        "enhanced_for_statement",
        "for_statement",
        "lambda_expression",
        "method_declaration",
        "switch_block",
        "try_with_resources_statement",
    }
)
_OPENS_SCOPE = TYPE_DECLARATIONS | _LOCAL_SCOPES | {"class_body"}
_STATEMENT_PARENTS = frozenset(
    {
        "block",
        "constructor_body",
        "do_statement",
        "enhanced_for_statement",
        "for_statement",
        "if_statement",
        "labeled_statement",
        "switch_block_statement_group",
        "while_statement",
    }
)


@dataclass(frozen=True, eq=False)
class Binding:
    key: int
    name: str
    is_field: bool
    declaration: object
    value: object | None
    is_array: bool
    visible_from: int
    visible_until: int = _NO_LIMIT


@dataclass(eq=False)
class _Scope:
    parent: "_Scope | None"
    type_node: object | None = None
    may_inherit: bool = False
    resources_end: int = _NO_LIMIT
    names: dict[str, Binding] = field(default_factory=dict)


@dataclass(frozen=True, eq=False)
class Mention:
    """An expression that names a variable, and the node that contains it."""

    node: object
    parent: object
    name_node: object


class _FileIndex:
    """The scopes, declarations and mentions of names in one file."""

    def __init__(self, source: bytes) -> None:
        self._source = source
        self.uses: dict[int, _Scope] = {}
        self.members: dict[int, _Scope] = {}
        self.declared: dict[int, Binding] = {}
        self.flow_scoped: set[str] = set()
        self.types: dict[str, list[_Scope]] = {}
        self.embedded_targets: list = []
        self.value_switches: list[tuple[int, int]] = []
        self.assigned_targets: list = []
        self.mentions: dict[str, list[Mention]] = {}
        self.type_parameters: set[str] = set()

    def add(self, root_node) -> None:
        stack = [(root_node, None, None)]
        while stack:
            node, parent, scope = stack.pop()
            kind = node.type
            if kind in _OPENS_SCOPE:
                scope = self._scope_for(node, parent, scope)
            elif kind == "switch_expression" and not _is_statement(node, parent):
                self.value_switches.append((node.start_byte, node.end_byte))
            handler = _INDEXERS.get(kind)
            if handler is not None:
                handler(self, node, parent, scope)
            for child in node.named_children:
                stack.append((child, node, scope))

    def _scope_for(self, node, parent, scope: _Scope | None) -> _Scope | None:
        if node.type in TYPE_DECLARATIONS:
            created = _Scope(scope, node, may_inherit=_has_supertypes(node))
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                self.types.setdefault(self._text(name_node), []).append(created)
            return created
        if node.type == "class_body" and parent.type not in TYPE_DECLARATIONS:
            return _Scope(scope, node, may_inherit=True)
        if node.type in _LOCAL_SCOPES:
            created = _Scope(scope)
            if node.type == "try_with_resources_statement":
                created.resources_end = node.child_by_field_name("body").end_byte
            return created
        return scope

    def _declare(self, scope, name_node, declaration, value=None, **extent) -> None:
        if scope is None or name_node is None:
            return
        extent.setdefault("visible_from", name_node.start_byte)
        is_field = scope.type_node is not None
        if is_field:
            extent["visible_from"] = 0
        binding = Binding(
            name_node.start_byte,
            self._text(name_node),
            is_field,
            declaration,
            value,
            is_array=_declares_array(declaration, name_node),
            **extent,
        )
        scope.names[binding.name] = binding
        self.declared[binding.key] = binding

    def _index_declarator(self, node, parent, scope) -> None:
        self._declare(
            scope,
            node.child_by_field_name("name"),
            parent,
            node.child_by_field_name("value"),
        )

    def _index_parameter(self, node, parent, scope) -> None:
        self._declare(scope, node.child_by_field_name("name"), node)

    def _index_resource(self, node, parent, scope) -> None:
        self._declare(
            scope,
            node.child_by_field_name("name"),
            node,
            node.child_by_field_name("value"),
            visible_until=scope.resources_end,
        )

    def _index_enhanced_for(self, node, parent, scope) -> None:
        body = node.child_by_field_name("body")
        if body is not None:
            self._declare(
                scope,
                node.child_by_field_name("name"),
                node,
                visible_from=body.start_byte,
            )

    def _index_lambda(self, node, parent, scope) -> None:
        parameters = node.child_by_field_name("parameters")
        if parameters is None:
            return
        names = [parameters]
        if parameters.type != "identifier":
            names = parameters.named_children
        for name_node in names:
            if name_node.type == "identifier":
                self._declare(scope, name_node, node)

    def _index_pattern(self, node, parent, scope) -> None:
        for child in node.named_children[1:]:
            if child.type == "identifier":
                self.flow_scoped.add(self._text(child))

    def _index_type_parameter(self, node, parent, scope) -> None:
        for child in node.named_children[:1]:
            self.type_parameters.add(self._text(child))

    def _index_assignment(self, node, parent, scope) -> None:
        target = node.child_by_field_name("left")
        if target is None:
            return
        if target.type == "field_access":
            target = target.child_by_field_name("field")
        self.assigned_targets.append(target)
        if target.type == "identifier" and (
            parent.type != "expression_statement" or self._in_value_switch(target)
        ):
            self.embedded_targets.append(target)

    def _in_value_switch(self, node) -> bool:
        return any(start <= node.start_byte < end for start, end in self.value_switches)

    def _index_update(self, node, parent, scope) -> None:
        for target in node.named_children:
            if target.type == "identifier":
                self.assigned_targets.append(target)
                self.embedded_targets.append(target)

    def _index_identifier(self, node, parent, scope) -> None:
        if scope is None or _is_member_name(node, parent):
            return
        self.uses[node.start_byte] = scope
        self.mentions.setdefault(self._text(node), []).append(
            Mention(node, parent, node)
        )

    def _index_field_access(self, node, parent, scope) -> None:
        name_node = node.child_by_field_name("field")
        if scope is None or name_node is None:
            return
        self.members[name_node.start_byte] = scope
        self.mentions.setdefault(self._text(name_node), []).append(
            Mention(node, parent, name_node)
        )

    def _text(self, node) -> str:
        return self._source[node.start_byte : node.end_byte].decode(
            "utf-8", errors="replace"
        )


# The index of a file, while a scan of the file holds on to it.
_KNOWN: WeakValueDictionary = WeakValueDictionary()


def java_bindings(root_node, source: bytes) -> JavaBindings:
    if root_node is None:
        return JavaBindings(root_node, source)
    known = _KNOWN.get(root_node)
    if known is None:
        known = _KNOWN[root_node] = JavaBindings(root_node, source)
    return known


class JavaBindings:
    def __init__(self, root_node, source: bytes) -> None:
        self._source = source
        self._file = _FileIndex(source)
        self._embedded_keys: set[int] | None = None
        self._assignments: dict[str, list] | None = None
        if root_node is not None and not root_node.has_error:
            self._file.add(root_node)
        self.type_parameters = self._file.type_parameters

    def binding(self, name_node) -> Binding | None:
        """The declaration that ``name_node``, an identifier, refers to."""
        start = name_node.start_byte
        declared = self._file.declared.get(start)
        if declared is not None:
            return declared
        name = self._text(name_node)
        if name in self._file.flow_scoped:
            return None
        scope = self._file.uses.get(start)
        while scope is not None:
            found = scope.names.get(name)
            if found and found.visible_from <= start < found.visible_until:
                return found
            if scope.may_inherit:
                return None
            scope = scope.parent
        return None

    def member(self, access) -> Binding | None:
        """The field that ``this.name`` or ``TypeInThisFile.name`` refers to."""
        owner = access.child_by_field_name("object")
        name_node = access.child_by_field_name("field")
        if owner is None or name_node is None:
            return None
        scope = None
        if owner.type == "this":
            scope = self._file.members.get(name_node.start_byte)
            while scope is not None and scope.type_node is None:
                scope = scope.parent
        elif owner.type == "identifier" and self.binding(owner) is None:
            declared = self._file.types.get(self._text(owner), [])
            if len(declared) == 1:
                scope = declared[0]
        if scope is None:
            return None
        return scope.names.get(self._text(name_node))

    def type_declaration(self, name: str):
        """The only type of this name that the file declares."""
        declared = self._file.types.get(name, [])
        return declared[0].type_node if len(declared) == 1 else None

    def mentions(self, binding: Binding) -> list[Mention]:
        """Every place that names ``binding`` or may name it."""
        return [
            mention
            for mention in self._file.mentions.get(binding.name, [])
            if mention.node.type == "field_access"
            or self.binding(mention.name_node) in (None, binding)
        ]

    def is_assigned(self, binding: Binding) -> bool:
        """Whether an assignment in the file may change ``binding``."""
        if self._assignments is None:
            self._assignments = {}
            for target in self._file.assigned_targets:
                self._assignments.setdefault(self._text(target), []).append(target)
        targets = self._assignments.get(binding.name, [])
        if binding.is_field:
            # ``other.name = value`` does not tell whose field that is.
            return bool(targets)
        found = map(self.binding, targets)
        return any(target is None or target.key == binding.key for target in found)

    def assigned_in_expression(self, binding: Binding) -> bool:
        """Whether the variable is assigned inside a larger expression, where
        the order of evaluation is not modeled."""
        if self._embedded_keys is None:
            targets = (self.binding(node) for node in self._file.embedded_targets)
            self._embedded_keys = {target.key for target in targets if target}
        return binding.key in self._embedded_keys

    def _text(self, node) -> str:
        return self._source[node.start_byte : node.end_byte].decode(
            "utf-8", errors="replace"
        )


def _declares_array(declaration, name_node) -> bool:
    """``String[] a``, ``String a[]`` and ``String... a``"""
    if declaration.type == "spread_parameter":
        return True
    type_node = declaration.child_by_field_name("type")
    if type_node is not None and type_node.type == "array_type":
        return True
    follower = name_node.next_sibling
    return follower is not None and follower.type == "dimensions"


def _is_statement(node, parent) -> bool:
    """A ``switch`` is a statement in some places and a value in others."""
    return parent is not None and parent.type in _STATEMENT_PARENTS


def _has_supertypes(node) -> bool:
    return any(
        child.type in {"superclass", "super_interfaces", "extends_interfaces"}
        for child in node.children
    )


def _is_member_name(node, parent) -> bool:
    role = {
        "field_access": "field",
        "method_invocation": "name",
        "variable_declarator": "name",
    }.get(parent.type)
    if role is None:
        return False
    name_node = parent.child_by_field_name(role)
    return name_node is not None and name_node.start_byte == node.start_byte


_INDEXERS = {
    "assignment_expression": _FileIndex._index_assignment,
    "catch_formal_parameter": _FileIndex._index_parameter,
    "enhanced_for_statement": _FileIndex._index_enhanced_for,
    "enum_constant": _FileIndex._index_parameter,
    "field_access": _FileIndex._index_field_access,
    "formal_parameter": _FileIndex._index_parameter,
    "identifier": _FileIndex._index_identifier,
    "instanceof_expression": _FileIndex._index_pattern,
    "lambda_expression": _FileIndex._index_lambda,
    "record_pattern_component": _FileIndex._index_pattern,
    "resource": _FileIndex._index_resource,
    "type_parameter": _FileIndex._index_type_parameter,
    "type_pattern": _FileIndex._index_pattern,
    "update_expression": _FileIndex._index_update,
    "variable_declarator": _FileIndex._index_declarator,
}
