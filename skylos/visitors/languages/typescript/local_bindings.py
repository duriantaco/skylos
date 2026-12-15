"""Function-local variables whose every write can be listed from the source.

A ``var``/``let``/``const`` declared inside a function can only be written by
code inside that function (``eval`` and ``with`` aside, which callers rule
out). When the function and everything nested in it bind the name exactly
once, every assignment to that name in the function is an assignment to this
variable, so a property proven for the initializer and for each write holds
for every value the variable ever has.
"""

from __future__ import annotations

from dataclasses import dataclass

_FUNCTION_TYPES = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "function",
        "generator_function",
        "arrow_function",
        "method_definition",
        "class_static_block",
    }
)
_BLOCK_SCOPES = frozenset(
    {
        "statement_block",
        "switch_body",
        "for_statement",
        "for_in_statement",
        "class_static_block",
    }
)
_TARGET_WRAPPERS = frozenset(
    {
        "parenthesized_expression",
        "non_null_expression",
        "as_expression",
        "satisfies_expression",
        "type_assertion",
    }
)
_PATTERN_PARENTS = frozenset(
    {
        "array_pattern",
        "object_pattern",
        "assignment_pattern",
        "object_assignment_pattern",
        "rest_pattern",
        "pair_pattern",
        "for_in_statement",
    }
)
_MAX_FUNCTION_NODES = 200_000
_NAME_TYPES = frozenset(
    {"identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"}
)


@dataclass(frozen=True)
class LocalWrite:
    """One write after the declaration: ``=``, a compound operator such as
    ``+=``, or ``++``/``--`` (``value`` is None for those)."""

    operator: str
    value: object


@dataclass(frozen=True)
class LocalVariable:
    declaration: object
    initializer: object
    writes: tuple
    references: tuple

    @property
    def hoisted(self) -> bool:
        """A ``var`` can be read before its initializer runs."""
        statement = self.declaration.parent.parent
        return statement is not None and statement.type == "variable_declaration"

    def all_writes(self) -> list:
        writes = list(self.writes)
        if self.initializer is not None:
            writes.append(LocalWrite("=", self.initializer))
        return writes


def _text(source_bytes: bytes, node) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode(
        "utf-8", errors="replace"
    )


def _contains(outer, inner) -> bool:
    return outer.start_byte <= inner.start_byte and inner.end_byte <= outer.end_byte


def _owner_function(node):
    current = node.parent
    while current is not None and current.type not in _FUNCTION_TYPES:
        current = current.parent
    return current


def _declarator_scope(declaration):
    """The function, or for ``let``/``const`` the nearest block, that the
    declared name is visible in."""
    declarator = declaration.parent
    statement = declarator.parent if declarator is not None else None
    if statement is None or statement.type != "lexical_declaration":
        return _owner_function(declaration)
    current = statement.parent
    while current is not None and current.type not in _BLOCK_SCOPES | _FUNCTION_TYPES:
        current = current.parent
    return current


def _is_variable_name(declaration) -> bool:
    declarator = declaration.parent
    if declaration.type != "identifier" or declarator is None:
        return False
    if declarator.type != "variable_declarator":
        return False
    name = declarator.child_by_field_name("name")
    return name is not None and name.id == declaration.id


def resolve_local_variable(use_node, name: str, bindings):
    """The function-local variable ``use_node`` reads, with all its writes,
    or None when the name may be shadowed, rebound or written through a
    pattern, or is not declared in an enclosing function."""
    if bindings.dynamic_scope:
        return None
    declarations = bindings.declaration_nodes.get(name, ())
    function = _owner_function(use_node)
    while function is not None:
        inside = [node for node in declarations if _contains(function, node)]
        if inside:
            return _local_variable(function, inside, use_node, name, bindings)
        function = _owner_function(function)
    return None


def _local_variable(function, declarations, use_node, name: str, bindings):
    if len(declarations) != 1 or not _is_variable_name(declarations[0]):
        return None
    declaration = declarations[0]
    owner = _owner_function(declaration)
    if owner is None or owner.id != function.id:
        return None
    scope = _declarator_scope(declaration)
    if scope is None or not _contains(scope, use_node):
        return None
    key = (declaration.id, name)
    if key not in bindings.local_variables:
        bindings.local_variables[key] = _collect_writes(
            function, declaration, name, bindings.source_bytes
        )
    return bindings.local_variables[key]


def _collect_writes(function, declaration, name: str, source_bytes: bytes):
    named = _named_nodes(function, declaration, name, source_bytes)
    if named is None:
        return None
    writes = []
    references = []
    for node in named:
        write = _classify_reference(node)
        if write is False:
            return None
        if write is None:
            references.append(node)
        else:
            writes.append(write)
    initializer = declaration.parent.child_by_field_name("value")
    return LocalVariable(declaration, initializer, tuple(writes), tuple(references))


def _named_nodes(function, declaration, name: str, source_bytes: bytes):
    """Every use of ``name`` in ``function`` other than its declaration, or
    None when the function is too large to list."""
    found = []
    stack = [function]
    visited = 0
    while stack:
        node = stack.pop()
        visited += 1
        if visited > _MAX_FUNCTION_NODES:
            return None
        if (
            node.type in _NAME_TYPES
            and node.id != declaration.id
            and _text(source_bytes, node) == name
        ):
            found.append(node)
        stack.extend(node.children)
    return found


def _classify_reference(node):
    """A LocalWrite for an assignment target, None for a read, and False for
    a write this module does not model (patterns, wrapped targets)."""
    if node.type == "shorthand_property_identifier_pattern":
        return False
    target, parent = _assignment_target(node)
    if parent is None:
        return None
    if parent.type in _PATTERN_PARENTS:
        return _pattern_reference(parent, target)
    if parent.type in {"assignment_expression", "augmented_assignment_expression"}:
        return _assignment_write(parent, target, node)
    if parent.type == "update_expression":
        return False if target.id != node.id else LocalWrite("++", None)
    return None


def _assignment_target(node):
    target = node
    parent = node.parent
    while parent is not None and parent.type in _TARGET_WRAPPERS:
        target = parent
        parent = parent.parent
    return target, parent


def _pattern_reference(parent, target):
    """A name inside a destructuring pattern is written by it; the object a
    ``for ... of``/``in`` loop walks is only read."""
    if parent.type != "for_in_statement":
        return False
    left = parent.child_by_field_name("left")
    return None if left is None or left.id != target.id else False


def _assignment_write(parent, target, node):
    left = parent.child_by_field_name("left")
    if left is None or left.id != target.id:
        return None
    if target.id != node.id:
        return False
    operator = parent.child_by_field_name("operator")
    operator_text = operator.type if operator is not None else "="
    return LocalWrite(operator_text, parent.child_by_field_name("right"))
