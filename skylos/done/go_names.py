"""Resolve Go references inside a single declaration.

An origin describes a value by the package name, function or type that
supplied it and the chain of members selected from that value. For example,
after ``c := New()``, the origin of ``c.Items[0]`` is New followed by Items.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from skylos.done.go_inventory import _descendants, _text
from skylos.done.go_packages import struct_fields

_BLOCKS = frozenset(
    {
        "block",
        "if_statement",
        "for_statement",
        "expression_switch_statement",
        "type_switch_statement",
        "expression_case",
        "type_case",
        "communication_case",
        "default_case",
    }
)
# Composite literals whose keys are values. Keys of the others are fields.
_INDEXED_LITERALS = frozenset(
    {"map_type", "slice_type", "array_type", "implicit_length_array_type"}
)
# Builtin functions whose result has the type of an argument.
_TYPED_BY_ARGUMENTS = frozenset({"append", "make", "max", "min", "new"})
_MAX_PATH = 8  # members followed from one value to the next


@dataclass(frozen=True)
class Use:
    """A name that a declaration uses and does not declare itself."""

    name: str
    # ``x`` in ``x.Name`` when the declaration does not bind ``x``: an
    # imported package, or a variable of the declaration's own package.
    qualifier: str | None = None


@dataclass(frozen=True)
class Origin:
    """Where a value comes from: a name outside the declaration, and the
    fields and methods that lead from it to the value."""

    root: Use
    path: tuple[str, ...] = ()


@dataclass(frozen=True)
class MemberUse:
    """``Name`` in ``value.Name`` or ``T{Name: ...}``."""

    name: str
    origins: frozenset[Origin]  # of the value


def result_origins(node) -> frozenset[Origin]:
    """What decides the type of a declaration's value or result."""
    scope = _Scope(node)
    if node.type in {"function_declaration", "method_declaration", "method_elem"}:
        parts = [node.child_by_field_name("result")]
    elif node.type in {"const_spec", "var_spec"}:
        kind = node.child_by_field_name("type")
        parts = [kind or node.child_by_field_name("value")]
    else:
        parts = [node.child_by_field_name("type")]
    return frozenset().union(*(scope.origins(part) for part in parts if part))


def references(node) -> Iterator[Use | MemberUse]:
    """Names used in a declaration, without the ones it declares itself."""
    scope = _Scope(node)
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type == "selector_expression":
            operand = current.child_by_field_name("operand")
            name = _text(current.child_by_field_name("field"))
            if operand.type == "identifier" and not scope.binds(operand):
                yield Use(name, _text(operand))
            else:
                yield MemberUse(name, scope.origins(operand))
            stack.append(operand)
        elif current.type == "qualified_type":
            yield _qualified(current)
        elif current.type in {"identifier", "type_identifier"}:
            literal = _literal_with_field(current)
            if literal is not None:
                yield MemberUse(_text(current), scope.origins(literal))
            elif not scope.binds(current):
                yield Use(_text(current))
        else:
            stack.extend(reversed(current.named_children))


def _qualified(node) -> Use:
    return Use(
        _text(node.child_by_field_name("name")),
        _text(node.child_by_field_name("package")),
    )


@dataclass(frozen=True)
class _Binding:
    start: int
    source: object | None


class _Scope:
    """Local names by lexical block, with the point each becomes visible."""

    def __init__(self, node) -> None:
        self._definitions: set[object] = set()
        self._bound: dict[str, dict[object, _Binding]] = {}
        for current in _descendants(node):
            for name, source in _bindings(current):
                self._definitions.add(name)
                blocks = self._bound.setdefault(_text(name), {})
                for block, binding in _visibility(current, source):
                    # Redeclaring a variable with := in the same block keeps
                    # the original variable and its type.
                    blocks.setdefault(block, binding)

    def _binding(self, identifier) -> _Binding | None:
        blocks = self._bound.get(_text(identifier))
        if not blocks:
            return None
        position = identifier.start_byte
        visible = (
            binding
            for block, binding in blocks.items()
            if binding.start <= position < block.end_byte
        )
        return max(visible, key=lambda binding: binding.start, default=None)

    def binds(self, identifier) -> bool:
        return identifier in self._definitions or self._binding(identifier) is not None

    def origins(self, expression) -> frozenset[Origin]:
        found: set[Origin] = set()
        stack: list[tuple[object, tuple[str, ...]]] = [(expression, ())]
        seen: set[tuple[object, tuple[str, ...]]] = set()
        while stack:
            node, path = stack.pop()
            if node in self._definitions or (node, path) in seen:
                continue
            seen.add((node, path))
            for step in self._sources(node, path):
                if isinstance(step, Origin):
                    found.add(step)
                else:
                    stack.append(step)
        return frozenset(found)

    def _sources(self, node, path: tuple[str, ...]) -> Iterator[Origin | tuple]:
        """Stop at a non-local name or follow a local binding or selector."""
        if node.type in {"identifier", "type_identifier"}:
            binding = self._binding(node)
            if binding is None:
                yield Origin(Use(_text(node)), path)
            elif binding.source is not None:
                yield binding.source, path
        elif node.type == "qualified_type":
            yield Origin(_qualified(node), path)
        elif node.type == "selector_expression":
            yield from self._selector_sources(node, path)
        elif node.type == "struct_type":
            yield from _through_field(node, path)
        else:
            for source in _type_sources(node):
                yield source, path

    def _selector_sources(
        self, node, path: tuple[str, ...]
    ) -> Iterator[Origin | tuple]:
        operand = node.child_by_field_name("operand")
        member = _text(node.child_by_field_name("field"))
        if operand.type == "identifier" and not self.binds(operand):
            yield Origin(Use(member, _text(operand)), path)
        elif len(path) < _MAX_PATH:
            yield operand, (member, *path)


def _through_field(struct, path: tuple[str, ...]) -> Iterator[tuple[object, tuple]]:
    """The type of the field a path starts with, and the rest of the path."""
    for part in struct_fields(struct):
        names = [_text(name) for name in part.children_by_field_name("name")]
        if path and path[0] in names:
            yield part.child_by_field_name("type"), path[1:]
        elif path and not names:  # embedded: it can hold the field
            yield part.child_by_field_name("type"), path


def _type_sources(node) -> list:
    """The parts of an expression or a type that decide its type."""
    if node.type == "call_expression":
        function = node.child_by_field_name("function")
        by_argument = _text(function) in _TYPED_BY_ARGUMENTS
        return [node.child_by_field_name("arguments") if by_argument else function]
    if node.type in {"composite_literal", "type_assertion_expression"}:
        return [node.child_by_field_name("type")]
    if node.type in {"index_expression", "slice_expression"}:
        return [node.child_by_field_name("operand")]
    if node.type in {"func_literal", "function_type", "method_elem"}:
        result = node.child_by_field_name("result")
        return [] if result is None else [result]
    return node.named_children


def _switch_bindings(node, source) -> Iterator[tuple[object, _Binding]]:
    """Only a single-type case narrows the switch guard's alias."""
    for case in node.named_children:
        if case.type not in {"type_case", "default_case"}:
            continue
        kinds = case.children_by_field_name("type")
        kind = kinds[0] if len(kinds) == 1 and _text(kinds[0]) != "nil" else source
        for child in case.children:
            if child.type == ":":
                yield case, _Binding(child.end_byte, kind)
                break


def _visibility(node, source) -> Iterator[tuple[object, _Binding]]:
    if node.type == "type_switch_statement":
        yield from _switch_bindings(node, source)
        return
    if node.type in {"parameter_declaration", "variadic_parameter_declaration"}:
        body = node.parent.parent.child_by_field_name("body")
        if body is not None:
            yield body, _Binding(body.start_byte, source)
        return
    if node.type == "type_parameter_declaration":
        owner = node.parent.parent
        yield owner, _Binding(owner.start_byte, source)
        return
    block = node.parent
    while block is not None and block.type not in _BLOCKS:
        block = block.parent
    if block is not None:
        # A local type may refer to itself. Other initializers see the
        # bindings that preceded the declaration.
        is_type = node.type in {"type_spec", "type_alias"}
        start = node.start_byte if is_type else node.end_byte
        yield block, _Binding(start, source)


def _short_bindings(node) -> Iterator[tuple[object, object]]:
    left = node.child_by_field_name("left")
    if left is not None and any(child.type == ":=" for child in node.children):
        yield from _paired(left.named_children, node.child_by_field_name("right"))


def _bindings(node) -> Iterator[tuple[object, object]]:
    """``(name, what gives it its type)`` for each name a node binds."""
    if node.type in {
        "parameter_declaration",
        "variadic_parameter_declaration",
        "type_parameter_declaration",
        "type_spec",
        "type_alias",
    }:
        for name in node.children_by_field_name("name"):
            yield name, node.child_by_field_name("type")
    elif node.type in {"const_spec", "var_spec"}:
        kind = node.child_by_field_name("type")
        names = node.children_by_field_name("name")
        yield from _paired(names, kind or node.child_by_field_name("value"))
    elif node.type in {"short_var_declaration", "range_clause", "receive_statement"}:
        yield from _short_bindings(node)
    elif node.type == "type_switch_statement":
        alias = node.child_by_field_name("alias")
        for name in alias.named_children if alias is not None else ():
            yield name, node.child_by_field_name("value")


def _paired(names: list, source) -> Iterator[tuple[object, object]]:
    """``a, b := f(), g()`` name by name, ``a, err := f()`` all from ``f``."""
    names = [name for name in names if name.is_named]
    values = source.named_children if source is not None else []
    separate = source is not None and source.type == "expression_list"
    for index, name in enumerate(names):
        if name.type not in {"identifier", "type_identifier"}:
            continue
        yield name, values[index] if separate and len(values) == len(names) else source


def _literal_with_field(identifier):
    """The type of ``T{Name: value}`` when the identifier is a field name in
    it, and not a key of a map or a slice."""
    element = identifier.parent
    pair = element.parent if element is not None else None
    if pair is None or pair.type != "keyed_element":
        return None
    if pair.child_by_field_name("key") != element:
        return None
    literal = pair.parent.parent
    if literal.type == "composite_literal":
        kind = literal.child_by_field_name("type")
        return None if kind.type in _INDEXED_LITERALS else kind
    while literal is not None and literal.type != "composite_literal":
        literal = literal.parent  # ``{Name: value}`` inside ``[]T{...}``
    return literal.child_by_field_name("type") if literal is not None else None
