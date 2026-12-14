"""Which method each Java call can run, as far as one file shows.

The file knows the receiver's declared type, the enclosing classes and the
number of arguments. ``skylos.deadcode.java_methods`` finishes the lookup once
every class of the project is known.
"""

from __future__ import annotations

from collections import defaultdict
from typing import NamedTuple

from skylos.deadcode.java_methods import (
    UNSURE,
    call_on_anything,
    call_on_type,
    call_without_receiver,
    class_fact,
    super_call,
)

from .tree_nodes import tree_nodes

CLASS_DECLARATIONS = frozenset(
    {
        "class_declaration",
        "interface_declaration",
        "enum_declaration",
        "record_declaration",
        "annotation_type_declaration",
    }
)
_DECLARING = CLASS_DECLARATIONS | {
    "import_declaration",
    "method_declaration",
    "type_parameter",
}
_PARAMETER_SCOPES = frozenset(
    {"method_declaration", "constructor_declaration", "lambda_expression"}
)
# ``new Shape() { ... }`` declares fields without a class declaration around them.
_FIELD_SCOPES = CLASS_DECLARATIONS | {"class_body"}
_SCOPES = _FIELD_SCOPES | _PARAMETER_SCOPES
# What ends the visibility of a local variable declared inside it.
_BLOCKS = frozenset(
    {
        "block",
        "catch_clause",
        "constructor_body",
        "enhanced_for_statement",
        "for_statement",
        "switch_block",
        "switch_rule",
        "try_with_resources_statement",
    }
)
_TYPED_DECLARATIONS = frozenset(
    {
        "local_variable_declaration",
        "field_declaration",
        "formal_parameter",
        "spread_parameter",
        "enhanced_for_statement",
        "resource",
        "instanceof_expression",
        "record_pattern_component",
        "type_pattern",
    }
)
_UNTYPED_DECLARATIONS = frozenset({"inferred_parameters", "catch_formal_parameter"})


class _Variable(NamedTuple):
    type_name: str | None
    start: int
    end: int


def parameter_count(method_node) -> tuple[int, bool]:
    """Required parameters of a method, and whether it takes more of the last."""
    parameters = method_node.child_by_field_name("parameters")
    if parameters is not None and parameters.has_error:
        # The grammar does not know ``String @Nullable ... names``.
        return 0, True
    kinds = [child.type for child in parameters.children] if parameters else []
    return kinds.count("formal_parameter"), "spread_parameter" in kinds


def _has_body(node) -> bool:
    return any(child.type == "class_body" for child in node.children)


def anonymous_base(method_node, source: bytes) -> str | None:
    """``Shape`` when the method belongs to ``new Shape() { ... }``."""
    body = method_node.parent
    created = body.parent if body is not None else None
    if created is None or created.type != "object_creation_expression":
        return None
    return _type_name(created.child_by_field_name("type"), source)


def _type_name(node, source: bytes) -> str | None:
    """``Cell`` for ``Cell``, ``Cell<T>`` and ``app.Cell``; not for arrays."""
    if node is None:
        return None
    if node.type == "generic_type":
        node = node.children[0]
    if node.type == "scoped_type_identifier":
        node = node.children[-1]
    if node.type != "type_identifier":
        return None
    name = source[node.start_byte : node.end_byte].decode("utf-8", "replace")
    return None if name == "var" else name


def _visible_variable(type_name: str | None, node, scope) -> _Variable:
    """The variable ``node`` declares, visible until the block around it ends.

    ``if (!(o instanceof Cell c)) return;`` declares ``c`` for the rest of the
    method, while ``else`` can still mean a field ``c``: its type is not clear.
    """
    block = node
    while block != scope and block.type not in _BLOCKS:
        if block.type == "instanceof_expression":
            return _Variable(None, scope.start_byte, scope.end_byte)
        block = block.parent
    start = scope.start_byte if block == scope else node.start_byte
    # A resource of ``try`` ends with its block, before ``catch`` and ``finally``.
    body = block.child_by_field_name("body") or block
    # In ``for (Item item : item.entries())`` the iterable still reads the field.
    if node.type == "enhanced_for_statement":
        start = body.start_byte
    return _Variable(type_name, start, body.end_byte)


class JavaCalls:
    """Call references of one parsed file."""

    def __init__(self, root, source: bytes) -> None:
        self._source = source
        self._declared: dict[int, dict[str, list[_Variable]]] = {}
        # ``Item`` in ``<Item extends Shape>`` can stand for any class.
        self._type_parameters: set[str] = set()
        self._imports: dict[str, str] = {}
        self._package = next(
            (
                self._text(name)
                for child in root.children
                if child.type == "package_declaration"
                for name in child.named_children
                if name.type in {"identifier", "scoped_identifier"}
            ),
            "",
        )
        self.references: list[str] = []
        # Offsets of names that name a method and never a variable.
        self.method_names: set[int] = set()
        calls = []
        for node in reversed(tree_nodes(root).all):
            kind = node.type
            if kind in {"method_invocation", "method_reference"}:
                calls.append(node)
            elif kind in _DECLARING:
                self._declares(node)
        for node in calls:
            if node.type == "method_invocation":
                self._invocation(node)
            else:
                self._method_reference(node)

    def _text(self, node) -> str:
        return self._source[node.start_byte : node.end_byte].decode("utf-8", "replace")

    def _declares(self, node) -> None:
        if node.type in CLASS_DECLARATIONS:
            self._class(node)
        elif node.type == "type_parameter":
            self._type_parameters.update(
                self._text(child)
                for child in node.children
                if child.type == "type_identifier"
            )
        elif node.type == "import_declaration":
            # ``import static`` and ``import app.*`` do not settle what a type is.
            if [child.type for child in node.children[1:-1]] == ["scoped_identifier"]:
                imported = self._text(node.children[1])
                self._imports[imported.rpartition(".")[2]] = imported
        elif node.type == "method_declaration":
            name = node.child_by_field_name("name")
            if name is not None:
                self.method_names.add(name.start_byte)

    def _class(self, node) -> None:
        name = node.child_by_field_name("name")
        if name is None:
            return
        bases = []
        for child in node.children:
            if child.type in {"superclass", "super_interfaces", "extends_interfaces"}:
                bases.extend(self._types_in(child))
        self.references.append(class_fact(self._text(name), self._package, bases))

    def _types_in(self, node) -> list[str]:
        if node.type == "type_identifier":
            return [self._text(node)]
        if node.type in {"generic_type", "scoped_type_identifier"}:
            name = _type_name(node, self._source)
            return [name] if name else []
        return [name for child in node.children for name in self._types_in(child)]

    def _enclosing_classes(self, node) -> list[str]:
        """Names of the classes around ``node``, the nearest one first.

        ``new Shape() { ... }`` adds ``Shape``: its body inherits from it.
        """
        found = []
        parent = node.parent
        while parent is not None:
            name = None
            if parent.type in CLASS_DECLARATIONS:
                name = parent.child_by_field_name("name")
            elif parent.type == "object_creation_expression" and _has_body(parent):
                name = parent.child_by_field_name("type")
            if name is not None:
                found.append(_type_name(name, self._source) or self._text(name))
            parent = parent.parent
        return found

    @staticmethod
    def _is_in_unnamed_class(node) -> bool:
        while node is not None and node.type not in CLASS_DECLARATIONS:
            if node.type == "class_body":
                return node.parent.type not in CLASS_DECLARATIONS
            node = node.parent
        return False

    def _enclosing_method(self, node, name: str) -> tuple[int, int]:
        """Line and parameter count of the method around ``node`` if it is ``name``."""
        parent = node.parent
        while parent is not None and parent.type not in CLASS_DECLARATIONS:
            if parent.type == "method_declaration":
                declared = parent.child_by_field_name("name")
                if declared is not None and self._text(declared) == name:
                    return declared.start_point[0] + 1, parameter_count(parent)[0]
                break
            parent = parent.parent
        return 0, 0

    def _invocation(self, node) -> None:
        name_node = node.child_by_field_name("name")
        if name_node is None:
            return
        self.method_names.add(name_node.start_byte)
        arguments = node.child_by_field_name("arguments")
        count = (
            sum(not child.type.endswith("comment") for child in arguments.named_children)
            if arguments is not None
            else None
        )
        self._call(node.child_by_field_name("object"), name_node, count)

    def _method_reference(self, node) -> None:
        name_node = node.children[-1]
        if name_node.type != "identifier":
            return
        self.method_names.add(name_node.start_byte)
        self._call(node.children[0], name_node, None)

    def _call(self, receiver, name_node, count: int | None) -> None:
        name = self._text(name_node)
        if receiver is None or receiver.type == "this":
            self.references.append(
                call_without_receiver(
                    self._enclosing_classes(name_node),
                    name,
                    count,
                    self._enclosing_method(name_node, name),
                )
            )
            return
        if receiver.type == "super" or self._text(receiver).endswith(".super"):
            classes = self._enclosing_classes(name_node)
            if receiver.type == "super":
                classes = classes[:1]
            if self._is_in_unnamed_class(name_node):
                # In ``new Shape() { ... }`` the class above is ``Shape`` itself.
                classes = ["", *classes]
            self.references.append(super_call(classes, name, count))
            return
        type_name = self._receiver_type(receiver)
        self.references.append(
            call_on_type(type_name, name, count)
            if type_name
            else call_on_anything(name, count)
        )

    def _receiver_type(self, node) -> str | None:
        while node.type == "parenthesized_expression" and node.named_children:
            node = node.named_children[0]
        if node.type == "object_creation_expression" and _has_body(node):
            return None
        if node.type in {"object_creation_expression", "cast_expression"}:
            type_node = node.child_by_field_name("type")
            return self._type_name(type_node) if type_node is not None else None
        if node.type in {"type_identifier", "generic_type", "scoped_type_identifier"}:
            return self._type_name(node)
        if node.type == "identifier":
            name = self._text(node)
            found, declared = self._declaration(node, name)
            if found:
                return declared
            return name + UNSURE if name[:1].isupper() else None
        if node.type == "field_access":
            receiver = node.child_by_field_name("object")
            field = node.child_by_field_name("field")
            if receiver is None or field is None:
                return None
            name = self._text(field)
            if receiver.type == "this":
                return self._declaration(node, name, fields_only=True)[1]
            return name + UNSURE if name[:1].isupper() else None
        return None

    def _declaration(
        self, node, name: str, *, fields_only: bool = False
    ) -> tuple[bool, str | None]:
        """Whether ``name`` is a variable here, and the type it was declared with.

        The type is ``None`` when it is not clear.
        """
        scopes = self._class_around(node) if fields_only else self._scopes_around(node)
        for scope in scopes:
            types = {
                variable.type_name
                for variable in self._declarations_in(scope).get(name, ())
                if variable.start <= node.start_byte < variable.end
            }
            if types:
                return True, types.pop() if len(types) == 1 else None
        return False, None

    @staticmethod
    def _scopes_around(node):
        scope = node.parent
        while scope is not None:
            if scope.type in _SCOPES:
                yield scope
            scope = scope.parent

    def _class_around(self, node):
        """The class whose fields ``this.name`` reads: never one further out."""
        for scope in self._scopes_around(node):
            if scope.type in _FIELD_SCOPES:
                yield scope
                if scope.parent is None or scope.parent.type not in CLASS_DECLARATIONS:
                    return

    def _declarations_in(self, scope) -> dict[str, list[_Variable]]:
        """The variables of one scope by name, and where each can be seen."""
        declared = self._declared.get(scope.id)
        if declared is not None:
            return declared
        declared = defaultdict(list)
        parameters = scope.child_by_field_name("parameters")
        if parameters is not None and parameters.type == "identifier":
            declared[self._text(parameters)].append(
                _visible_variable(None, parameters, scope)
            )
        pending = list(scope.children)
        while pending:
            node = pending.pop()
            if node.type in _SCOPES:
                continue
            if node.type in _TYPED_DECLARATIONS:
                type_name = self._type_name(self._declared_type(node))
                variable = _visible_variable(type_name, node, scope)
                for name in self._declared_names(node):
                    declared[name].append(variable)
            elif node.type in _UNTYPED_DECLARATIONS:
                variable = _visible_variable(None, node, scope)
                for child in node.named_children:
                    if child.type == "identifier":
                        declared[self._text(child)].append(variable)
            pending.extend(node.children)
        self._declared[scope.id] = declared
        return declared

    @staticmethod
    def _declared_type(node):
        typed = node.child_by_field_name("type") or node.child_by_field_name("right")
        if typed is not None:
            return typed
        return next(
            (
                child
                for child in node.named_children
                if child.type.endswith("type") or child.type == "type_identifier"
            ),
            None,
        )

    def _declared_names(self, node) -> list[str]:
        name = node.child_by_field_name("name")
        if name is not None and name.type == "identifier":
            # ``Cell cells[]`` is an array, and so is ``Cell... cells``.
            return [self._text(name)]
        names = []
        for child in node.children:
            if child.type == "variable_declarator":
                declarator = child.child_by_field_name("name")
                if declarator is not None:
                    names.append(self._text(declarator))
            elif child.type == "identifier" and node.type in {
                "type_pattern",
                "record_pattern_component",
            }:
                names.append(self._text(child))
        return names

    def _type_name(self, node) -> str | None:
        """``java.util.List`` for ``List`` when an import tells the package.

        ``?.Builder`` for ``Money.Builder`` when nothing tells what ``Money`` is.
        """
        name = _type_name(node, self._source)
        if name is None or name in self._type_parameters:
            return None
        if node.type == "generic_type":
            node = node.children[0]
        first, *rest = self._text(node).split(".")
        parts = [*self._imports.get(first, first).split("."), *rest]
        is_nested = len(parts) > 1 and parts[0][:1].isupper()
        if is_nested or not all(map(str.isidentifier, parts)):
            return f"{UNSURE}.{name}"
        return ".".join(parts)
