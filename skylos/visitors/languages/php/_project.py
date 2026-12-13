"""Finds the one function or method that a PHP call runs, across files.

Anything unclear, such as an untyped object, two classes with one name or an
interface with two implementations, has no answer here.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import cached_property

from ._facts import Syntax

_NAMESPACE = re.compile(r"^\s*(?:<\?php\s+)?namespace\s+([\w\\]+)\s*[;{]", re.M)
_CLASS = re.compile(
    r"^[ \t]*(?:(?:abstract|final|readonly)\s+)*(?:class|interface|trait|enum)\s+"
    r"(?P<name>\w+)(?P<header>[^{;]*)\{",
    re.M,
)
_FUNCTION = re.compile(r"^[ \t]*function\s+&?\s*(?P<name>\w+)\s*\(", re.M)
_ANY_FUNCTION = re.compile(r"\bfunction\s+&?\s*(\w+)\s*\(")
_NAME = re.compile(r"\w+")
_CLASSES = frozenset(
    {
        "class_declaration",
        "interface_declaration",
        "trait_declaration",
        "enum_declaration",
    }
)
_CALLABLES = frozenset({"function_definition", "method_declaration"})
_CLOSURES = frozenset({"anonymous_function", "arrow_function"})
_CLASS_NAMES = frozenset({"name", "qualified_name", "relative_name"})
_MAKES_ITS_ARGUMENT = frozenset({"app", "resolve", "make", "get"})
_MAX_PARENTS = 8


@dataclass(frozen=True, eq=False)
class PhpFile:
    """One parsed file. Two files are the same only when they are one object."""

    path: str
    root: object
    syntax: Syntax
    reader: object

    @cached_property
    def namespace(self) -> str | None:
        """The only namespace of the file, or None when there are several."""
        found = [
            self.text(node.child_by_field_name("name"))
            for node in self.root.named_children
            if node.type == "namespace_definition"
            and node.child_by_field_name("name") is not None
        ]
        return (found or [""])[0].casefold() if len(found) < 2 else None

    @cached_property
    def imports(self) -> dict[tuple[str, str], str]:
        found = {}
        for statement in descendants(self.root, {"namespace_use_declaration"}):
            kind = (
                "function"
                if self.text(statement)[4:].startswith("function")
                else "class"
            )
            prefixes = [
                self.text(node) + "\\"
                for node in statement.named_children
                if node.type == "namespace_name"
            ]
            for clause in descendants(statement, {"namespace_use_clause"}):
                names = clause.named_children
                target = (
                    ("".join(prefixes) + self.text(names[0])).lstrip("\\").casefold()
                )
                alias = self.text(names[-1]).rpartition("\\")[2].casefold()
                found[kind, alias] = target
        return found

    @cached_property
    def declarations(self) -> dict[str, list]:
        """Classes and functions by their lower-case short name."""
        found: dict[str, list] = {}
        for node in descendants(self.root, _CLASSES | {"function_definition"}):
            name = self.text(node.child_by_field_name("name")).casefold()
            found.setdefault(name, []).append(node)
        return found

    def text(self, node) -> str:
        return self.syntax.text(node).strip()

    def full_class_name(self, node) -> str:
        """The class that a name in this file stands for, in lower case."""
        name = self.text(node).casefold()
        if name.startswith("\\"):
            return name[1:]
        first, _, rest = name.partition("\\")
        if first == "namespace":
            return f"{self.namespace}\\{rest}".lstrip("\\")
        imported = self.imports.get(("class", first))
        if imported is not None:
            return f"{imported}\\{rest}" if rest else imported
        return f"{self.namespace}\\{name}".lstrip("\\")


@dataclass(frozen=True)
class Place:
    """A function or method with its file."""

    file: PhpFile
    node: object

    @property
    def name(self) -> str:
        return self.file.text(self.node.child_by_field_name("name"))

    @property
    def key(self) -> tuple[str, int]:
        return self.file.path, self.node.start_byte


class ProjectIndex:
    """Where names are declared, read without parsing every file."""

    def __init__(self) -> None:
        self.classes: dict[str, list[str]] = {}
        self.functions: dict[str, list[str]] = {}
        self.called_names: set[str] = set()
        self.children: dict[str, set[str]] = {}

    def add(self, path: str, text: str) -> None:
        self.called_names.update(map(str.casefold, _ANY_FUNCTION.findall(text)))
        spaces = _NAMESPACE.findall(text)
        if len(set(spaces)) > 1:
            return
        prefix = f"{spaces[0]}\\".casefold() if spaces else ""
        for match in _CLASS.finditer(text):
            name = prefix + match.group("name").casefold()
            self.classes.setdefault(name, []).append(path)
            for parent in _NAME.findall(match.group("header").casefold()):
                self.children.setdefault(parent, set()).add(name)
        for match in _FUNCTION.finditer(text):
            name = prefix + match.group("name").casefold()
            self.functions.setdefault(name, []).append(path)


class PhpProject:
    def __init__(self, open_file: Callable[[str], PhpFile | None]) -> None:
        self.index = ProjectIndex()
        self.open_file = open_file
        self.reading: set[tuple[str, int, int]] = set()

    def target(self, file: PhpFile, call) -> Place | None:
        """The function or method that ``call`` runs."""
        if call.type == "function_call_expression":
            return self._function(file, call)
        if call.type == "object_creation_expression":
            created = next(iter(call.named_children), None)
            if created is None or created.type not in _CLASS_NAMES:
                return None
            return self._method(self._class_named(file, created), "__construct")
        name = call.child_by_field_name("name")
        if name is None or name.type != "name":
            return None
        if call.type == "scoped_call_expression":
            owner = self._scope(file, call.child_by_field_name("scope"))
        else:
            owner = self._type_of(file, call.child_by_field_name("object"))
        return self._method(owner, file.text(name).casefold())

    def _function(self, file: PhpFile, call) -> Place | None:
        function = call.child_by_field_name("function")
        if function is None or function.type not in _CLASS_NAMES:
            return None
        resolved = file.syntax.function(call).removeprefix("<local>\\")
        names = [resolved]
        if file.namespace and "\\" not in resolved:
            names.insert(0, f"{file.namespace}\\{resolved}")
        for name in names:
            found = self._declared(
                self.index.functions.get(name, []), name, {"function_definition"}
            )
            if found is not None:
                return found
        return None

    def _declared(self, paths: list[str], name: str, kinds) -> Place | None:
        """The only declaration of ``name`` in the project."""
        found = []
        for path in dict.fromkeys(paths):
            file = self.open_file(path)
            nodes = file.declarations.get(name.rpartition("\\")[2], []) if file else []
            found.extend(Place(file, node) for node in nodes if node.type in kinds)
            if len(found) > 1:
                return None
        return found[0] if found else None

    def _class(self, name: str) -> Place | None:
        return self._declared(self.index.classes.get(name, []), name, _CLASSES)

    def _class_named(self, file: PhpFile, name) -> Place | None:
        if name is None or file.namespace is None:
            return None
        return self._class(file.full_class_name(name))

    def _scope(self, file: PhpFile, scope) -> Place | None:
        name = file.text(scope).casefold() if scope is not None else ""
        if name in {"self", "static"}:
            return _class_around(file, scope)
        if name == "parent":
            return self._parent(_class_around(file, scope))
        return self._class_named(file, scope) if scope.type in _CLASS_NAMES else None

    def _parent(self, owner: Place | None) -> Place | None:
        for clause in owner.node.named_children if owner else ():
            if clause.type == "base_clause":
                return self._class_named(owner.file, clause.named_children[0])
        return None

    def _method(self, owner: Place | None, name: str) -> Place | None:
        for _ in range(_MAX_PARENTS):
            if owner is None:
                return None
            found = self._own_method(owner, name)
            if found is not None:
                if found.node.child_by_field_name("body") is not None:
                    return found
                return self._only_implementation(owner, name)
            owner = self._parent(owner)
        return None

    def _own_method(self, owner: Place, name: str) -> Place | None:
        """The method in the class itself or in a trait it uses."""
        waiting = deque([owner])
        seen = set()
        while waiting:
            place = waiting.popleft()
            if place.key in seen:
                continue
            seen.add(place.key)
            for node in _members(place, "method_declaration"):
                declared = place.file.text(node.child_by_field_name("name"))
                if declared.casefold() == name:
                    return Place(place.file, node)
            waiting.extend(self._traits(place))
        return None

    def _traits(self, owner: Place) -> Iterator[Place]:
        for node in _members(owner, "use_declaration"):
            for item in node.named_children:
                trait = None
                if item.type in _CLASS_NAMES:
                    trait = self._class_named(owner.file, item)
                if trait is not None:
                    yield trait

    def _only_implementation(self, owner: Place, name: str) -> Place | None:
        """The method behind an interface that one class implements."""
        children = self.index.children.get(owner.name.casefold(), set())
        if len(children) != 1:
            return None
        child = self._class(next(iter(children)))
        found = self._own_method(child, name) if child else None
        if found is None or found.node.child_by_field_name("body") is None:
            return None
        return found

    def _type_of(self, file: PhpFile, node) -> Place | None:
        """The class of an object, when the code around it says so."""
        node = file.syntax.unwrap(node)
        spot = (file.path, node.start_byte, node.end_byte) if node else None
        # ``$this->a = $this->b; $this->b = $this->a;`` never names a class.
        if spot is None or spot in self.reading:
            return None
        self.reading.add(spot)
        try:
            return self._read_type(file, node)
        finally:
            self.reading.discard(spot)

    def _read_type(self, file: PhpFile, node) -> Place | None:
        if node.type == "object_creation_expression":
            created = next(iter(node.named_children), None)
            if created is None or created.type not in _CLASS_NAMES:
                return None
            if file.text(created).casefold() in {"self", "static"}:
                return _class_around(file, node)
            return self._class_named(file, created)
        if node.type == "variable_name":
            if file.text(node) == "$this":
                return _class_around(file, node)
            return self._variable_type(file, node)
        if node.type == "member_access_expression":
            owner = node.child_by_field_name("object")
            if file.text(owner) != "$this":
                return None
            return self._property_type(
                _class_around(file, node), file.text(node.child_by_field_name("name"))
            )
        return self._made_by(file, node)

    def _made_by(self, file: PhpFile, node) -> Place | None:
        """``app(Service::class)`` gives a ``Service``."""
        field = "function" if node.type == "function_call_expression" else "name"
        maker = node.child_by_field_name(field)
        if maker is None or file.text(maker).casefold() not in _MAKES_ITS_ARGUMENT:
            return None
        arguments = file.syntax.arguments(node)
        if len(arguments) != 1 or not file.text(arguments[0]).endswith("::class"):
            return None
        return self._class_named(file, arguments[0].named_children[0])

    def _variable_type(self, file: PhpFile, variable) -> Place | None:
        name = file.text(variable)
        around = scope_around(variable)
        typed = _typed_parameter(file, around, name)
        values = list(_assigned(file, around, name))
        if typed is not None:
            return None if values else self._class_named(file, typed)
        types = [self._value_type(file, value) for value in values]
        if not types or types[0] is None:
            return None
        same = all(found is not None and found.key == types[0].key for found in types)
        return types[0] if same else None

    def _value_type(self, file: PhpFile, value) -> Place | None:
        if value is None or value.type == "variable_name":
            return None
        return self._type_of(file, value)

    def _property_type(self, owner: Place | None, name: str) -> Place | None:
        for _ in range(_MAX_PARENTS):
            if owner is None:
                return None
            declared, found = self._own_property(owner, f"${name}")
            if declared:
                return found
            owner = self._parent(owner)
        return None

    def _own_property(self, owner: Place, name: str) -> tuple[bool, Place | None]:
        """Whether the class declares the property, and its class if known."""
        file = owner.file
        declared = _declaration_of(owner, name)
        kind = class_of_type(declared.child_by_field_name("type")) if declared else None
        if kind is not None:
            return True, self._class_named(file, kind)
        constructor = self._own_method(owner, "__construct")
        if constructor is None or constructor.file is not file:
            return declared is not None, None
        promoted = _typed_parameter(file, constructor.node, name, promoted=True)
        if promoted is not None:
            return True, self._class_named(file, promoted)
        values = list(_assigned(file, owner.node, f"$this->{name[1:]}"))
        if len(values) != 1 or values[0] is None:
            return declared is not None, None
        return True, self._type_of(file, values[0])


def _members(owner: Place, kind: str) -> Iterator:
    body = owner.node.child_by_field_name("body")
    for node in body.named_children if body is not None else ():
        if node.type == kind:
            yield node


def _declaration_of(owner: Place, name: str):
    """The statement of a class that declares the property ``name``."""
    for node in _members(owner, "property_declaration"):
        variables = descendants(node, {"variable_name"})
        if name in map(owner.file.text, variables):
            return node
    return None


def descendants(node, kinds) -> Iterator:
    waiting = [node]
    while waiting:
        node = waiting.pop()
        if node.type in kinds:
            yield node
        waiting.extend(reversed(node.named_children))


def scope_around(node):
    """The function, or the file, whose variables ``node`` sees."""
    while node.parent is not None:
        node = node.parent
        if node.type in _CALLABLES | _CLOSURES:
            break
    return node


def class_of_type(node):
    """``Repo`` for the types ``Repo`` and ``?Repo``."""
    if node is not None and node.type == "optional_type":
        node = next(iter(node.named_children), None)
    if node is None or node.type != "named_type":
        return None
    return node.named_children[0]


def _class_around(file: PhpFile, node) -> Place | None:
    while node is not None and node.type not in _CLASSES:
        if node.type == "object_creation_expression" and any(
            child.type == "declaration_list" for child in node.named_children
        ):
            return None
        if node.type == "anonymous_class":
            return None
        node = node.parent
    return Place(file, node) if node is not None else None


def _typed_parameter(file: PhpFile, around, name: str, *, promoted: bool = False):
    parameters = around.child_by_field_name("parameters")
    for item in parameters.named_children if parameters is not None else ():
        if promoted and item.type != "property_promotion_parameter":
            continue
        if file.text(item.child_by_field_name("name")) == name:
            return class_of_type(item.child_by_field_name("type"))
    return None


def _assigned(file: PhpFile, around, name: str) -> Iterator:
    """Each value that ``name`` gets, None for one that cannot be read."""
    for node in descendants(around, {"assignment_expression", "foreach_statement"}):
        if node.type == "foreach_statement":
            if name in {file.text(item) for item in node.named_children[1:2]}:
                yield None
        elif file.text(node.child_by_field_name("left")) == name:
            yield file.syntax.unwrap(node.child_by_field_name("right"))
