"""Static Go package and declaration indexes for either side of a change."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field

from skylos.done.feature_removal import _is_test_path
from skylos.done.go_inventory import is_skipped_path
from skylos.done.go_stdlib_fields import FIELDLESS_STRUCTS
from skylos.done.go_syntax import (
    _descendants,
    _parse,
    _string_value,
    _text,
)

_MODULE_LINE = re.compile(r'^\s*module\s+"?([^\s"]+)"?', re.MULTILINE)

# (directory of the package, declared name)
Name = tuple[str, str]
# A named type: (directory, test package that declares it or None, name)
GoType = tuple[str, str | None, str]

_SPEC_NODES = frozenset({"const_spec", "var_spec", "type_spec", "type_alias"})


@dataclass(frozen=True, eq=False)
class Declaration:
    name: str
    node: object
    file: GoFile
    owner: str | None = None  # the type of a method, field or interface method


@dataclass(eq=False)
class GoFile:
    directory: str
    package: str
    text: str
    clean: bool
    imports: list[tuple[str | None, str]] = field(default_factory=list)
    declarations: list[Declaration] = field(default_factory=list)


def read_go_file(path: str, source: str) -> GoFile:
    root = _parse(source)
    file = GoFile(posixpath.dirname(path), "", source, clean=False)
    if root is None:
        return file
    file.clean = not root.has_error
    for node in root.named_children:
        if node.type == "package_clause" and node.named_children:
            file.package = _text(node.named_children[0])
        elif node.type == "import_declaration":
            file.imports += _imports(node)
        elif node.type == "function_declaration":
            name = _text(node.child_by_field_name("name"))
            file.declarations.append(Declaration(name, node, file))
        elif node.type == "method_declaration":
            name = _text(node.child_by_field_name("name"))
            owner = _receiver_type(node)
            file.declarations.append(Declaration(name, node, file, owner))
        elif node.type in {
            "const_declaration",
            "var_declaration",
            "type_declaration",
        }:
            file.declarations += _specs(node, file)
    return file


def _imports(node) -> list[tuple[str | None, str]]:
    found = []
    for spec in _descendants(node):
        if spec.type != "import_spec":
            continue
        alias = spec.child_by_field_name("name")
        path = _string_value(spec.child_by_field_name("path"))
        found.append((_text(alias) if alias is not None else None, path))
    return found


def _receiver_type(method) -> str:
    receiver = method.child_by_field_name("receiver")
    return next(
        (
            _text(node)
            for node in _descendants(receiver)
            if node.type == "type_identifier"
        ),
        "",
    )


def _specs(declaration, file: GoFile) -> Iterator[Declaration]:
    stack = list(declaration.named_children)
    while stack:
        spec = stack.pop()
        if spec.type not in _SPEC_NODES:
            stack.extend(spec.named_children)
            continue
        for name in spec.children_by_field_name("name"):
            if name.type not in {"identifier", "type_identifier"}:
                continue
            yield Declaration(_text(name), spec, file)
            if spec.type == "type_spec":
                yield from _type_members(_text(name), spec, file)


def _type_members(owner: str, spec, file: GoFile) -> Iterator[Declaration]:
    """Fields of a struct and methods of an interface."""
    body = spec.child_by_field_name("type")
    if body is None or body.type not in {"struct_type", "interface_type"}:
        return
    is_struct = body.type == "struct_type"
    parts = struct_fields(body) if is_struct else body.named_children
    for part in parts:
        for name in part.children_by_field_name("name"):
            if name.type == "field_identifier":
                yield Declaration(_text(name), part, file, owner)


def _embedded_parts(spec) -> list:
    body = spec.child_by_field_name("type")
    if body is None:
        return []
    if body.type == "struct_type":
        fields = struct_fields(body)
        return [part for part in fields if part.child_by_field_name("name") is None]
    if body.type == "interface_type":
        return [part for part in body.named_children if part.type == "type_elem"]
    return [body]


def embedded_types(spec) -> Iterator[object]:
    """Type names whose members a type takes over."""
    for part in _embedded_parts(spec):
        name = next(
            (
                node
                for node in _descendants(part)
                if node.type in {"qualified_type", "type_identifier"}
            ),
            None,
        )
        if name is not None:
            yield name


def struct_fields(struct) -> list:
    return [
        part
        for group in struct.named_children
        for part in group.named_children
        if part.type == "field_declaration"
    ]


def is_go_source_file(path: str | None) -> bool:
    """Code of the project: not a test, test support or vendored code."""
    return (
        bool(path)
        and path.endswith(".go")
        and not _is_test_path(path)
        and not is_skipped_path(path)
    )


class GoPackages:
    """The Go files of the repository at the base or at head."""

    def __init__(self, read: Callable[[str], str | None], paths: Iterable[str]) -> None:
        self._read = read
        self._code: dict[str, list[str]] = {}
        self._tests: dict[str, list[str]] = {}
        self._files: dict[str, GoFile | None] = {}
        self._names: dict[str, dict[tuple[str, bool], list[Declaration]]] = {}
        self._modules: list[tuple[str, str]] | None = None
        self._module_files = []
        for path in paths:
            directory = posixpath.dirname(path)
            if posixpath.basename(path) == "go.mod":
                self._module_files.append(path)
            elif is_go_source_file(path):
                self._code.setdefault(directory, []).append(path)
            elif path.endswith("_test.go"):
                self._tests.setdefault(directory, []).append(path)

    def file(self, path: str) -> GoFile | None:
        if path not in self._files:
            source = self._read(path)
            self._files[path] = None if source is None else read_go_file(path, source)
        return self._files[path]

    def code(self, directory: str) -> list[GoFile | None]:
        return [self.file(path) for path in self._code.get(directory, ())]

    def package(self, directory: str) -> str | None:
        return next((file.package for file in self.code(directory) if file), None)

    def declared(self, name: Name) -> list[Declaration]:
        return self._index(name[0]).get((name[1], False), [])

    def members(self, owner: Name) -> list[Declaration]:
        return self._index(owner[0]).get((owner[1], True), [])

    def embeddings(self, owner: Name) -> Iterator[tuple[GoFile, object]]:
        for item in self.declared(owner):
            for node in embedded_types(item.node):
                yield item.file, node

    def _index(self, directory: str) -> dict[tuple[str, bool], list[Declaration]]:
        """Declarations of a package by name, and members by their type."""
        if directory not in self._names:
            index: dict[tuple[str, bool], list[Declaration]] = {}
            for file in self.code(directory):
                for item in file.declarations if file else ():
                    key = (item.owner or item.name, item.owner is not None)
                    index.setdefault(key, []).append(item)
            self._names[directory] = index
        return self._names[directory]

    def may_hold(self, directory: str, name: str) -> bool:
        """A file of the package cannot be read, or mentions the name and
        does not parse: what it declares is unknown."""
        return any(
            file is None
            or (not file.clean and re.search(rf"\b{re.escape(name)}\b", file.text))
            for file in self.code(directory)
        )

    def test_helpers(
        self, directory: str, package: str, name: str
    ) -> list[Declaration]:
        """What the package's test files declare under ``name``, with the
        methods of a type."""
        return [
            item
            for path in self._tests.get(directory, ())
            if (file := self.file(path)) is not None and file.package == package
            for item in file.declarations
            if name == (item.owner or item.name)
        ]

    def modules(self) -> list[tuple[str, str]]:
        """Nested modules take priority over shorter import prefixes."""
        if self._modules is None:
            self._modules = []
            for path in self._module_files:
                match = _MODULE_LINE.search(self._read(path) or "")
                if match:
                    self._modules.append((match.group(1), posixpath.dirname(path)))
            self._modules.sort(key=lambda module: -len(module[0]))
        return self._modules

    def local_package(self, import_path: str) -> str | None:
        """The directory of an imported package of this repository."""
        for module, root in self.modules():
            if import_path == module or import_path.startswith(module + "/"):
                rest = import_path[len(module) + 1 :]
                directory = posixpath.join(root, rest) if rest else root
                return directory if directory in self._code else None
        return None

    def type_parts(self, owner: GoType) -> tuple[list[Declaration], list[Declaration]]:
        """Type definitions and their members, kept separate for test packages."""
        directory, package, name = owner
        if package is None:
            return self.declared((directory, name)), self.members((directory, name))
        items = self.test_helpers(directory, package, name)
        return (
            [item for item in items if item.owner is None],
            [item for item in items if item.owner is not None],
        )

    def may_inherit(self, owner: Name, *, field: bool) -> bool:
        """An imported type may supply a promoted field or method at head."""
        pending = [owner]
        seen = set()
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            for file, node in self.embeddings(current):
                if node.type == "type_identifier":
                    pending.append((current[0], _text(node)))
                elif not field or not _fieldless(file, node):
                    return True
        return False


def _fieldless(file: GoFile, node) -> bool:
    """Resolve the import before relying on the standard library's API."""
    qualifier = _text(node.child_by_field_name("package"))
    name = _text(node.child_by_field_name("name"))
    for alias, path in file.imports:
        if qualifier == (alias or posixpath.basename(path)):
            return name in FIELDLESS_STRUCTS.get(path, ())
    return False
