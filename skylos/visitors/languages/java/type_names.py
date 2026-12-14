"""Resolve Java type names without guessing from the simple name.

A project may declare its own ``Set`` or ``Integer``. A name counts as the JDK
(or Guava) class only when Java's lookup order can reach nothing else: the file,
its imports and its package must not declare the name.
"""

from __future__ import annotations

from pathlib import Path

from . import models
from .accessor_types import accessor_type, declares_name

_NOT_FOUND = (None, b"")


class JavaTypeNames:
    def __init__(self, analyzer, bindings) -> None:
        self._analyzer = analyzer
        self._bindings = bindings
        self._known: dict[str, bool] = {}
        self._enums: dict[tuple[str, bool], tuple] = {}

    def known_type(self, raw: str) -> str | None:
        """The simple name of ``raw`` if it is one of the modeled library
        classes (``models.KNOWN_TYPE_PACKAGES``)."""
        raw = raw.split("<", 1)[0].strip()
        package, _, simple = raw.rpartition(".")
        home = models.KNOWN_TYPE_PACKAGES.get(simple)
        if home is None:
            return None
        if package:
            return simple if package == home else None
        if simple not in self._known:
            self._known[simple] = self._can_only_mean(simple, home)
        return simple if self._known[simple] else None

    def is_scalar(self, raw: str) -> bool:
        """Numbers, booleans, UUIDs and dates."""
        return (
            raw in models.PRIMITIVE_SCALARS
            or self.known_type(raw) in models.JDK_SCALAR_PACKAGES
        )

    def has_scalar_accessor(self, raw: str, name: str, *, search_project: bool) -> bool:
        """Whether ``name()`` of the project type ``raw`` returns a scalar."""
        raw = raw.split("<", 1)[0].strip()
        declaration, source = self._declaration(raw, search_project)
        if declaration is None:
            return False
        result = accessor_type(declaration, source, name)
        if source is self._analyzer.source:
            return self.is_scalar(result)
        if models.JDK_SCALAR_PACKAGES.get(result) != "java.lang":
            return result in models.PRIMITIVE_SCALARS
        return not (
            declares_name(declaration, source, result)
            or self._analyzer.source_helpers.has_neighbour(raw, result)
        )

    def is_enum(self, raw: str, *, search_project: bool) -> bool:
        return self._enum(raw, search_project)[0] is not None

    def is_plain_enum(self, raw: str, *, search_project: bool) -> bool:
        """An enum whose constants read as their names."""
        declaration, source = self._enum(raw, search_project)
        return declaration is not None and not _has_to_string(declaration, source)

    def is_enum_constant(self, access, *, search_project: bool) -> bool:
        """``Kind.A``, where ``A`` reads as its name."""
        owner = self.named_type(access.child_by_field_name("object"))
        if not owner or not self.is_plain_enum(owner, search_project=search_project):
            return False
        declaration, source = self._enum(owner, search_project)
        name = self._analyzer._text(access.child_by_field_name("field"))
        return any(
            child.type == "enum_constant"
            and _field_text(child, "name", source) == name.encode("utf-8")
            for child in declaration.child_by_field_name("body").named_children
        )

    def named_type(self, node) -> str:
        """The text of ``node`` if it names a type rather than a variable."""
        if node is None or node.type not in {"identifier", "field_access"}:
            return ""
        if node.type == "identifier" and self._bindings.binding(node) is not None:
            return ""
        return self._analyzer._text(node)

    def static_owner(self, call) -> str | None:
        """The modeled library class whose static method ``call`` invokes."""
        return self.known_type(self.named_type(call.child_by_field_name("object")))

    def _can_only_mean(self, simple: str, home: str) -> bool:
        if (
            simple in self._analyzer._file_type_names()
            or simple in self._bindings.type_parameters
        ):
            return False
        exact, wildcard, static = self._analyzer._file_imports()
        imported = {name for name in exact | static if name.endswith(f".{simple}")}
        if imported:
            return imported == {f"{home}.{simple}"}
        if home != "java.lang" and home not in wildcard:
            return False
        sibling = Path(self._analyzer.file_path).with_name(f"{simple}.java")
        return not sibling.is_file()

    def _enum(self, raw: str, search_project: bool) -> tuple:
        key = (raw, search_project)
        if key not in self._enums:
            found = self._declaration(raw, search_project)
            is_enum = found[0] is not None and found[0].type == "enum_declaration"
            self._enums[key] = found if is_enum else _NOT_FOUND
        return self._enums[key]

    def _declaration(self, raw: str, search_project: bool) -> tuple:
        analyzer = self._analyzer
        outer, _, simple = raw.rpartition(".")
        if simple in analyzer._file_type_names():
            if outer and self._bindings.type_declaration(outer) is None:
                return _NOT_FOUND
            return self._bindings.type_declaration(simple), analyzer.source
        if not search_project or not simple[:1].isupper():
            return _NOT_FOUND
        if analyzer.source_helpers is None:
            return _NOT_FOUND
        return analyzer.source_helpers.type_declaration(raw)


def _has_to_string(declaration, source: bytes) -> bool:
    stack = [declaration]
    while stack:
        node = stack.pop()
        if (
            node.type == "method_declaration"
            and _field_text(node, "name", source) == b"toString"
        ):
            return True
        stack.extend(node.named_children)
    return False


def _field_text(node, field: str, source: bytes) -> bytes:
    child = node.child_by_field_name(field)
    return b"" if child is None else source[child.start_byte : child.end_byte]
