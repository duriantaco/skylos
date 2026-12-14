"""Find the imports and private fields of a file that nothing in it names.

Both can only be used in the file that declares them, so one file settles the
question. What code outside Java can still read is left alone: fields that a
serializer, an annotation, native code or a name in a string may select.
"""

from __future__ import annotations

import re

from .annotations import BEAN_ANNOTATIONS, FIELDLESS_ANNOTATIONS
from .bindings import JavaBindings, java_bindings
from .initial_values import has_no_effect
from .members import (
    CLASSES,
    annotation_name,
    annotations,
    enclosing_type,
    has_native_method,
    methods_of,
    modifiers,
)

_WORD = re.compile(r"\w+")
# ``{@link List}`` and ``@throws IOException`` resolve through the imports, and
# so does ``[List]`` in a Markdown comment. ``{@code List}`` is only text.
_DOC_REFERENCE = re.compile(
    r"\{@(?!code\b|literal\b)\w+([^}]*)|@(?:see|throws|exception)\b(.*)"
)
_MARKDOWN_REFERENCE = re.compile(r"\[([^\]]*)\]")
_SERIALIZATION_FIELDS = frozenset({"serialPersistentFields", "serialVersionUID"})


class UnusedNames:
    def __init__(self, root_node, source: bytes, captures: dict[str, list]) -> None:
        self._root = root_node
        self._source = source
        self._captures = captures
        self._bindings: JavaBindings | None = None
        self._words_in_strings: set[str] | None = None
        # Where the unused names start.
        self.offsets: set[int] = set()

    def find(self, imports, fields) -> None:
        """Note which of these name nodes are unused."""
        unused = self._unused_imports(imports)
        unused += [node for node in fields if self._is_unused_field(node)]
        self.offsets = {node.start_byte for node in unused}

    def _text(self, node) -> str:
        return self._source[node.start_byte : node.end_byte].decode("utf-8", "replace")

    def _unused_imports(self, names) -> list:
        # ``import java.util.*`` does not tell which names it supplies.
        single = [node for node in names if not _is_on_demand(node)]
        if not single or self._root.has_error:
            return []
        unused = self._without(single, self._names_in_code())
        return self._without(unused, self._documented_names()) if unused else []

    def _without(self, nodes: list, names: set[str]) -> list:
        return [node for node in nodes if self._text(node) not in names]

    def _names_in_code(self) -> set[str]:
        return {
            self._text(node)
            for kind in ("ident_ref", "type_ref")
            for node in self._captures.get(kind, [])
            if not _is_in_import(node)
        }

    def _documented_names(self) -> set[str]:
        names = set()
        for node in self._captures.get("comment", []):
            text = self._text(node)
            if not text.startswith(("/**", "///")):
                continue
            for match in _DOC_REFERENCE.finditer(text):
                names.update(_WORD.findall(match.group(1) or match.group(2) or ""))
            if text.startswith("///"):
                for match in _MARKDOWN_REFERENCE.finditer(text):
                    names.update(_WORD.findall(match.group(1)))
        return names

    def _is_unused_field(self, name_node) -> bool:
        declaration = name_node.parent.parent
        owner = enclosing_type(declaration)
        name = self._text(name_node)
        marked = modifiers(declaration)
        if (
            "private" not in marked
            or annotations(declaration)
            or name in _SERIALIZATION_FIELDS
            or owner.type not in CLASSES
            or self._may_be_read_unseen(owner, is_static="static" in marked)
        ):
            return False
        value = name_node.parent.child_by_field_name("value")
        return (
            has_no_effect(value, self._text)
            and not self._is_named(name_node)
            and name not in self._names_in_strings()
        )

    def _is_named(self, name_node) -> bool:
        if self._bindings is None:
            self._bindings = java_bindings(self._root, self._source)
        binding = self._bindings.binding(name_node)
        return binding is None or any(
            mention.name_node.start_byte != name_node.start_byte
            for mention in self._bindings.mentions(binding)
        )

    def _names_in_strings(self) -> set[str]:
        """``newUpdater(Node.class, "next")`` reads a field by its name."""
        if self._words_in_strings is None:
            self._words_in_strings = {
                word
                for node in self._captures.get("string", [])
                for word in _WORD.findall(self._text(node))
            }
        return self._words_in_strings

    def _may_be_read_unseen(self, owner, *, is_static: bool) -> bool:
        if self._keeps_unused(owner) or has_native_method(owner):
            return True
        if is_static:
            return False
        names = {annotation_name(node, self._text) for node in annotations(owner)}
        if not names <= FIELDLESS_ANNOTATIONS:
            return True
        # Any other object can be data that a serializer reads field by field.
        return not names & BEAN_ANNOTATIONS and not self._has_main(owner)

    def _keeps_unused(self, owner) -> bool:
        """``@SuppressWarnings("unused")`` on the class or on one around it."""
        while owner is not None:
            for annotation in annotations(owner):
                text = self._text(annotation)
                if "SuppressWarnings" in text and re.search(r'"(?:unused|all)"', text):
                    return True
            owner = owner.parent
        return False

    def _has_main(self, owner) -> bool:
        return any(
            self._text(method.child_by_field_name("name")) == "main"
            and "static" in modifiers(method)
            for method in methods_of(owner)
        )


def _is_on_demand(name_node) -> bool:
    declaration = name_node.parent.parent
    return any(child.type == "asterisk" for child in declaration.children)


def _is_in_import(node) -> bool:
    parent = node.parent
    while parent is not None and parent.type == "scoped_identifier":
        parent = parent.parent
    return parent is not None and parent.type == "import_declaration"
