"""The names a JS bundler config binds: constants, helpers and path functions."""

from __future__ import annotations

import os

_PATH_MODULES = frozenset({"path", "node:path", "pathe", "upath"})


def string_value(source: bytes, node) -> str | None:
    if node is None or node.type != "string":
        return None
    text = source[node.start_byte : node.end_byte].decode("utf-8", "replace")
    if len(text) < 2 or "\\" in text:
        return None
    return text[1:-1]


def key_name(source: bytes, node) -> str | None:
    if node is None:
        return None
    if node.type in {"property_identifier", "identifier"}:
        return source[node.start_byte : node.end_byte].decode("utf-8", "replace")
    return string_value(source, node)


def call_arguments(node) -> list:
    arguments = node.child_by_field_name("arguments")
    if arguments is None:
        return []
    return [child for child in arguments.named_children if child.type != "comment"]


class ConfigNames:
    def __init__(self, path: str, source: bytes, root) -> None:
        self.directory = os.path.dirname(path)
        self.path = path
        self.source = source
        self.path_objects: set[str] = set()
        self.path_functions: dict[str, str] = {}
        self.values: dict[str, object] = {}
        self.reassigned: set[str] = set()
        self._collect(root)

    def text(self, node) -> str:
        return self.source[node.start_byte : node.end_byte].decode("utf-8", "replace")

    def _bind(self, name: str, value) -> None:
        if name in self.values:
            self.reassigned.add(name)
        self.values[name] = value

    def value_of(self, name: str):
        """What the only assignment of ``name`` stores, or ``None``."""
        return None if name in self.reassigned else self.values.get(name)

    def _collect(self, root) -> None:
        pending = [root]
        while pending:
            node = pending.pop()
            if node.type == "import_statement":
                self._collect_import(node)
                continue
            if node.type == "variable_declarator":
                self._collect_declarator(node)
            elif node.type == "function_declaration":
                name = node.child_by_field_name("name")
                if name is not None:
                    self._bind(self.text(name), node)
            elif node.type in {
                "assignment_expression",
                "augmented_assignment_expression",
            }:
                left = node.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    self.reassigned.add(self.text(left))
            pending.extend(node.named_children)

    def _collect_import(self, node) -> None:
        from skylos.core.js_ast import iter_import_clause_bindings

        module = string_value(self.source, node.child_by_field_name("source"))
        clause = next(
            (child for child in node.named_children if child.type == "import_clause"),
            None,
        )
        if clause is None or module not in _PATH_MODULES:
            return
        for binding in iter_import_clause_bindings(self.source, clause):
            if binding.kind in {"default", "namespace"}:
                self.path_objects.add(binding.local)
            else:
                self.path_functions[binding.local] = binding.imported

    def _collect_declarator(self, node) -> None:
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if name is None or value is None:
            return
        module = self._required_module(value)
        if name.type == "identifier":
            if module in _PATH_MODULES:
                self.path_objects.add(self.text(name))
            else:
                self._bind(self.text(name), value)
        elif name.type == "object_pattern" and module in _PATH_MODULES:
            for child in name.named_children:
                if child.type == "shorthand_property_identifier_pattern":
                    self.path_functions[self.text(child)] = self.text(child)

    def _required_module(self, node) -> str | None:
        if node.type != "call_expression":
            return None
        function = node.child_by_field_name("function")
        if function is None or self.text(function) != "require":
            return None
        arguments = call_arguments(node)
        return string_value(self.source, arguments[0]) if len(arguments) == 1 else None

    def is_path_object(self, node) -> bool:
        if node.type == "identifier":
            return self.text(node) in self.path_objects
        return self._required_module(node) in _PATH_MODULES
