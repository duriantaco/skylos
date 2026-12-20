"""The names a JS bundler config binds: constants, helpers and path functions."""

from __future__ import annotations

import os

from .core import static_bool_condition

_PATH_MODULES = frozenset({"path", "node:path", "pathe", "upath"})
_MAX_DEPTH = 12
_MAX_EVAL_STEPS = 16384
_MAX_KEY_LEN = 1024
_WRAPPERS = frozenset(
    {
        "as_expression",
        "non_null_expression",
        "parenthesized_expression",
        "satisfies_expression",
    }
)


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
        self._eval_budget: list[int] = [0]
        self._key_str_memo: dict[tuple[int, int], str | None] = {}
        self._key_str_active: set[tuple[int, int]] = set()
        self.truncated: bool = False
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

    def _unwrap(self, node):
        while node is not None and node.type in _WRAPPERS:
            node = next(iter(node.named_children), None)
        return node

    def _eval_static_key_template(self, node, depth: int) -> str | None:
        parts: list[str] = []
        total = 0
        for child in node.named_children:
            if child.type == "string_fragment":
                part = self.text(child)
                if "\\" in part:
                    return None
            elif child.type == "template_substitution":
                inner = next(
                    (c for c in child.named_children if c.type != "comment"), None
                )
                part = self.resolve_static_key_str(inner, depth + 1)
                if part is None:
                    return None
            else:
                return None
            total += len(part)
            if total > _MAX_KEY_LEN:
                return None
            parts.append(part)
        return "".join(parts)

    def _eval_static_key_concat(self, node, depth: int) -> str | None:
        op = node.child_by_field_name("operator")
        if op is None or self.text(op) != "+":
            return None
        left = self.resolve_static_key_str(node.child_by_field_name("left"), depth + 1)
        if left is None:
            return None
        right = self.resolve_static_key_str(
            node.child_by_field_name("right"), depth + 1
        )
        if right is None or len(left) + len(right) > _MAX_KEY_LEN:
            return None
        return left + right

    def _eval_static_key_node(self, node, depth: int) -> str | None:
        kind = node.type
        if kind == "identifier":
            target = self.value_of(self.text(node))
            return (
                None
                if target is None
                else self.resolve_static_key_str(target, depth + 1)
            )
        if kind == "template_string":
            return self._eval_static_key_template(node, depth)
        if kind == "binary_expression":
            return self._eval_static_key_concat(node, depth)
        if kind == "ternary_expression":
            cond = static_bool_condition(
                node.child_by_field_name("condition"), self.source
            )
            if cond is None:
                return None
            branch = node.child_by_field_name("consequence" if cond else "alternative")
            return self.resolve_static_key_str(branch, depth + 1)
        return None

    def _resolve_static_key_uncached(
        self, node, depth: int, key: tuple[int, int]
    ) -> str | None:
        if self._eval_budget[0] >= _MAX_EVAL_STEPS:
            self.truncated = True
            return None
        self._eval_budget[0] += 1
        self._key_str_active.add(key)
        result = self._eval_static_key_node(node, depth)
        self._key_str_active.discard(key)
        if result is not None and len(result) > _MAX_KEY_LEN:
            result = None
        if self._eval_budget[0] < _MAX_EVAL_STEPS:
            self._key_str_memo[key] = result
        return result

    def resolve_static_key_str(self, node, depth: int = 0) -> str | None:
        node = self._unwrap(node) if depth <= _MAX_DEPTH else None
        if node is None:
            return None
        if node.type == "string":
            val = string_value(self.source, node)
            return val if val is not None and len(val) <= _MAX_KEY_LEN else None
        key = (node.start_byte, node.end_byte)
        if key in self._key_str_active:
            return None
        if key in self._key_str_memo:
            return self._key_str_memo[key]
        return self._resolve_static_key_uncached(node, depth, key)

    def object_pair_key(self, key_node) -> str | None:
        if key_node is None:
            return None
        if key_node.type == "computed_property_name":
            inner = next(
                (c for c in key_node.named_children if c.type != "comment"), None
            )
            return self.resolve_static_key_str(inner)
        raw = key_name(self.source, key_node)
        return None if raw is not None and "\\" in raw else raw
