"""The names a JS bundler config binds: constants, helpers and path functions."""

from __future__ import annotations

import os

from .core import static_bool_condition
from .esbuild_static import decode_js_ident, decode_js_ident_or_raw as _decode_ident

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
_FUNC_SCOPES = frozenset(
    {
        "arrow_function",
        "function_expression",
        "function_declaration",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
    }
)
_SELF_NAMED_EXPRS = frozenset({"function_expression", "generator_function", "class"})
_BLOCK_SCOPES = frozenset({"statement_block", "for_statement", "switch_body"})
_LOCAL_VALUE_SCOPES = frozenset({"statement_block", "switch_body"}) | _FUNC_SCOPES
_PATTERN_FIELDS = {
    "required_parameter": "pattern",
    "optional_parameter": "pattern",
    "pair_pattern": "value",
    "assignment_pattern": "left",
    "object_assignment_pattern": "left",
}
_PATTERN_CONTAINERS = frozenset(
    {"formal_parameters", "object_pattern", "array_pattern", "rest_pattern"}
)


def _pattern_names(source: bytes, root_pattern) -> set[str]:
    names: set[str] = set()
    pending = [root_pattern]
    while pending:
        node = pending.pop()
        if node is None:
            continue
        if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
            raw = source[node.start_byte : node.end_byte].decode("utf-8", "replace")
            names.add(_decode_ident(raw))
        elif field := _PATTERN_FIELDS.get(node.type):
            pending.append(node.child_by_field_name(field))
        elif node.type in _PATTERN_CONTAINERS:
            pending.extend(node.named_children)
    return names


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
        self.root = root
        self.root_id = root.id
        self.path_objects: set[str] = set()
        self.path_functions: dict[str, str] = {}
        self.values: dict[str, object] = {}
        self.value_scopes: dict[str, int] = {}
        self.value_decls: dict[str, object] = {}
        self._scope_bindings: dict[int, set[str]] = {}
        self._scope_dups: dict[int, set[str]] = {}
        self.reassigned: set[str] = set()
        self._eval_budget: list[int] = [0]
        self._key_str_memo: dict[tuple[int, int], str | None] = {}
        self._key_str_active: set[tuple[int, int]] = set()
        self.truncated: bool = False
        self._collect(root)

    def text(self, node) -> str:
        return self.source[node.start_byte : node.end_byte].decode("utf-8", "replace")

    def ident_text(self, node) -> str:
        return _decode_ident(self.text(node))

    def _record_value_scope(self, name: str, scope_id: int, decl) -> None:
        if name in self.values or name in self.value_scopes:
            self.reassigned.add(name)
        else:
            self.value_scopes[name] = scope_id
            self.value_decls[name] = decl

    def _bind(self, name: str, value, scope_id: int | None = None, decl=None) -> None:
        self._record_value_scope(name, self.root_id if scope_id is None else scope_id, decl)
        self.values[name] = value

    def value_of(self, name: str):
        """What the only assignment of ``name`` stores, or ``None``."""
        return None if name in self.reassigned else self.values.get(name)

    def _record_scope_names(self, scope_id: int, names: set[str]) -> None:
        if not names or scope_id == self.root_id:
            return
        bucket = self._scope_bindings.setdefault(scope_id, set())
        if overlap := bucket & names:
            self._scope_dups.setdefault(scope_id, set()).update(overlap)
        bucket.update(names)

    def _scope_own_names(self, node) -> set[str]:
        kind = node.type
        if kind in _FUNC_SCOPES:
            params = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
            names = _pattern_names(self.source, params)
            if kind in _SELF_NAMED_EXPRS and (name := node.child_by_field_name("name")) is not None:
                names.add(self.ident_text(name))
            return names
        if kind == "class":
            name = node.child_by_field_name("name")
            return {self.ident_text(name)} if name is not None else set()
        if kind == "catch_clause":
            return _pattern_names(self.source, node.child_by_field_name("parameter"))
        if kind == "for_in_statement":
            return _pattern_names(self.source, node.child_by_field_name("left"))
        return set()

    def _record_for_in_names(self, node, cur_var: int, names: set[str]) -> None:
        if any(c.type == "var" for c in node.children):
            if cur_var == self.root_id:
                self.reassigned.update(names)
            else:
                self._record_scope_names(cur_var, names)
        elif not any(c.type in {"const", "let"} for c in node.children):
            self.reassigned.update(names)

    def _enter_scope(self, node, cur_lex: int, cur_var: int) -> tuple[int, int]:
        kind = node.type
        names = self._scope_own_names(node)
        if names:
            self._record_scope_names(node.id, names)
            if kind == "for_in_statement":
                self._record_for_in_names(node, cur_var, names)
        if kind in _FUNC_SCOPES:
            return node.id, node.id
        if kind in _BLOCK_SCOPES or kind in {"class", "catch_clause", "for_in_statement"}:
            return node.id, cur_var
        return cur_lex, cur_var

    def _collect_decl_node(self, node, cur_lex: int, cur_var: int) -> None:
        if node.type == "variable_declarator":
            parent = node.parent
            is_var = parent is not None and parent.type == "variable_declaration"
            decl_scope = cur_var if is_var else cur_lex
            self._record_scope_names(
                decl_scope, _pattern_names(self.source, node.child_by_field_name("name"))
            )
            self._collect_declarator(node, decl_scope)
            return
        if (name := node.child_by_field_name("name")) is None:
            return
        ident = self.ident_text(name)
        self._record_scope_names(cur_lex, {ident})
        if node.type == "function_declaration":
            self._bind(ident, node, cur_lex, node)

    def _collect_node(self, node, cur_lex: int, cur_var: int) -> None:
        kind = node.type
        if kind in {
            "variable_declarator",
            "function_declaration",
            "generator_function_declaration",
            "class_declaration",
        }:
            self._collect_decl_node(node, cur_lex, cur_var)
            return
        target_field = (
            "left"
            if kind in {"assignment_expression", "augmented_assignment_expression"}
            else ("argument" if kind == "update_expression" else None)
        )
        if target_field is not None:
            target = node.child_by_field_name(target_field)
            if target is not None and target.type == "identifier":
                self.reassigned.add(self.ident_text(target))

    def _collect(self, root) -> None:
        pending = [(root, self.root_id, self.root_id)]
        while pending:
            node, cur_lex, cur_var = pending.pop()
            if node.type == "import_statement":
                self._collect_import(node)
                continue
            self._collect_node(node, cur_lex, cur_var)
            child_lex, child_var = self._enter_scope(node, cur_lex, cur_var)
            for child in node.named_children:
                pending.append((child, child_lex, child_var))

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
            local = _decode_ident(binding.local)
            if binding.kind in {"default", "namespace"}:
                self.path_objects.add(local)
            else:
                self.path_functions[local] = _decode_ident(binding.imported)
            self._record_value_scope(local, self.root_id, node)

    def _collect_declarator(self, node, decl_scope: int) -> None:
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if name is None or value is None:
            return
        module = self._required_module(value)
        if name.type == "identifier":
            ident = self.ident_text(name)
            if module in _PATH_MODULES:
                self.path_objects.add(ident)
                self._record_value_scope(ident, decl_scope, node)
            else:
                self._bind(ident, value, decl_scope, node)
        elif name.type == "object_pattern" and module in _PATH_MODULES:
            for child in name.named_children:
                if child.type == "shorthand_property_identifier_pattern":
                    ident = self.ident_text(child)
                    self.path_functions[ident] = ident
                    self._record_value_scope(ident, decl_scope, node)

    def _is_same_local_binding(self, curr, node, name: str) -> bool:
        if (
            curr.type not in _LOCAL_VALUE_SCOPES
            or name in self.reassigned
            or name in self._scope_dups.get(curr.id, ())
        ):
            return False
        if self.value_scopes.get(name) != curr.id:
            return False
        decl = self.value_decls.get(name)
        return decl is not None and (
            decl.type == "function_declaration" or decl.end_byte <= node.start_byte
        )

    def is_locally_shadowed(self, node, name: str) -> bool:
        """Whether ``name`` at ``node`` resolves to a local binding shadowing outer names."""
        if node is None:
            return False
        decoded = _decode_ident(name)
        curr = node.parent
        while curr is not None and curr.id != self.root_id:
            if decoded in self._scope_bindings.get(curr.id, ()):
                return not self._is_same_local_binding(curr, node, decoded)
            curr = curr.parent
        decl_scope = self.value_scopes.get(decoded)
        return decl_scope is not None and decl_scope != self.root_id

    def unshadowed_value_of(self, node):
        """Return ``value_of`` for identifier ``node`` unless locally shadowed."""
        if node is None or node.type != "identifier":
            return None
        name = self.ident_text(node)
        return None if self.is_locally_shadowed(node, name) else self.value_of(name)

    def is_unshadowed_ident(self, node, expected: str) -> bool:
        """Whether ``node`` is an unshadowed identifier spelling ``expected``."""
        return (
            node is not None
            and node.type == "identifier"
            and self.ident_text(node) == expected
            and not self.is_locally_shadowed(node, expected)
        )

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
            name = self.ident_text(node)
            return name in self.path_objects and not self.is_locally_shadowed(node, name)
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
            name = decode_js_ident(self.text(node))
            if name is None or self.is_locally_shadowed(node, name):
                return None
            target = self.value_of(name)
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
