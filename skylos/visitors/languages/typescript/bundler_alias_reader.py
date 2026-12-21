"""AST expression evaluation and alias-entry collection for bundler configs."""

from __future__ import annotations

import os

from .config_names import (
    _MAX_DEPTH,
    _MAX_EVAL_STEPS,
    _WRAPPERS,
    ConfigNames,
    call_arguments,
    key_name,
    string_value,
)
from .core import static_bool_condition

_MAX_ALIAS_EXPANSION_STEPS = 512
_MAX_ALIAS_ENTRIES = 4096
_MAX_ALIAS_MERGE_STEPS = 65536
_FUNCTIONS = frozenset(
    {"arrow_function", "function_declaration", "function_expression"}
)


def _parameter_names(source: bytes, function) -> list[str] | None:
    single = function.child_by_field_name("parameter")
    parameters = function.child_by_field_name("parameters")
    nodes = [single] if single is not None else []
    if parameters is not None:
        nodes = list(parameters.named_children)
    names = []
    for node in nodes:
        pattern = node.child_by_field_name("pattern") or node
        if pattern.type != "identifier":
            return None
        names.append(source[pattern.start_byte : pattern.end_byte].decode("utf-8"))
    return names


def _single_result(function):
    body = function.child_by_field_name("body")
    if body is None or body.type != "statement_block":
        return body
    statements = [child for child in body.named_children if child.type != "comment"]
    if len(statements) != 1 or statements[0].type != "return_statement":
        return None
    return next(iter(statements[0].named_children), None)


class _ConfigReader(ConfigNames):
    """Evaluates the few path expressions an alias value is written with.

    ``working_directory`` is where the command that loads the config runs:
    ``process.cwd()`` and a relative ``path.resolve`` start there.
    """

    def __init__(self, path, source, root, working_directory: str = "") -> None:
        super().__init__(path, source, root)
        self.working_directory = working_directory or self.directory
        self._alias_memo: dict[
            tuple[tuple[int, int], int, int], list[tuple[str, object]]
        ] = {}
        self._alias_active: set[tuple[tuple[int, int], int, int]] = set()
        self._alias_budget: list[int] = [0]
        self._merge_steps: list[int] = [0]
        self._eval_memo: dict[
            tuple[tuple[tuple[str, str], ...], int, int], str | None
        ] = {}
        self._eval_active: set[tuple[tuple[tuple[str, str], ...], int, int]] = set()

    def evaluate(self, node, scope=None, depth: int = 0) -> str | None:
        """The string this expression builds, or ``None`` when it is not known."""
        node = self._unwrap(node) if depth <= _MAX_DEPTH else None
        if node is None:
            return None
        scope_dict = scope or {}
        eval_key = (tuple(sorted(scope_dict.items())), node.start_byte, node.end_byte)
        if eval_key in self._eval_active:
            return None
        if eval_key in self._eval_memo:
            return self._eval_memo[eval_key]
        return self._evaluate_uncached(node, scope_dict, depth, eval_key)

    def _evaluate_uncached(
        self, node, scope_dict: dict, depth: int, eval_key
    ) -> str | None:
        if self._eval_budget[0] >= _MAX_EVAL_STEPS:
            self.truncated = True
            return None
        self._eval_budget[0] += 1
        handler = _EVAL_HANDLERS.get(node.type)
        if handler is None:
            return None
        self._eval_active.add(eval_key)
        result = handler(self, node, scope_dict, depth)
        self._eval_active.discard(eval_key)
        if self._eval_budget[0] < _MAX_EVAL_STEPS:
            self._eval_memo[eval_key] = result
        return result

    def _literal(self, node, scope, depth: int) -> str | None:
        return string_value(self.source, node)

    def _identifier(self, node, scope, depth: int) -> str | None:
        name = self.ident_text(node)
        if name in scope:
            return scope[name]
        if self.is_locally_shadowed(node, name):
            return None
        value = self.value_of(name)
        if value is not None:
            return self.evaluate(value, {}, depth + 1)
        if name == "__dirname" and name not in self.reassigned:
            return self.directory
        return None

    def _member(self, node, scope, depth: int) -> str | None:
        text = self.text(node)
        if text == "import.meta.dirname":
            return self.directory
        if text in {"import.meta.url", "import.meta.filename"}:
            return self.path
        prop = node.child_by_field_name("property")
        if prop is not None and self.text(prop) == "pathname":
            return self.evaluate(node.child_by_field_name("object"), scope, depth + 1)
        return None

    def _template(self, node, scope, depth: int) -> str | None:
        parts = []
        for child in node.named_children:
            if child.type == "string_fragment":
                parts.append(self.text(child))
            elif child.type == "template_substitution":
                inner = next(iter(child.named_children), None)
                value = self.evaluate(inner, scope, depth + 1)
                if value is None:
                    return None
                parts.append(value)
            else:
                return None
        return "".join(parts)

    def _concatenation(self, node, scope, depth: int) -> str | None:
        operator = node.child_by_field_name("operator")
        if operator is None or self.text(operator) != "+":
            return None
        left = self.evaluate(node.child_by_field_name("left"), scope, depth + 1)
        right = self.evaluate(node.child_by_field_name("right"), scope, depth + 1)
        return None if left is None or right is None else left + right

    def _file_url(self, node, scope, depth: int) -> str | None:
        constructor = node.child_by_field_name("constructor")
        arguments = call_arguments(node)
        if (
            constructor is None
            or self.text(constructor) != "URL"
            or len(arguments) != 2
            or self.text(arguments[1]) != "import.meta.url"
        ):
            return None
        relative = string_value(self.source, arguments[0])
        if (
            relative is None
            or not relative
            or relative.startswith("/")
            or "://" in relative
        ):
            return None
        return os.path.normpath(os.path.join(self.directory, relative))

    def _call(self, node, scope, depth: int) -> str | None:
        function = node.child_by_field_name("function")
        if function is None:
            return None
        arguments = call_arguments(node)
        if self.text(function) == "process.cwd" and not arguments:
            return self.working_directory
        operation = self._path_operation(function)
        if operation is not None:
            values = [self.evaluate(item, scope, depth + 1) for item in arguments]
            known = bool(values) and None not in values
            return self._path_result(operation, values) if known else None
        if self.is_unshadowed_ident(function, "fileURLToPath") and len(arguments) == 1:
            return self.evaluate(arguments[0], scope, depth + 1)
        return self._helper(function, arguments, scope, depth)

    def _path_operation(self, function) -> str | None:
        if function.type == "identifier":
            name = self.ident_text(function)
            return None if self.is_locally_shadowed(function, name) else self.path_functions.get(name)
        if function.type != "member_expression":
            return None
        owner = function.child_by_field_name("object")
        prop = function.child_by_field_name("property")
        if owner is None or prop is None:
            return None
        if owner.type == "member_expression":
            owner = owner.child_by_field_name("object")
        return self.text(prop) if self.is_path_object(owner) else None

    def _path_result(self, operation: str, values: list[str]) -> str | None:
        if operation == "dirname" and len(values) == 1:
            return os.path.dirname(values[0])
        if operation == "resolve":
            return os.path.normpath(os.path.join(self.working_directory, *values))
        if operation == "join":
            rest = [value.lstrip("/") for value in values[1:]]
            return os.path.normpath(os.path.join(values[0], *rest))
        return None

    def _ternary_value(self, node, scope, depth: int) -> str | None:
        cond = static_bool_condition(
            node.child_by_field_name("condition"), self.source
        )
        if cond is None:
            return None
        branch = node.child_by_field_name("consequence" if cond else "alternative")
        return self.evaluate(branch, scope, depth + 1)

    def _helper(self, callee, arguments, scope, depth: int) -> str | None:
        """``const r = (dir) => path.join(__dirname, dir)`` applied to a value."""
        function = self.unshadowed_value_of(callee)
        if function is None or function.type not in _FUNCTIONS:
            return None
        parameters = _parameter_names(self.source, function)
        result = _single_result(function)
        if parameters is None or result is None or len(parameters) != len(arguments):
            return None
        values = [self.evaluate(item, scope, depth + 1) for item in arguments]
        if None in values:
            return None
        return self.evaluate(
            result, dict(zip(parameters, values, strict=True)), depth + 1
        )

    def alias_entries_with_status(
        self, node, depth: int = 0, scope_key: tuple[int, int] = (0, 0)
    ) -> tuple[list[tuple[str, object]], bool]:
        """Return ``(entries, truncated)`` for an alias object or array."""
        entries, complete = self._collect_alias_entries(node, depth, scope_key)
        truncated = self.truncated or not complete
        if truncated:
            self.truncated = True
        return entries, truncated

    def alias_entries(
        self, node, depth: int = 0, scope_key: tuple[int, int] = (0, 0)
    ):
        """``(find, value node)`` pairs of an alias object or array."""
        entries, _truncated = self.alias_entries_with_status(node, depth, scope_key)
        yield from entries

    def _collect_alias_entries(
        self, node, depth: int, scope_key: tuple[int, int]
    ) -> tuple[list[tuple[str, object]], bool]:
        if node is None:
            return [], True
        if depth > _MAX_DEPTH:
            self.truncated = True
            return [], False
        node = self._unwrap(node)
        if node is None:
            return [], True
        cache_key = (scope_key, node.start_byte, node.end_byte)
        if cache_key in self._alias_active:
            return [], False
        if cache_key in self._alias_memo:
            return self._alias_memo[cache_key], True
        return self._collect_alias_entries_uncached(node, depth, scope_key, cache_key)

    def _collect_alias_entries_uncached(
        self, node, depth: int, scope_key: tuple[int, int], cache_key
    ) -> tuple[list[tuple[str, object]], bool]:
        if node.type == "identifier":
            return self._collect_identifier_aliases(node, depth, scope_key, cache_key)
        if self._alias_budget[0] >= _MAX_ALIAS_EXPANSION_STEPS:
            self.truncated = True
            return [], False
        self._alias_budget[0] += 1
        return self._run_cached_alias_expansion(
            cache_key, lambda: self._expand_alias_node(node, depth, scope_key)
        )

    def _collect_identifier_aliases(
        self, node, depth: int, scope_key: tuple[int, int], cache_key
    ) -> tuple[list[tuple[str, object]], bool]:
        name = self.ident_text(node)
        if self.is_locally_shadowed(node, name) or name in self.reassigned:
            self.truncated = True
            return [], False
        target = self.value_of(name)
        if target is None:
            return [], True
        return self._run_cached_alias_expansion(
            cache_key, lambda: self._collect_alias_entries(target, depth + 1, scope_key)
        )

    def _run_cached_alias_expansion(
        self, cache_key, expand
    ) -> tuple[list[tuple[str, object]], bool]:
        self._alias_active.add(cache_key)
        entries, cacheable = expand()
        self._alias_active.discard(cache_key)
        if cacheable:
            self._alias_memo[cache_key] = entries
        return entries, cacheable

    def _expand_alias_node(
        self, node, depth: int, scope_key: tuple[int, int]
    ) -> tuple[list[tuple[str, object]], bool]:
        if node.type == "object":
            return self._object_alias_entries(node, depth, scope_key)
        if node.type == "array":
            return self._array_alias_entries(node, depth, scope_key)
        if node.type == "ternary_expression":
            return self._ternary_alias_entries(node, depth, scope_key)
        if node.type in _FUNCTIONS:
            return self._collect_alias_entries(
                _single_result(node), depth + 1, scope_key
            )
        if node.type == "call_expression":
            return self._call_alias_entries(node, depth, scope_key)
        return [], True

    def _append_alias_entries(
        self,
        items: list[tuple[str, object]],
        found: list[tuple[str, object]],
        seen: set[tuple[str, bytes | None]],
    ) -> bool:
        for find, val in items:
            val_key = (
                self.source[val.start_byte : val.end_byte].strip()
                if val is not None
                else None
            )
            entry_key = (find, val_key)
            if entry_key in seen:
                continue
            if len(found) >= _MAX_ALIAS_ENTRIES:
                self.truncated = True
                return True
            seen.add(entry_key)
            found.append((find, val))
        return False

    def _merge_object_entries(
        self,
        items: list[tuple[str, object]],
        entries: dict[str, object],
    ) -> bool:
        for find, val in items:
            self._merge_steps[0] += 1
            if self._merge_steps[0] > _MAX_ALIAS_MERGE_STEPS:
                self.truncated = True
                return True
            if find not in entries and len(entries) >= _MAX_ALIAS_ENTRIES:
                self.truncated = True
                return True
            entries[find] = val
        return False

    def _object_pair_entries(self, child, entries: dict[str, object]) -> bool:
        find = self.object_pair_key(child.child_by_field_name("key"))
        if find is None:
            self.truncated = True
            return True
        return bool(find) and self._merge_object_entries(
            [(find, child.child_by_field_name("value"))], entries
        )

    def _object_child_entries(
        self, child, depth: int, scope_key: tuple[int, int], entries: dict[str, object]
    ) -> bool:
        kind = child.type
        if kind == "comment":
            return False
        if kind == "pair":
            return self._object_pair_entries(child, entries)
        if kind == "shorthand_property_identifier":
            return self._merge_object_entries([(self.text(child), child)], entries)
        if kind != "spread_element":
            self.truncated = True
            return True
        inner = next((c for c in child.named_children if c.type != "comment"), None)
        items, child_ok = self._collect_alias_entries(inner, depth + 1, scope_key)
        if not child_ok or self.truncated:
            self.truncated = True
            return True
        return self._merge_object_entries(items, entries)

    def _object_alias_entries(
        self, node, depth: int, scope_key: tuple[int, int]
    ) -> tuple[list[tuple[str, object]], bool]:
        entries: dict[str, object] = {}
        for child in node.named_children:
            if self._object_child_entries(child, depth, scope_key, entries):
                return [], False
        return list(entries.items()), True

    def _array_alias_entries(
        self, node, depth: int, scope_key: tuple[int, int]
    ) -> tuple[list[tuple[str, object]], bool]:
        found: list[tuple[str, object]] = []
        seen: set[tuple[str, bytes | None]] = set()
        for child in node.named_children:
            if child.type == "spread_element":
                inner = next(
                    (c for c in child.named_children if c.type != "comment"), None
                )
                items, child_ok = self._collect_alias_entries(
                    inner, depth + 1, scope_key
                )
                if not child_ok or self.truncated:
                    self.truncated = True
                    return found, False
            else:
                unwrapped = self._unwrap(child)
                if unwrapped is None or unwrapped.type != "object":
                    continue
                items = list(self._array_entry(unwrapped))
            if self._append_alias_entries(items, found, seen):
                return found, False
        return found, True

    def _entries_signature(
        self, items: list[tuple[str, object]]
    ) -> list[tuple[str, bytes | None]]:
        return [
            (
                find,
                self.source[val.start_byte : val.end_byte].strip()
                if val is not None
                else None,
            )
            for find, val in items
        ]

    def _ternary_alias_entries(
        self, node, depth: int, scope_key: tuple[int, int]
    ) -> tuple[list[tuple[str, object]], bool]:
        cond = static_bool_condition(
            node.child_by_field_name("condition"), self.source
        )
        if cond is not None:
            branch = node.child_by_field_name(
                "consequence" if cond else "alternative"
            )
            return self._collect_alias_entries(branch, depth + 1, scope_key)
        left, left_ok = self._collect_alias_entries(
            node.child_by_field_name("consequence"), depth + 1, scope_key
        )
        if not left_ok or self.truncated:
            self.truncated = True
            return [], False
        right, right_ok = self._collect_alias_entries(
            node.child_by_field_name("alternative"), depth + 1, scope_key
        )
        if not right_ok or self.truncated:
            self.truncated = True
            return [], False
        if self._entries_signature(left) == self._entries_signature(right):
            return left, True
        self.truncated = True
        return [], False

    def _call_alias_entries(
        self, node, depth: int, scope_key: tuple[int, int]
    ) -> tuple[list[tuple[str, object]], bool]:
        callee = node.child_by_field_name("function")
        if callee is None:
            return [], True
        if self.text(callee).replace(" ", "") not in {"Object.assign", "mergeConfig"}:
            return [], True
        entries: dict[str, object] = {}
        for arg in call_arguments(node):
            items, child_ok = self._collect_alias_entries(arg, depth + 1, scope_key)
            if not child_ok or self.truncated:
                self.truncated = True
                return [], False
            if self._merge_object_entries(items, entries):
                return [], False
        return list(entries.items()), True

    def _array_entry(self, node):
        fields = {
            key_name(
                self.source, child.child_by_field_name("key")
            ): child.child_by_field_name("value")
            for child in node.named_children
            if child.type == "pair"
        }
        find = string_value(self.source, fields.get("find"))
        if find:
            yield find, fields.get("replacement")


_EVAL_HANDLERS = {
    "string": _ConfigReader._literal,
    "template_string": _ConfigReader._template,
    "identifier": _ConfigReader._identifier,
    "member_expression": _ConfigReader._member,
    "binary_expression": _ConfigReader._concatenation,
    "call_expression": _ConfigReader._call,
    "new_expression": _ConfigReader._file_url,
    "ternary_expression": _ConfigReader._ternary_value,
}
