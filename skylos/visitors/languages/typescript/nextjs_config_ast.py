"""Bounded AST reader for static ``pageExtensions`` in ``next.config.*``."""

from __future__ import annotations

from skylos.core.js_ast import call_arguments, node_text, string_literal_value

_CONFIG_WRAPPERS = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "satisfies_expression",
        "type_assertion",
        "non_null_expression",
    }
)
_CONFIG_FN_TYPES = frozenset(
    {"arrow_function", "function_expression", "function_declaration"}
)
_ARRAY_MUTATORS = frozenset(
    {"push", "pop", "shift", "unshift", "splice", "reverse", "sort"}
)
_CJS_IDENT_TARGETS = {
    ("module", "exports"): "module_exports",
    ("exports", "default"): "exports_default",
    ("exports", "pageExtensions"): "exports_prop",
}


def _unwrap_cfg(node):
    while node is not None and node.type in _CONFIG_WRAPPERS:
        inner = node.child_by_field_name("expression")
        if inner is None:
            inner = next((c for c in node.named_children if c.type != "comment"), None)
        if inner is None:
            break
        node = inner
    return node


def _cfg_string_literal(source: bytes, node) -> str | None:
    expr = _unwrap_cfg(node)
    if expr is None:
        return None
    if expr.type == "string":
        return string_literal_value(source, expr)
    if expr.type == "template_string" and not any(
        c.type == "template_substitution" for c in expr.named_children
    ):
        return node_text(source, expr)[1:-1]
    return None


def _cfg_prop_key(source: bytes, key_node) -> str | None:
    if key_node is None:
        return None
    if key_node.type in {"property_identifier", "identifier"}:
        return node_text(source, key_node)
    return _cfg_string_literal(source, key_node)


def _member_prop_name(source: bytes, node) -> tuple[object, str | None]:
    expr = _unwrap_cfg(node)
    if expr is None:
        return None, None
    if expr.type == "member_expression":
        prop = expr.child_by_field_name("property")
        name = node_text(source, prop) if prop is not None else None
        return _unwrap_cfg(expr.child_by_field_name("object")), name
    if expr.type == "subscript_expression":
        return (
            _unwrap_cfg(expr.child_by_field_name("object")),
            _cfg_string_literal(source, expr.child_by_field_name("index")),
        )
    return None, None


def _cjs_export_kind(source: bytes, target) -> str | None:
    obj, prop = _member_prop_name(source, target)
    if obj is None or prop is None:
        return None
    if obj.type == "identifier":
        return _CJS_IDENT_TARGETS.get((node_text(source, obj), prop))
    if prop == "pageExtensions" and _cjs_export_kind(source, obj) == "module_exports":
        return "module_exports_prop"
    return None


def _clean_page_ext(source: bytes, child) -> str | None:
    literal = _cfg_string_literal(source, child)
    if literal is None:
        return None
    cleaned = literal.strip().lstrip(".")
    return cleaned if cleaned and not any(ch.isspace() for ch in cleaned) else None


def _fn_return_values(body) -> list:
    results: list = []
    stack = list(reversed(body.named_children))
    while stack:
        curr = stack.pop()
        if curr.type in _CONFIG_FN_TYPES:
            continue
        if curr.type == "return_statement":
            val = next((c for c in curr.named_children if c.type != "comment"), None)
            if val is not None:
                results.append(val)
            continue
        stack.extend(reversed(curr.named_children))
    return results


class _ConfigEvalState:
    """Sequential statement state for static Next.js config evaluation."""

    def __init__(self, source: bytes, outer_bindings: dict | None = None) -> None:
        self.source = source
        self.bindings: dict[str, tuple[object, int, dict]] = (
            dict(outer_bindings) if outer_bindings else {}
        )
        self.prop_overrides: dict[int, tuple[object | None, dict]] = {}
        self.mutated_arrays: set[int] = set()
        self.cjs_export: tuple[object, dict] | None = None
        self.esm_export: tuple[object, dict] | None = None
        self.export_prop_override: tuple[object | None, dict] | None = None
        self.exports_aliased: bool = True

    def _bind_name(self, name: str, val_node) -> None:
        unwrapped = _unwrap_cfg(val_node)
        obj_id = unwrapped.id if unwrapped is not None else val_node.id
        if unwrapped is not None and unwrapped.type == "identifier":
            existing = self.bindings.get(node_text(self.source, unwrapped))
            if existing is not None:
                obj_id = existing[1]
        self.bindings[name] = (val_node, obj_id, dict(self.bindings))

    def _record_var_decl(self, decl) -> None:
        for item in decl.named_children:
            if item.type != "variable_declarator":
                continue
            name_n = item.child_by_field_name("name")
            val_n = item.child_by_field_name("value")
            if name_n is not None and name_n.type == "identifier" and val_n is not None:
                self._bind_name(node_text(self.source, name_n), val_n)

    def _record_prop_mutation(self, target, rhs) -> None:
        obj, prop = _member_prop_name(self.source, target)
        if prop != "pageExtensions" or obj is None or obj.type != "identifier":
            return
        entry = self.bindings.get(node_text(self.source, obj))
        if entry is not None:
            self.prop_overrides[entry[1]] = (rhs, dict(self.bindings))

    def _record_cjs_assignment(self, kind: str, rhs) -> None:
        snap = dict(self.bindings)
        if kind == "module_exports":
            self.cjs_export = (rhs, snap)
            self.exports_aliased = False
            self.export_prop_override = None
        elif kind == "exports_default" and self.exports_aliased:
            self.cjs_export = (rhs, snap)
            self.export_prop_override = None
        elif kind == "module_exports_prop":
            self.export_prop_override = (rhs, snap)
        elif kind == "exports_prop" and self.exports_aliased:
            self.export_prop_override = (rhs, snap)

    def _record_assignment(self, expr) -> None:
        left = _unwrap_cfg(expr.child_by_field_name("left"))
        right = expr.child_by_field_name("right")
        if left is None or right is None:
            return
        if (cjs_kind := _cjs_export_kind(self.source, left)) is not None:
            self._record_cjs_assignment(cjs_kind, right)
            return
        if left.type == "identifier":
            self._bind_name(node_text(self.source, left), right)
            return
        self._record_prop_mutation(left, right)

    def _record_delete_or_call_mutation(self, expr) -> None:
        if expr.type == "unary_expression":
            op = expr.child_by_field_name("operator")
            if op is not None and node_text(self.source, op) == "delete":
                arg = expr.child_by_field_name("argument")
                if (cjs_kind := _cjs_export_kind(self.source, arg)) in {
                    "module_exports_prop",
                    "exports_prop",
                }:
                    self._record_cjs_assignment(cjs_kind, None)
                else:
                    self._record_prop_mutation(arg, None)
            return
        if expr.type != "call_expression":
            return
        obj, method = _member_prop_name(self.source, expr.child_by_field_name("function"))
        if method not in _ARRAY_MUTATORS or obj is None:
            return
        if obj.type == "identifier":
            if (entry := self.bindings.get(node_text(self.source, obj))) is not None:
                self.mutated_arrays.add(entry[1])
        else:
            self._record_prop_mutation(obj, None)

    def _walk_expression_stmt(self, stmt) -> None:
        expr = next((c for c in stmt.named_children if c.type != "comment"), None)
        if expr is None:
            return
        if expr.type == "assignment_expression":
            self._record_assignment(expr)
        else:
            self._record_delete_or_call_mutation(expr)

    def _walk_export_stmt(self, stmt) -> None:
        if any(c.type == "default" for c in stmt.children):
            rhs = stmt.child_by_field_name("value") or stmt.child_by_field_name("declaration")
            if rhs is not None:
                self.esm_export = (rhs, dict(self.bindings))
            return
        decl = stmt.child_by_field_name("declaration")
        if decl is not None and decl.type in {"lexical_declaration", "variable_declaration"}:
            self._record_var_decl(decl)

    def walk_statements(self, statements) -> None:
        for stmt in statements:
            decl = stmt.child_by_field_name("declaration") if stmt.type == "export_statement" else stmt
            if decl is not None and decl.type == "function_declaration":
                name_n = decl.child_by_field_name("name")
                if name_n is not None:
                    self.bindings[node_text(self.source, name_n)] = (decl, decl.id, self.bindings)
        for stmt in statements:
            if stmt.type == "expression_statement":
                self._walk_expression_stmt(stmt)
            elif stmt.type == "export_statement":
                self._walk_export_stmt(stmt)
            elif stmt.type in {"lexical_declaration", "variable_declaration"}:
                self._record_var_decl(stmt)

    def _resolve_array_node(self, node, env: dict):
        expr = _unwrap_cfg(node)
        if expr is None:
            return None
        if expr.type in {"identifier", "shorthand_property_identifier"}:
            name = node_text(self.source, expr)
            entry = env.get(name) or self.bindings.get(name)
            if entry is None or entry[1] in self.mutated_arrays:
                return None
            expr = _unwrap_cfg(entry[0])
        return expr if expr is not None and expr.type == "array" else None

    def array_literals(self, node, env: dict) -> tuple[str, ...] | None:
        expr = self._resolve_array_node(node, env)
        if expr is None:
            return None
        exts: list[str] = []
        for child in expr.named_children:
            if child.type == "comment":
                continue
            cleaned = _clean_page_ext(self.source, child)
            if cleaned is None:
                return None
            exts.append(cleaned)
        return tuple(exts) or None

    def _object_child_page_ext(
        self, child, env: dict, seen: set[int]
    ) -> tuple[bool, tuple[str, ...] | None]:
        if child.type == "pair":
            if _cfg_prop_key(self.source, child.child_by_field_name("key")) == "pageExtensions":
                return True, self.array_literals(child.child_by_field_name("value"), env)
            return False, None
        if child.type == "shorthand_property_identifier":
            if node_text(self.source, child) == "pageExtensions":
                return True, self.array_literals(child, env)
            return False, None
        if child.type == "spread_element":
            inner = next((c for c in child.named_children if c.type != "comment"), None)
            return self._extract_from_expr(inner, env, seen)
        return False, None

    def _from_object(self, obj_node, env: dict, seen: set[int]) -> tuple[bool, tuple[str, ...] | None]:
        if obj_node.id in self.prop_overrides:
            ov_rhs, ov_env = self.prop_overrides[obj_node.id]
            return True, self.array_literals(ov_rhs, ov_env)
        found, result = False, None
        for child in obj_node.named_children:
            child_found, child_res = self._object_child_page_ext(child, env, seen)
            if child_found:
                found, result = True, child_res
        return found, result

    def _fn_return_results(self, fn_node, env: dict, seen: set[int]) -> tuple[bool, tuple[str, ...] | None]:
        body = fn_node.child_by_field_name("body")
        if body is None:
            return False, None
        if fn_node.type == "arrow_function" and body.type != "statement_block":
            return self._extract_from_expr(body, env, seen)
        local_state = _ConfigEvalState(self.source, env)
        local_state.prop_overrides.update(self.prop_overrides)
        local_state.mutated_arrays.update(self.mutated_arrays)
        local_state.walk_statements(body.named_children)
        for val in _fn_return_values(body):
            found, res = local_state._extract_from_expr(val, local_state.bindings, seen)
            if found:
                return True, res
        return False, None

    def _extract_identifier(self, expr, env: dict, visited: set[int]) -> tuple[bool, tuple[str, ...] | None]:
        name = node_text(self.source, expr)
        entry = env.get(name) or self.bindings.get(name)
        if entry is None:
            return False, None
        target, obj_id, target_env = entry
        if obj_id in self.prop_overrides:
            ov_rhs, ov_env = self.prop_overrides[obj_id]
            return True, self.array_literals(ov_rhs, ov_env)
        return self._extract_from_expr(target, target_env, visited)

    def _extract_call_args(self, expr, env: dict, visited: set[int]) -> tuple[bool, tuple[str, ...] | None]:
        for arg in reversed(call_arguments(expr.child_by_field_name("arguments"))):
            found, res = self._extract_from_expr(arg, env, visited)
            if found:
                return True, res
        return False, None

    def _extract_from_expr(
        self, root_expr, env: dict, seen: set[int] | None = None
    ) -> tuple[bool, tuple[str, ...] | None]:
        expr = _unwrap_cfg(root_expr)
        visited = set() if seen is None else seen
        if expr is None or expr.id in visited or len(visited) >= 64:
            return False, None
        visited.add(expr.id)
        if expr.type == "object":
            return self._from_object(expr, env, visited)
        if expr.type == "identifier":
            return self._extract_identifier(expr, env, visited)
        if expr.type in _CONFIG_FN_TYPES:
            return self._fn_return_results(expr, env, visited)
        if expr.type == "call_expression":
            return self._extract_call_args(expr, env, visited)
        return False, None

    def resolve_exported_page_extensions(self) -> tuple[str, ...] | None:
        if self.export_prop_override is not None:
            ov_rhs, ov_env = self.export_prop_override
            return self.array_literals(ov_rhs, ov_env)
        target = self.esm_export if self.esm_export is not None else self.cjs_export
        if target is None:
            return None
        found, result = self._extract_from_expr(target[0], target[1])
        return result if found else None


def parse_nextjs_config_page_extensions(
    path: str, raw: bytes
) -> tuple[str, ...] | None:
    """Extract literal ``pageExtensions`` from the exported Next.js config AST."""
    if b"pageExtensions" not in raw:
        return None
    from .core import (
        TS_LANG,
        _get_parser,
        ecmascript_parser_bytes,
        parse_typescript_source,
    )

    source = ecmascript_parser_bytes(raw)
    tree = parse_typescript_source(
        _get_parser(TS_LANG), source, file_path=path, jsx=False
    )
    if tree is None or tree.root_node is None:
        return None
    state = _ConfigEvalState(source)
    state.walk_statements(tree.root_node.named_children)
    return state.resolve_exported_page_extensions()
