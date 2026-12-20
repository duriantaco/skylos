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
_BRANCH_STMTS = frozenset(
    {
        "if_statement",
        "switch_statement",
        "for_statement",
        "for_in_statement",
        "while_statement",
        "do_statement",
        "try_statement",
    }
)
_MAX_EVAL_DEPTH = 32
_MAX_FN_DEPTH = 16
_MAX_BRANCH_NODES = 2048
_UNKNOWN = ("unknown", None)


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
    if key_node.type == "computed_property_name":
        inner = next((c for c in key_node.named_children if c.type != "comment"), None)
        return _cfg_string_literal(source, inner)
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


def _clean_page_ext(source: bytes, child) -> str | None:
    literal = _cfg_string_literal(source, child)
    if literal is None:
        return None
    cleaned = literal.strip().lstrip(".")
    return cleaned if cleaned and not any(ch.isspace() for ch in cleaned) else None


def _array_literal_exts(source: bytes, array_node) -> tuple[str, ...] | None:
    exts: list[str] = []
    for child in array_node.named_children:
        if child.type == "comment":
            continue
        cleaned = _clean_page_ext(source, child)
        if cleaned is None:
            return None
        exts.append(cleaned)
    return tuple(exts) or None


def _is_module_exports_target(source: bytes, node) -> bool:
    obj, prop = _member_prop_name(source, node)
    return (
        prop == "exports"
        and obj is not None
        and obj.type == "identifier"
        and node_text(source, obj) == "module"
    )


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


def _fn_param_names(source: bytes, fn_node) -> list[str]:
    param = fn_node.child_by_field_name("parameter")
    if param is not None and param.type == "identifier":
        return [node_text(source, param)]
    params = fn_node.child_by_field_name("parameters")
    if params is None:
        return []
    names: list[str] = []
    for child in params.named_children:
        if child.type == "comment":
            continue
        pat = (
            child.child_by_field_name("pattern")
            if child.type in {"required_parameter", "optional_parameter"}
            else child.child_by_field_name("left")
            if child.type == "assignment_pattern"
            else child
        )
        names.append(node_text(source, pat) if pat is not None and pat.type == "identifier" else "")
    return names


class _ConfigEvalState:
    """Sequential heap-model evaluator for static Next.js config extraction."""

    def __init__(self, source: bytes) -> None:
        self.source = source
        self.heap: dict[int, dict[str, tuple]] = {0: {}}
        self.arrays: dict[int, tuple[str, ...] | None] = {}
        self._next_id = 1
        self.bindings: dict[str, tuple] = {}
        self._env_stack: list[dict[str, tuple]] = [self.bindings]
        self.module_exports_val: tuple = ("obj", 0)
        self.exports_val: tuple = ("obj", 0)
        self.esm_export: tuple | None = None

    def _alloc(self, kind: str, payload) -> tuple:
        item_id = self._next_id
        self._next_id += 1
        if kind == "obj":
            self.heap[item_id] = payload
        else:
            self.arrays[item_id] = payload
        return (kind, item_id)

    def _lookup(self, name: str) -> tuple:
        for env in reversed(self._env_stack):
            if name in env:
                return env[name]
        return self.exports_val if name == "exports" else _UNKNOWN

    def _is_bound(self, name: str) -> bool:
        return any(name in env for env in self._env_stack)

    def _assign_var(self, name: str, val: tuple) -> None:
        for env in reversed(self._env_stack):
            if name in env:
                env[name] = val
                return
        if name == "exports":
            self.exports_val = val
            return
        self._env_stack[-1][name] = val

    def _apply_spread(self, props: dict[str, tuple], spread_val: tuple) -> None:
        kind, payload = spread_val
        if kind == "obj":
            props.update(self.heap[payload])
        elif kind == "wrap":
            found, ext_val = self._wrapper_page_ext_val(payload)
            if found:
                props["pageExtensions"] = ext_val
        elif kind == "unknown":
            props["pageExtensions"] = _UNKNOWN

    def _eval_object(self, obj_node, depth: int) -> tuple:
        props: dict[str, tuple] = {}
        for child in obj_node.named_children:
            if child.type == "comment":
                continue
            if child.type == "pair":
                key = _cfg_prop_key(self.source, child.child_by_field_name("key"))
                val = self._eval_expr(child.child_by_field_name("value"), depth + 1)
                props[key if key is not None else "pageExtensions"] = (
                    val if key is not None else _UNKNOWN
                )
            elif child.type == "shorthand_property_identifier":
                key = node_text(self.source, child)
                props[key] = self._lookup(key)
            elif child.type == "spread_element":
                inner = next((c for c in child.named_children if c.type != "comment"), None)
                self._apply_spread(props, self._eval_expr(inner, depth + 1))
        return self._alloc("obj", props)

    def _eval_member(self, expr, depth: int) -> tuple:
        if _is_module_exports_target(self.source, expr) and not self._is_bound("module"):
            return self.module_exports_val
        obj_node, prop = _member_prop_name(self.source, expr)
        base = self._eval_expr(obj_node, depth + 1)
        if base[0] == "obj" and prop is not None:
            return self.heap[base[1]].get(prop, _UNKNOWN)
        return _UNKNOWN

    def _is_object_assign(self, recv_node, method: str | None) -> bool:
        return (
            method == "assign"
            and recv_node is not None
            and recv_node.type == "identifier"
            and node_text(self.source, recv_node) == "Object"
            and not self._is_bound("Object")
        )

    def _exec_object_assign(self, raw_args: list, depth: int) -> tuple:
        eval_args = [self._eval_expr(a, depth + 1) for a in raw_args]
        if not eval_args or eval_args[0][0] != "obj":
            return _UNKNOWN
        target_props = self.heap[eval_args[0][1]]
        for src in eval_args[1:]:
            self._apply_spread(target_props, src)
        return eval_args[0]

    def _eval_call(self, expr, depth: int) -> tuple:
        callee = _unwrap_cfg(expr.child_by_field_name("function"))
        raw_args = call_arguments(expr.child_by_field_name("arguments"))
        recv_node, method = _member_prop_name(self.source, callee)
        if self._is_object_assign(recv_node, method):
            return self._exec_object_assign(raw_args, depth)
        if method in _ARRAY_MUTATORS and recv_node is not None:
            if (recv_val := self._eval_expr(recv_node, depth + 1))[0] == "arr":
                self.arrays[recv_val[1]] = None
            return _UNKNOWN
        callee_val = self._eval_expr(callee, depth + 1)
        eval_args = [self._eval_expr(a, depth + 1) for a in raw_args]
        if callee_val[0] == "fn":
            return self._call_fn(callee_val[1], eval_args, depth + 1)
        return ("wrap", tuple(eval_args)) if eval_args else _UNKNOWN

    def _eval_expr(self, node, depth: int = 0) -> tuple:
        expr = _unwrap_cfg(node)
        if expr is None or depth > _MAX_EVAL_DEPTH:
            return _UNKNOWN
        kind = expr.type
        if kind == "object":
            return self._eval_object(expr, depth)
        if kind == "array":
            return self._alloc("arr", _array_literal_exts(self.source, expr))
        if kind == "identifier":
            return self._lookup(node_text(self.source, expr))
        if kind in {"member_expression", "subscript_expression"}:
            return self._eval_member(expr, depth)
        if kind in _CONFIG_FN_TYPES:
            return ("fn", expr)
        if kind == "call_expression":
            return self._eval_call(expr, depth)
        if kind == "assignment_expression":
            return self._exec_assignment(expr, depth)
        return _UNKNOWN

    def _exec_assignment(self, expr, depth: int = 0) -> tuple:
        left = _unwrap_cfg(expr.child_by_field_name("left"))
        right = expr.child_by_field_name("right")
        if left is None or right is None:
            return _UNKNOWN
        rhs_val = self._eval_expr(right, depth + 1)
        if _is_module_exports_target(self.source, left) and not self._is_bound("module"):
            self.module_exports_val = rhs_val
            return rhs_val
        if left.type == "identifier":
            self._assign_var(node_text(self.source, left), rhs_val)
            return rhs_val
        obj_node, prop = _member_prop_name(self.source, left)
        if obj_node is not None and (obj_val := self._eval_expr(obj_node, depth + 1))[0] == "obj":
            self.heap[obj_val[1]][prop if prop is not None else "pageExtensions"] = (
                rhs_val if prop is not None else _UNKNOWN
            )
        return rhs_val

    def _exec_delete(self, expr, depth: int) -> None:
        op = expr.child_by_field_name("operator")
        if op is None or node_text(self.source, op) != "delete":
            return
        obj_node, prop = _member_prop_name(self.source, expr.child_by_field_name("argument"))
        if obj_node is None or (obj_val := self._eval_expr(obj_node, depth + 1))[0] != "obj":
            return
        if prop is not None:
            self.heap[obj_val[1]].pop(prop, None)
        else:
            self.heap[obj_val[1]]["pageExtensions"] = _UNKNOWN

    def _exec_var_decl(self, decl, depth: int) -> None:
        for item in decl.named_children:
            if item.type != "variable_declarator":
                continue
            name_n, val_n = item.child_by_field_name("name"), item.child_by_field_name("value")
            if name_n is not None and name_n.type == "identifier":
                val = self._eval_expr(val_n, depth + 1) if val_n is not None else _UNKNOWN
                self._env_stack[-1][node_text(self.source, name_n)] = val

    def _invalidate_branch_target(self, target) -> None:
        target = _unwrap_cfg(target)
        if target is None:
            return
        if _is_module_exports_target(self.source, target) and not self._is_bound("module"):
            self.module_exports_val = _UNKNOWN
            return
        if target.type == "identifier":
            name = node_text(self.source, target)
            if self._is_bound(name):
                self._assign_var(name, _UNKNOWN)
            return
        obj_node, prop = _member_prop_name(self.source, target)
        if obj_node is None or prop not in {None, "pageExtensions", "default"}:
            return
        if (obj_val := self._eval_expr(obj_node, 0))[0] == "obj":
            self.heap[obj_val[1]][prop or "pageExtensions"] = _UNKNOWN

    def _invalidate_branch_call(self, call_node) -> None:
        recv_node, method = _member_prop_name(
            self.source, call_node.child_by_field_name("function")
        )
        if recv_node is None:
            return
        if method in _ARRAY_MUTATORS:
            if (recv_val := self._eval_expr(recv_node, 0))[0] == "arr":
                self.arrays[recv_val[1]] = None
            return
        if method == "assign":
            raw_args = call_arguments(call_node.child_by_field_name("arguments"))
            if raw_args and (first := self._eval_expr(raw_args[0], 0))[0] == "obj":
                self.heap[first[1]]["pageExtensions"] = _UNKNOWN

    def _invalidate_branch_mutations(self, root) -> None:
        stack, steps = [root], 0
        while stack and steps < _MAX_BRANCH_NODES:
            curr = stack.pop()
            steps += 1
            if curr.type in _CONFIG_FN_TYPES:
                continue
            if curr.type == "assignment_expression":
                self._invalidate_branch_target(curr.child_by_field_name("left"))
            elif curr.type == "unary_expression":
                op = curr.child_by_field_name("operator")
                if op is not None and node_text(self.source, op) == "delete":
                    self._invalidate_branch_target(curr.child_by_field_name("argument"))
            elif curr.type == "call_expression":
                self._invalidate_branch_call(curr)
            stack.extend(reversed(curr.named_children))

    def _exec_expr_stmt(self, stmt, depth: int) -> None:
        expr = next((c for c in stmt.named_children if c.type != "comment"), None)
        if expr is None:
            return
        if expr.type == "assignment_expression":
            self._exec_assignment(expr, depth)
        elif expr.type == "unary_expression":
            self._exec_delete(expr, depth)
        elif expr.type == "call_expression":
            self._eval_call(expr, depth)

    def _exec_export_stmt(self, stmt, depth: int) -> None:
        if any(c.type == "default" for c in stmt.children):
            rhs = stmt.child_by_field_name("value") or stmt.child_by_field_name("declaration")
            if rhs is not None:
                self.esm_export = self._eval_expr(rhs, depth + 1)
            return
        decl = stmt.child_by_field_name("declaration")
        if decl is not None and decl.type in {"lexical_declaration", "variable_declaration"}:
            self._exec_var_decl(decl, depth)

    def _hoist_functions(self, statements) -> None:
        for stmt in statements:
            decl = stmt.child_by_field_name("declaration") if stmt.type == "export_statement" else stmt
            if decl is not None and decl.type == "function_declaration":
                name_n = decl.child_by_field_name("name")
                if name_n is not None:
                    self._env_stack[-1][node_text(self.source, name_n)] = ("fn", decl)

    def _exec_stmt(self, stmt, depth: int) -> tuple | None:
        if stmt.type == "return_statement":
            val = next((c for c in stmt.named_children if c.type != "comment"), None)
            return self._eval_expr(val, depth + 1) if val is not None else _UNKNOWN
        if stmt.type == "expression_statement":
            self._exec_expr_stmt(stmt, depth)
        elif stmt.type == "export_statement":
            self._exec_export_stmt(stmt, depth)
        elif stmt.type in {"lexical_declaration", "variable_declaration"}:
            self._exec_var_decl(stmt, depth)
        elif stmt.type in _BRANCH_STMTS:
            self._invalidate_branch_mutations(stmt)
        return None

    def walk_statements(self, statements, depth: int = 0) -> tuple | None:
        self._hoist_functions(statements)
        for stmt in statements:
            if (ret := self._exec_stmt(stmt, depth)) is not None:
                return ret
        return None

    def _eval_fn_body(self, fn_node, body, depth: int) -> tuple:
        if fn_node.type == "arrow_function" and body.type != "statement_block":
            return self._eval_expr(body, depth + 1)
        if (ret := self.walk_statements(body.named_children, depth + 1)) is not None:
            return ret
        for val_node in _fn_return_values(body):
            if (candidate := self._eval_expr(val_node, depth + 1)) != _UNKNOWN:
                return candidate
        return _UNKNOWN

    def _call_fn(self, fn_node, eval_args: tuple | list, depth: int) -> tuple:
        body = fn_node.child_by_field_name("body")
        if depth > _MAX_FN_DEPTH or body is None:
            return _UNKNOWN
        local_env: dict[str, tuple] = {}
        for idx, pname in enumerate(_fn_param_names(self.source, fn_node)):
            if pname:
                local_env[pname] = eval_args[idx] if idx < len(eval_args) else _UNKNOWN
        self._env_stack.append(local_env)
        try:
            return self._eval_fn_body(fn_node, body, depth)
        finally:
            self._env_stack.pop()

    def _wrapper_page_ext_val(self, args: tuple) -> tuple[bool, tuple]:
        for arg in reversed(args):
            if arg[0] == "obj" and "pageExtensions" in self.heap[arg[1]]:
                return True, self.heap[arg[1]]["pageExtensions"]
            if arg[0] == "wrap":
                found, val = self._wrapper_page_ext_val(arg[1])
                if found:
                    return True, val
        return False, _UNKNOWN

    def _extract_obj_page_ext(
        self, obj_id: int, seen_objs: set[int], depth: int
    ) -> tuple[bool, tuple[str, ...] | None]:
        if obj_id in seen_objs:
            return False, None
        seen_objs.add(obj_id)
        props = self.heap.get(obj_id, {})
        if "pageExtensions" in props:
            ext_val = props["pageExtensions"]
            return True, self.arrays.get(ext_val[1]) if ext_val[0] == "arr" else None
        if obj_id == 0 and "default" in props:
            return self._extract_page_ext(props["default"], seen_objs, depth + 1)
        return False, None

    def _extract_page_ext(
        self, val: tuple, seen_objs: set[int], depth: int = 0
    ) -> tuple[bool, tuple[str, ...] | None]:
        if depth > _MAX_FN_DEPTH:
            return False, None
        kind, payload = val
        if kind == "obj":
            return self._extract_obj_page_ext(payload, seen_objs, depth)
        if kind == "fn":
            return self._extract_page_ext(self._call_fn(payload, (), depth + 1), seen_objs, depth + 1)
        if kind == "wrap":
            for arg in reversed(payload):
                found, res = self._extract_page_ext(arg, seen_objs, depth + 1)
                if found:
                    return True, res
        return False, None

    def resolve_exported_page_extensions(self) -> tuple[str, ...] | None:
        target = self.esm_export if self.esm_export is not None else self.module_exports_val
        found, result = self._extract_page_ext(target, set())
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
