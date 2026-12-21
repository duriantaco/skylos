"""Bounded AST reader for static ``pageExtensions`` in ``next.config.*``."""

from __future__ import annotations

from skylos.core.js_ast import call_arguments, node_text

from .nextjs_config_helpers import (
    _CONFIG_FN_TYPES,
    _array_literal_exts,
    _cfg_prop_key,
    _cfg_string_literal,
    _classify_array_prop_write,
    _clean_ext_str,
    _fn_param_names,
    _fn_return_values,
    _is_module_exports_target,
    _member_prop_name,
    _unwrap_cfg,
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
_UNSET = object()


class _LexEnv:
    """Lexical environment frame for closure-accurate Next.js config evaluation."""

    __slots__ = ("bindings", "parent")

    def __init__(self, bindings: dict[str, tuple], parent: _LexEnv | None = None) -> None:
        self.bindings = bindings
        self.parent = parent


class _ConfigEvalState:
    """Sequential heap-model evaluator for static Next.js config extraction."""

    def __init__(self, source: bytes) -> None:
        self.source = source
        self.heap: dict[int, dict[str, tuple]] = {0: {}}
        self.arrays: dict[int, tuple[str, ...] | None] = {}
        self.wraps: dict[int, tuple] = {}
        self._next_id = 1
        self.bindings: dict[str, tuple] = {}
        self._root_env = _LexEnv(self.bindings)
        self._env: _LexEnv = self._root_env
        self.module_exports_val: tuple = ("obj", 0)
        self.exports_val: tuple = ("obj", 0)
        self.esm_export: tuple | None = None
        self._active_fns: set[tuple[int, int]] = set()
        self._wrap_ext_memo: dict[int, tuple[bool, tuple]] = {}
        self._obj_to_wraps: dict[int, set[int]] = {}
        self._wrap_to_parents: dict[int, set[int]] = {}

    def _invalidate_wrap_memo(self, obj_id: int, prop: str | None = None) -> None:
        if prop is not None and prop not in {"pageExtensions", "default"}:
            return
        roots = self._obj_to_wraps.pop(obj_id, None)
        if not roots:
            return
        pending = list(roots)
        while pending:
            wid = pending.pop()
            if wid in self._wrap_ext_memo:
                del self._wrap_ext_memo[wid]
                if parents := self._wrap_to_parents.pop(wid, None):
                    pending.extend(parents)

    def _alloc(self, kind: str, payload) -> tuple:
        item_id = self._next_id
        self._next_id += 1
        if kind == "obj":
            self.heap[item_id] = payload
        elif kind == "wrap":
            self.wraps[item_id] = payload
        else:
            self.arrays[item_id] = payload
        return (kind, item_id)

    def _lookup(self, name: str) -> tuple:
        env: _LexEnv | None = self._env
        while env is not None:
            if name in env.bindings:
                return env.bindings[name]
            env = env.parent
        return self.exports_val if name == "exports" else _UNKNOWN

    def _is_bound(self, name: str) -> bool:
        env: _LexEnv | None = self._env
        while env is not None:
            if name in env.bindings:
                return True
            env = env.parent
        return False

    def _assign_var(self, name: str, val: tuple) -> None:
        env: _LexEnv | None = self._env
        while env is not None:
            if name in env.bindings:
                env.bindings[name] = val
                return
            env = env.parent
        if name == "exports":
            self.exports_val = val
            return
        self._env.bindings[name] = val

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
        target_id = eval_args[0][1]
        target_props = self.heap[target_id]
        prev_ext = target_props.get("pageExtensions", _UNSET)
        for src in eval_args[1:]:
            self._apply_spread(target_props, src)
        if target_props.get("pageExtensions", _UNSET) != prev_ext:
            self._invalidate_wrap_memo(target_id)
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
        return self._alloc("wrap", tuple(eval_args)) if eval_args else _UNKNOWN

    def _eval_literal_or_ident(self, expr) -> tuple | None:
        kind = expr.type
        if kind == "array":
            return self._alloc("arr", _array_literal_exts(self.source, expr))
        if kind in {"string", "template_string"}:
            lit = _cfg_string_literal(self.source, expr)
            return ("str", lit) if lit is not None else _UNKNOWN
        if kind == "identifier":
            return self._lookup(node_text(self.source, expr))
        if kind in _CONFIG_FN_TYPES:
            return ("fn", (expr, self._env))
        return None

    def _eval_expr(self, node, depth: int = 0) -> tuple:
        expr = _unwrap_cfg(node)
        if expr is None or depth > _MAX_EVAL_DEPTH:
            return _UNKNOWN
        if (leaf := self._eval_literal_or_ident(expr)) is not None:
            return leaf
        kind = expr.type
        if kind == "object":
            return self._eval_object(expr, depth)
        if kind in {"member_expression", "subscript_expression"}:
            return self._eval_member(expr, depth)
        if kind == "call_expression":
            return self._eval_call(expr, depth)
        if kind == "assignment_expression":
            return self._exec_assignment(expr, depth)
        return _UNKNOWN

    def _assign_array_target(self, arr_id: int, left, rhs_val: tuple) -> None:
        current = self.arrays.get(arr_id)
        if current is None:
            return
        kind, idx = _classify_array_prop_write(self.source, left)
        if kind == "non_index":
            return
        cleaned = _clean_ext_str(rhs_val[1]) if rhs_val[0] == "str" else None
        if kind != "index" or idx is None or cleaned is None or idx > len(current):
            self.arrays[arr_id] = None
            return
        updated = list(current)
        if idx == len(updated):
            updated.append(cleaned)
        else:
            updated[idx] = cleaned
        self.arrays[arr_id] = tuple(updated)

    def _assign_member_target(self, left, rhs_val: tuple, depth: int) -> None:
        obj_node, prop = _member_prop_name(self.source, left)
        if obj_node is None:
            return
        obj_val = self._eval_expr(obj_node, depth + 1)
        if obj_val[0] == "obj":
            self.heap[obj_val[1]][prop if prop is not None else "pageExtensions"] = (
                rhs_val if prop is not None else _UNKNOWN
            )
            self._invalidate_wrap_memo(obj_val[1], prop)
        elif obj_val[0] == "arr":
            self._assign_array_target(obj_val[1], left, rhs_val)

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
        self._assign_member_target(left, rhs_val, depth)
        return rhs_val

    def _exec_delete(self, expr, depth: int) -> None:
        op = expr.child_by_field_name("operator")
        if op is None or node_text(self.source, op) != "delete":
            return
        arg = expr.child_by_field_name("argument")
        obj_node, prop = _member_prop_name(self.source, arg)
        if obj_node is None:
            return
        obj_val = self._eval_expr(obj_node, depth + 1)
        if obj_val[0] == "arr":
            if _classify_array_prop_write(self.source, arg)[0] != "non_index":
                self.arrays[obj_val[1]] = None
            return
        if obj_val[0] != "obj":
            return
        if prop is not None:
            self.heap[obj_val[1]].pop(prop, None)
        else:
            self.heap[obj_val[1]]["pageExtensions"] = _UNKNOWN
        self._invalidate_wrap_memo(obj_val[1], prop)

    def _exec_var_decl(self, decl, depth: int) -> None:
        for item in decl.named_children:
            if item.type != "variable_declarator":
                continue
            name_n, val_n = item.child_by_field_name("name"), item.child_by_field_name("value")
            if name_n is not None and name_n.type == "identifier":
                val = self._eval_expr(val_n, depth + 1) if val_n is not None else _UNKNOWN
                self._env.bindings[node_text(self.source, name_n)] = val

    def _invalidate_member_target(self, target, depth: int) -> None:
        obj_node, prop = _member_prop_name(self.source, target)
        if obj_node is None:
            return
        obj_val = self._eval_expr(obj_node, depth + 1)
        if obj_val[0] == "arr":
            if _classify_array_prop_write(self.source, target)[0] != "non_index":
                self.arrays[obj_val[1]] = None
        elif obj_val[0] == "obj" and prop in {None, "pageExtensions", "default"}:
            self.heap[obj_val[1]][prop or "pageExtensions"] = _UNKNOWN
            self._invalidate_wrap_memo(obj_val[1], prop)

    def _invalidate_branch_target(self, target, depth: int) -> None:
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
        self._invalidate_member_target(target, depth)

    def _invalidate_branch_call(self, call_node, depth: int) -> None:
        recv_node, method = _member_prop_name(
            self.source, call_node.child_by_field_name("function")
        )
        if recv_node is None:
            return
        if method in _ARRAY_MUTATORS:
            if (recv_val := self._eval_expr(recv_node, depth + 1))[0] == "arr":
                self.arrays[recv_val[1]] = None
            return
        if method == "assign":
            raw_args = call_arguments(call_node.child_by_field_name("arguments"))
            if raw_args and (first := self._eval_expr(raw_args[0], depth + 1))[0] == "obj":
                self.heap[first[1]]["pageExtensions"] = _UNKNOWN
                self._invalidate_wrap_memo(first[1])

    def _invalidate_branch_mutations(self, root, depth: int) -> None:
        if depth > _MAX_EVAL_DEPTH:
            return
        stack, steps = [root], 0
        while stack and steps < _MAX_BRANCH_NODES:
            curr = stack.pop()
            steps += 1
            if curr.type in _CONFIG_FN_TYPES:
                continue
            if curr.type == "assignment_expression":
                self._invalidate_branch_target(curr.child_by_field_name("left"), depth)
            elif curr.type == "unary_expression":
                op = curr.child_by_field_name("operator")
                if op is not None and node_text(self.source, op) == "delete":
                    self._invalidate_branch_target(curr.child_by_field_name("argument"), depth)
            elif curr.type == "call_expression":
                self._invalidate_branch_call(curr, depth)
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
                    self._env.bindings[node_text(self.source, name_n)] = ("fn", (decl, self._env))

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
            self._invalidate_branch_mutations(stmt, depth)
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

    def _call_fn(self, closure: tuple, eval_args: tuple | list, depth: int) -> tuple:
        fn_node, defining_env = closure
        body = fn_node.child_by_field_name("body")
        fn_key = (fn_node.start_byte, fn_node.end_byte)
        if depth > _MAX_FN_DEPTH or body is None or fn_key in self._active_fns:
            return _UNKNOWN
        local_bindings: dict[str, tuple] = {}
        for idx, pname in enumerate(_fn_param_names(self.source, fn_node)):
            if pname:
                local_bindings[pname] = eval_args[idx] if idx < len(eval_args) else _UNKNOWN
        prev_env = self._env
        self._env = _LexEnv(local_bindings, defining_env)
        self._active_fns.add(fn_key)
        try:
            return self._eval_fn_body(fn_node, body, depth)
        finally:
            self._active_fns.discard(fn_key)
            self._env = prev_env

    def _step_wrapper_arg(
        self, wid: int, idx: int, arg: tuple, stack: list, visiting: set[int]
    ) -> None:
        kind, payload = arg
        if kind == "obj":
            self._obj_to_wraps.setdefault(payload, set()).add(wid)
            props = self.heap.get(payload, {})
            if "pageExtensions" in props:
                self._wrap_ext_memo[wid] = (True, props["pageExtensions"])
                visiting.discard(wid)
                stack.pop()
            return
        if kind != "wrap":
            return
        self._wrap_to_parents.setdefault(payload, set()).add(wid)
        if payload in self._wrap_ext_memo:
            found, val = self._wrap_ext_memo[payload]
            if found:
                self._wrap_ext_memo[wid] = (True, val)
                visiting.discard(wid)
                stack.pop()
            return
        if payload not in visiting:
            stack[-1] = (wid, idx)
            visiting.add(payload)
            stack.append((payload, len(self.wraps.get(payload, ())) - 1))

    def _wrapper_page_ext_val(self, wrap_id: int) -> tuple[bool, tuple]:
        if wrap_id in self._wrap_ext_memo:
            return self._wrap_ext_memo[wrap_id]
        stack: list[tuple[int, int]] = [(wrap_id, len(self.wraps.get(wrap_id, ())) - 1)]
        visiting: set[int] = {wrap_id}
        while stack:
            wid, idx = stack[-1]
            if wid in self._wrap_ext_memo:
                visiting.discard(wid)
                stack.pop()
                continue
            args = self.wraps.get(wid, ())
            if idx < 0:
                self._wrap_ext_memo[wid] = (False, _UNKNOWN)
                visiting.discard(wid)
                stack.pop()
                continue
            stack[-1] = (wid, idx - 1)
            self._step_wrapper_arg(wid, idx, args[idx], stack, visiting)
        return self._wrap_ext_memo[wrap_id]

    def _extract_obj_step(
        self, obj_id: int, fn_depth: int, seen_objs: set[int], stack: list
    ) -> tuple[bool, tuple[str, ...] | None]:
        if obj_id in seen_objs:
            return False, None
        seen_objs.add(obj_id)
        props = self.heap.get(obj_id, {})
        if "pageExtensions" in props:
            ext_val = props["pageExtensions"]
            exts = self.arrays.get(ext_val[1]) if ext_val[0] == "arr" else None
            return True, exts or None
        if obj_id == 0 and "default" in props:
            stack.append((props["default"], fn_depth))
        return False, None

    def _extract_page_ext(self, root_val: tuple) -> tuple[bool, tuple[str, ...] | None]:
        stack: list[tuple[tuple, int]] = [(root_val, 0)]
        seen_objs: set[int] = set()
        seen_wraps: set[int] = set()
        while stack:
            (kind, payload), fn_depth = stack.pop()
            if kind == "obj":
                found, res = self._extract_obj_step(payload, fn_depth, seen_objs, stack)
                if found:
                    return True, res
            elif kind == "fn" and fn_depth < _MAX_FN_DEPTH:
                stack.append((self._call_fn(payload, (), fn_depth + 1), fn_depth + 1))
            elif kind == "wrap" and payload not in seen_wraps:
                seen_wraps.add(payload)
                stack.extend((arg, fn_depth) for arg in self.wraps.get(payload, ()))
        return False, None

    def resolve_exported_page_extensions(self) -> tuple[str, ...] | None:
        target = self.esm_export if self.esm_export is not None else self.module_exports_val
        found, result = self._extract_page_ext(target)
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
