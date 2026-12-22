"""Next.js Server Action ('use server') discovery and parameter seeding.

Identifies client-callable Next.js Server Actions strictly from JavaScript
directive prologues and verified wrapper ASTs:

1. Inline ``'use server'`` functions (any function whose block prologue begins
   with ``'use server'`` / ``"use server"``).
2. Exported functions in a ``'use server'`` module (``export async function``,
   ``export const f = async (...) => ...``, ``export default ...``, ``export { f }``).
3. ``next-safe-action`` fluent builder actions (``.action(async ({ parsedInput }) => ...)``)
   in ``'use server'`` modules, seeding only ``parsedInput`` (not server ``ctx``).
4. Higher-order action wrappers (``export const act = wrap(..., async (...) => ...)``)
   in ``'use server'`` modules, seeding only callback parameters proven by the
   wrapper's AST to receive the wrapper's incoming client arguments.
"""

from __future__ import annotations

import os
from typing import Any

from .js_module_names import unwrap as _unwrap

_NODE_EXPORT_STMT = "export_statement"
_NODE_IDENTIFIER = "identifier"
_NODE_COMMENT = "comment"
_FIELD_FUNCTION = "function"
_PARSED_INPUT_KEY = "parsedInput"
_DEFAULT_LABEL = "Server Action input"

_FUNCTION_TYPES = frozenset(
    {
        "arrow_function",
        _FIELD_FUNCTION,
        "function_declaration",
        "function_expression",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
    }
)
_TYPE_WRAPPERS = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "satisfies_expression",
        "type_assertion",
    }
)
_DECL_TYPES = frozenset({"lexical_declaration", "variable_declaration"})
_TEXT_ANNOTATIONS = frozenset({"string", "FormData"})
_SAFE_ACTION_METHODS = frozenset({"action", "stateAction", "handler"})


def _text(source: bytes, node) -> str:
    if node is None:
        return ""
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _climb_wrappers(node):
    parent = node.parent
    while parent is not None and parent.type in _TYPE_WRAPPERS:
        parent = parent.parent
    return parent


def _directive_string(source: bytes, statement) -> str | None:
    if statement is None or statement.type != "expression_statement":
        return None
    expr = next((c for c in statement.named_children if c.type != _NODE_COMMENT), None)
    if expr is None or expr.type != "string":
        return None
    raw = _text(source, expr)
    if len(raw) >= 2 and raw[0] in {"'", '"'} and raw[-1] == raw[0]:
        return raw[1:-1]
    return None


def scope_has_use_server(scope, source: bytes) -> bool:
    """Return True when ``scope`` has a leading ``'use server'`` directive."""
    if scope is None:
        return False
    body = (
        scope.child_by_field_name("body")
        if scope.type in _FUNCTION_TYPES
        else scope
    )
    if body is None:
        return False
    for stmt in body.named_children:
        if stmt.type == _NODE_COMMENT:
            continue
        value = _directive_string(source, stmt)
        if value is None:
            return False
        if value == "use server":
            return True
    return False


def _export_clause_names(clause, source: bytes) -> list[str]:
    found: list[str] = []
    for spec in clause.named_children:
        if spec.type != "export_specifier":
            continue
        local = spec.child_by_field_name("name")
        if local is not None:
            found.append(_text(source, local))
    return found


def _exported_local_names(root, source: bytes) -> set[str]:
    names: set[str] = set()
    for stmt in root.named_children:
        if stmt.type != _NODE_EXPORT_STMT or stmt.child_by_field_name("source") is not None:
            continue
        for child in stmt.named_children:
            if child.type == "export_clause":
                names.update(_export_clause_names(child, source))
            elif (
                child.type == _NODE_IDENTIFIER
                and b"default" in source[stmt.start_byte : child.start_byte]
            ):
                names.add(_text(source, child))
    return names


def _is_exported_var_declarator(holder, root, source: bytes, exported_names: set[str]) -> bool:
    decl = holder.parent
    if decl is None or decl.type not in _DECL_TYPES or decl.parent is None:
        return False
    if decl.parent.type == _NODE_EXPORT_STMT:
        return decl.parent.parent is not None and decl.parent.parent.id == root.id
    if decl.parent.id != root.id:
        return False
    name = holder.child_by_field_name("name")
    return name is not None and _text(source, name) in exported_names


def _is_exported_holder(holder, root, source: bytes, exported_names: set[str]) -> bool:
    if holder is None:
        return False
    if holder.type == _NODE_EXPORT_STMT:
        return holder.parent is not None and holder.parent.id == root.id
    if holder.type == "variable_declarator":
        return _is_exported_var_declarator(holder, root, source, exported_names)
    return False


def _is_exported_top_level_function(
    func, root, source: bytes, exported_names: set[str]
) -> bool:
    parent = _climb_wrappers(func)
    if _is_exported_holder(parent, root, source, exported_names):
        return True
    if parent is None or parent.id != root.id:
        return False
    if func.type not in {"function_declaration", "generator_function_declaration"}:
        return False
    name = func.child_by_field_name("name")
    return name is not None and _text(source, name) in exported_names


def _callback_arg_index(args_node, func_id: int) -> int | None:
    call_args = [c for c in args_node.named_children if c.type != _NODE_COMMENT]
    for i, arg in enumerate(call_args):
        unwrapped = _unwrap(arg)
        if unwrapped is not None and unwrapped.id == func_id:
            return i
    return None


def _enclosing_exported_call(func, root, source: bytes, exported_names: set[str]):
    """If ``func`` is an argument to a call assigned to an exported const,
    return ``(call_node, arg_index)``."""
    args_node = _climb_wrappers(func)
    if args_node is None or args_node.type != "arguments":
        return None
    call = args_node.parent
    if call is None or call.type != "call_expression":
        return None
    arg_index = _callback_arg_index(args_node, func.id)
    if arg_index is None:
        return None
    holder = _climb_wrappers(call)
    return (call, arg_index) if _is_exported_holder(holder, root, source, exported_names) else None


def _chain_root_identifier(node):
    current = _unwrap(node)
    for _ in range(16):
        if current is None:
            return None
        if current.type == _NODE_IDENTIFIER:
            return current
        field = "object" if current.type == "member_expression" else (
            _FIELD_FUNCTION if current.type == "call_expression" else None
        )
        if field is None:
            return None
        current = _unwrap(current.child_by_field_name(field))
    return None


def _is_safe_action_import(ctx, root_ident) -> bool:
    binding = ctx.named_import(root_ident)
    if binding is None:
        return False
    module, exported = binding
    if module == "next-safe-action" and exported == "createSafeActionClient":
        return True
    from .project_helpers import (
        _is_project_module,
        is_safe_action_client,
        nearest_project_root,
    )

    if not _is_project_module(module):
        return False
    importer = os.path.realpath(ctx.file_path)
    root = nearest_project_root(importer)
    return root is not None and is_safe_action_client(root, importer, module, exported)


def _is_safe_action_call(ctx, call) -> bool:
    callee = _unwrap(call.child_by_field_name(_FIELD_FUNCTION))
    if callee is None or callee.type != "member_expression":
        return False
    prop = callee.child_by_field_name("property")
    if prop is None or _text(ctx.source, prop) not in _SAFE_ACTION_METHODS:
        return False
    root_ident = _chain_root_identifier(callee.child_by_field_name("object"))
    if root_ident is None:
        return False
    if _is_safe_action_import(ctx, root_ident):
        return True
    bound = ctx.module_names.bound_value(root_ident)
    bound_root = _chain_root_identifier(bound) if bound is not None else None
    if bound_root is None:
        return False
    return ctx.named_import(bound_root) == ("next-safe-action", "createSafeActionClient")


def _param_shape(source: bytes, param, text_shape: str, obj_shape: str) -> str:
    ann = param.child_by_field_name("type")
    if ann is None:
        return obj_shape
    ann_text = _text(source, ann).lstrip(":").strip()
    return text_shape if ann_text in _TEXT_ANNOTATIONS else obj_shape


class _PatternSeeder:
    def __init__(self, source: bytes, seeded: dict[str, Any], make_taint):
        self.source = source
        self.seeded = seeded
        self.make_taint = make_taint

    def seed(self, pattern, shape: str, label: str = _DEFAULT_LABEL) -> None:
        if pattern is None:
            return
        kind = pattern.type
        if kind == _NODE_IDENTIFIER:
            name = _text(self.source, pattern)
            if name and name != "_":
                self.seeded[name] = self.make_taint(label, shape)
            return
        if kind == "assignment_pattern":
            self.seed(pattern.child_by_field_name("left"), shape, label)
            return
        if kind in {"rest_pattern", "array_pattern"}:
            for child in pattern.named_children:
                self.seed(child, shape, label)
            return
        if kind == "object_pattern":
            self._seed_object(pattern, shape, label)

    def _seed_object(self, pattern, shape: str, label: str) -> None:
        for child in pattern.named_children:
            kind = child.type
            if kind == "shorthand_property_identifier_pattern":
                name = _text(self.source, child)
                if name and name != "_":
                    self.seeded[name] = self.make_taint(f"{label} {name}", shape)
            elif kind == "pair_pattern":
                key = _text(self.source, child.child_by_field_name("key")).strip("'\"")
                next_label = f"{label} {key}" if key else label
                self.seed(child.child_by_field_name("value"), shape, next_label)
            elif kind == "object_assignment_pattern":
                self.seed(child.child_by_field_name("left"), shape, label)
            elif kind == "rest_pattern":
                self.seed(child, shape, label)

    def seed_safe_action_input(self, first_pattern, obj_shape: str) -> None:
        """Seed only ``parsedInput`` from ``({ parsedInput, ctx }) => ...``."""
        if first_pattern is None or first_pattern.type != "object_pattern":
            return
        for child in first_pattern.named_children:
            self._seed_safe_action_entry(child, obj_shape)

    def _seed_safe_action_entry(self, child, obj_shape: str) -> None:
        kind = child.type
        if kind == "shorthand_property_identifier_pattern":
            if _text(self.source, child) == _PARSED_INPUT_KEY:
                self.seeded[_PARSED_INPUT_KEY] = self.make_taint(_DEFAULT_LABEL, obj_shape)
        elif kind == "pair_pattern":
            key = _text(self.source, child.child_by_field_name("key")).strip("'\"")
            if key == _PARSED_INPUT_KEY:
                self.seed(child.child_by_field_name("value"), obj_shape, _DEFAULT_LABEL)
        elif kind == "object_assignment_pattern":
            left = child.child_by_field_name("left")
            if left is not None and _text(self.source, left) == _PARSED_INPUT_KEY:
                self.seeded[_PARSED_INPUT_KEY] = self.make_taint(_DEFAULT_LABEL, obj_shape)


def _forwarded_wrapper_params(ctx, call, callback_index: int) -> frozenset[int]:
    callee = _unwrap(call.child_by_field_name(_FIELD_FUNCTION))
    if callee is None or callee.type != _NODE_IDENTIFIER:
        return frozenset()
    binding = ctx.named_import(callee)
    if binding is not None:
        module, exported = binding
        from .project_helpers import (
            _is_project_module,
            nearest_project_root,
            wrapper_forwarded_callback_params,
        )

        if _is_project_module(module):
            importer = os.path.realpath(ctx.file_path)
            root = nearest_project_root(importer)
            if root is not None:
                return wrapper_forwarded_callback_params(
                    root, importer, module, exported, callback_index
                )
    local_fn = ctx.function_at(callee)
    if local_fn is not None:
        from .project_helpers import forwarded_callback_params_in_node

        return forwarded_callback_params_in_node(ctx.source, local_fn, callback_index)
    return frozenset()


def _seed_selected_params(
    seeder: _PatternSeeder,
    params: list,
    indices,
    *,
    param_pattern,
    text_shape: str,
    obj_shape: str,
) -> None:
    for idx in indices:
        if 0 <= idx < len(params):
            param = params[idx]
            shape = _param_shape(seeder.source, param, text_shape, obj_shape)
            seeder.seed(param_pattern(param), shape)


def _seed_wrapped_action(
    ctx,
    func,
    params: list,
    exported_names: set[str],
    seeder: _PatternSeeder,
    *,
    param_pattern,
    text_shape: str,
    obj_shape: str,
) -> bool:
    wrapped = _enclosing_exported_call(func, ctx.root, ctx.source, exported_names)
    if wrapped is None:
        return False
    call, callback_index = wrapped
    if _is_safe_action_call(ctx, call):
        seeder.seed_safe_action_input(param_pattern(params[0]), obj_shape)
        return True
    forwarded = sorted(_forwarded_wrapper_params(ctx, call, callback_index))
    _seed_selected_params(
        seeder,
        params,
        forwarded,
        param_pattern=param_pattern,
        text_shape=text_shape,
        obj_shape=obj_shape,
    )
    return True


def _action_directive_mode(ctx, func) -> tuple[bool, bool]:
    if b"use server" not in ctx.source:
        return False, False
    inline = scope_has_use_server(func, ctx.source)
    return inline, (not inline and scope_has_use_server(ctx.root, ctx.source))


def server_action_spec(
    ctx,
    func,
    *,
    make_spec,
    make_taint,
    param_nodes,
    param_pattern,
    text_shape: str,
    obj_shape: str,
):
    """Build a ``_HandlerSpec`` if ``func`` is a Next.js Server Action."""
    inline, module_level = _action_directive_mode(ctx, func)
    params = param_nodes(func) if (inline or module_level) else []
    if not params:
        return None

    exported_names = _exported_local_names(ctx.root, ctx.source) if module_level else set()
    seeded: dict[str, Any] = {}
    seeder = _PatternSeeder(ctx.source, seeded, make_taint)

    if inline or _is_exported_top_level_function(func, ctx.root, ctx.source, exported_names):
        _seed_selected_params(
            seeder,
            params,
            range(len(params)),
            param_pattern=param_pattern,
            text_shape=text_shape,
            obj_shape=obj_shape,
        )
    elif not _seed_wrapped_action(
        ctx,
        func,
        params,
        exported_names,
        seeder,
        param_pattern=param_pattern,
        text_shape=text_shape,
        obj_shape=obj_shape,
    ):
        return None

    if not seeded:
        return None
    return make_spec(func=func, framework="next-server-action", seeded=seeded)
