"""Lexical scope helpers and narrow computed-call detection for TypeScriptCore."""

from __future__ import annotations

_SCOPE_BOUNDARIES = frozenset(
    {
        "program",
        "statement_block",
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "generator_function",
        "arrow_function",
        "method_definition",
        "class_static_block",
        "for_statement",
        "for_in_statement",
        "catch_clause",
        "switch_body",
        "class",
        "class_declaration",
        "abstract_class_declaration",
    }
)
_FUNCTION_SCOPES = frozenset(
    {
        "arrow_function",
        "function_declaration",
        "function_expression",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
        "class_static_block",
    }
)
_OUTER_DECL_NODES = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "class_declaration",
        "abstract_class_declaration",
        "enum_declaration",
        "internal_module",
    }
)
_NON_OBJECT_LITERAL_TYPES = frozenset({"array", "string", "template_string", "number"})
_ARRAY_CTORS = frozenset(
    {
        "Array",
        "Int8Array",
        "Uint8Array",
        "Uint8ClampedArray",
        "Int16Array",
        "Uint16Array",
        "Int32Array",
        "Uint32Array",
        "Float32Array",
        "Float64Array",
        "BigInt64Array",
        "BigUint64Array",
    }
)
_STATIC_ARRAY_FACTORIES = frozenset(
    {
        ("Array", "from"),
        ("Array", "of"),
        ("Buffer", "from"),
        ("Buffer", "alloc"),
        ("Buffer", "allocUnsafe"),
    }
)


def is_js_identifier(name: str) -> bool:
    """Whether ``name`` is a valid ECMAScript identifier (including Unicode and ``$``)."""
    if not name or name[0] in {"\u200c", "\u200d"}:
        return False
    return (
        name.replace("$", "_")
        .replace("\u200c", "_")
        .replace("\u200d", "_")
        .isidentifier()
    )


def _add_pattern_names(core, scopes: dict[int, set[str]], scope_id: int, pattern) -> None:
    from .core import _pattern_bound_identifiers

    if pattern is None:
        return
    bucket = scopes.setdefault(scope_id, set())
    for ident in _pattern_bound_identifiers(pattern):
        bucket.add(core._get_text(ident))


def _add_named_field(core, scopes: dict[int, set[str]], scope_id: int, node) -> None:
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        scopes.setdefault(scope_id, set()).add(core._get_text(name_node))


def _record_function_or_block_binding(
    core, scopes: dict[int, set[str]], node, root_id: int, scope_ids: tuple[int, int, int]
) -> None:
    _block_id, next_block, func_id = scope_ids
    if node.type in _FUNCTION_SCOPES:
        if node.type in {"function_expression", "generator_function"}:
            _add_named_field(core, scopes, next_block, node)
        params = node.child_by_field_name("parameters") or node.child_by_field_name(
            "parameter"
        )
        _add_pattern_names(core, scopes, next_block, params)
    elif node.type == "class":
        _add_named_field(core, scopes, next_block, node)
    elif node.type == "catch_clause":
        _add_pattern_names(core, scopes, next_block, node.child_by_field_name("parameter"))
    elif node.type == "for_in_statement":
        kind = node.child_by_field_name("kind")
        if kind is not None:
            owner = func_id if kind.type == "var" and func_id != root_id else next_block
            _add_pattern_names(core, scopes, owner, node.child_by_field_name("left"))


def _record_local_binding_node(
    core,
    scopes: dict[int, set[str]],
    node,
    root_id: int,
    scope_ids: tuple[int, int, int],
) -> None:
    block_id, _next_block, func_id = scope_ids
    if node.type in _OUTER_DECL_NODES and block_id != root_id:
        _add_named_field(core, scopes, block_id, node)
    if node.type == "variable_declarator":
        parent = node.parent
        is_var = parent is not None and parent.type == "variable_declaration"
        owner = func_id if is_var and func_id != root_id else block_id
        if owner != root_id:
            _add_pattern_names(core, scopes, owner, node.child_by_field_name("name"))
        return
    _record_function_or_block_binding(core, scopes, node, root_id, scope_ids)


def _child_func_scope_id(node, child, body, func_id: int) -> int:
    if body is not None and child.id == body.id:
        return body.id
    if node.type in _FUNCTION_SCOPES:
        return node.id
    return func_id


def build_local_binding_scopes(core) -> dict[int, set[str]]:
    """Map non-module lexical scope node IDs to locally declared binding names."""
    scopes: dict[int, set[str]] = {}
    if core.root_node is None:
        return scopes
    root_id = core.root_node.id
    stack = [(core.root_node, root_id, root_id)]
    while stack:
        node, block_id, func_id = stack.pop()
        next_block = node.id if node.type in _SCOPE_BOUNDARIES else block_id
        body = (
            node.child_by_field_name("body")
            if node.type in _FUNCTION_SCOPES
            else None
        )
        _record_local_binding_node(
            core, scopes, node, root_id, (block_id, next_block, func_id)
        )
        stack.extend(
            (child, next_block, _child_func_scope_id(node, child, body, func_id))
            for child in reversed(node.named_children)
        )
    return scopes


def is_import_shadowed_at(
    scopes: dict[int, set[str]], root_id: int, node, name: str
) -> bool:
    """Whether ``name`` at ``node`` is shadowed by a lexical declaration below module scope."""
    current = node.parent
    while current is not None and current.id != root_id:
        bucket = scopes.get(current.id)
        if bucket is not None and name in bucket:
            return True
        current = current.parent
    return False


class _RequireShadowCollector:
    """Collect lexical/module scopes declaring ``require`` and classify shadowing."""

    def __init__(self, core) -> None:
        self.core = core
        self.scopes: dict[int, bool] = {}
        self.aliases = self._create_require_aliases()

    def _collect_stmt_aliases(self, stmt, aliases: set[str]) -> None:
        from skylos.core.js_ast import iter_import_clause_bindings

        for child in stmt.named_children:
            if child.type != "import_clause":
                continue
            for item in iter_import_clause_bindings(self.core.source, child):
                if item.kind == "named" and item.imported == "createRequire" and item.local:
                    aliases.add(item.local)

    def _create_require_aliases(self) -> set[str]:
        from skylos.core.js_ast import string_literal_value

        aliases = {"createRequire"}
        if self.core.root_node is None or b"createRequire" not in self.core.source:
            return aliases
        for stmt in self.core.root_node.named_children:
            if stmt.type != "import_statement":
                continue
            src = string_literal_value(self.core.source, stmt.child_by_field_name("source"))
            if src in {"module", "node:module"}:
                self._collect_stmt_aliases(stmt, aliases)
        return aliases

    def _is_create_require_value(self, val_node) -> bool:
        from .core import _unwrap_expr_wrappers

        expr = _unwrap_expr_wrappers(val_node)
        if expr is None or expr.type != "call_expression":
            return False
        fn = _unwrap_expr_wrappers(expr.child_by_field_name("function"))
        if fn is None:
            return False
        if fn.type == "identifier":
            return self.core._get_text(fn) in self.aliases
        if fn.type == "member_expression":
            prop = fn.child_by_field_name("property")
            return prop is not None and self.core._get_text(prop) == "createRequire"
        return False

    def _pattern_binds_require(self, pattern) -> bool:
        from .core import _pattern_bound_identifiers

        return pattern is not None and any(
            self.core._get_text(ident) == "require"
            for ident in _pattern_bound_identifiers(pattern)
        )

    def _name_is_require(self, node) -> bool:
        name_node = node.child_by_field_name("name")
        return name_node is not None and self.core._get_text(name_node) == "require"

    def _record_function_binding(self, node, next_block: int) -> None:
        if node.type in {"function_expression", "generator_function"} and self._name_is_require(node):
            self.scopes[next_block] = True
        params = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
        if self._pattern_binds_require(params):
            self.scopes[next_block] = True

    def _record_block_binding(self, node, scope_ids: tuple[int, int, int]) -> None:
        _block_id, next_block, func_id = scope_ids
        if node.type in _FUNCTION_SCOPES:
            self._record_function_binding(node, next_block)
        elif node.type == "class" and self._name_is_require(node):
            self.scopes[next_block] = True
        elif node.type == "catch_clause" and self._pattern_binds_require(
            node.child_by_field_name("parameter")
        ):
            self.scopes[next_block] = True
        elif node.type == "for_in_statement":
            kind = node.child_by_field_name("kind")
            if kind is not None and self._pattern_binds_require(node.child_by_field_name("left")):
                self.scopes[func_id if kind.type == "var" else next_block] = True

    def _record_declarator(self, node, block_id: int, func_id: int) -> None:
        pattern = node.child_by_field_name("name")
        if not self._pattern_binds_require(pattern):
            return
        parent = node.parent
        owner = func_id if parent is not None and parent.type == "variable_declaration" else block_id
        is_real = pattern.type == "identifier" and self._is_create_require_value(
            node.child_by_field_name("value")
        )
        self.scopes[owner] = self.scopes.get(owner, False) or (not is_real)

    def _record_import(self, node, block_id: int) -> bool:
        from skylos.core.js_ast import iter_import_clause_bindings

        if node.type == "import_clause":
            if any(item.local == "require" for item in iter_import_clause_bindings(self.core.source, node)):
                self.scopes[block_id] = True
            return True
        if node.type in {"import_require_clause", "import_alias"}:
            if any(
                c.type == "identifier" and self.core._get_text(c) == "require"
                for c in node.named_children
            ):
                self.scopes[block_id] = True
            return True
        return False

    def _record_node(self, node, scope_ids: tuple[int, int, int]) -> None:
        block_id, _next_block, func_id = scope_ids
        if node.type in _OUTER_DECL_NODES and self._name_is_require(node):
            self.scopes[block_id] = True
        if node.type == "variable_declarator":
            self._record_declarator(node, block_id, func_id)
            return
        if self._record_import(node, block_id):
            return
        self._record_block_binding(node, scope_ids)

    def _mark_reassignments(self, nodes: list) -> None:
        for node in nodes:
            targets = _reassignment_target(node)
            if targets is None or not self._pattern_binds_require(targets):
                continue
            curr = node.parent
            while curr is not None:
                if curr.id in self.scopes:
                    self.scopes[curr.id] = True
                    break
                curr = curr.parent

    def build(self) -> dict[int, bool]:
        if self.core.root_node is None or b"require" not in self.core.source:
            return self.scopes
        root_id = self.core.root_node.id
        nodes = []
        stack = [(self.core.root_node, root_id, root_id)]
        while stack:
            node, block_id, func_id = stack.pop()
            nodes.append(node)
            next_block = node.id if node.type in _SCOPE_BOUNDARIES else block_id
            body = node.child_by_field_name("body") if node.type in _FUNCTION_SCOPES else None
            self._record_node(node, (block_id, next_block, func_id))
            stack.extend(
                (child, next_block, _child_func_scope_id(node, child, body, func_id))
                for child in reversed(node.named_children)
            )
        self._mark_reassignments(nodes)
        return self.scopes


def build_require_shadow_scopes(core) -> dict[int, bool]:
    """Map lexical/module scope IDs binding ``require`` to whether they shadow CJS ``require``."""
    return _RequireShadowCollector(core).build()


def is_shadowed_require_at(scopes: dict[int, bool], ident_node) -> bool:
    """Whether ``require`` at ``ident_node`` is shadowed by a non-``createRequire`` binding."""
    if not scopes:
        return False
    curr = ident_node.parent
    while curr is not None:
        if (shadowed := scopes.get(curr.id)) is not None:
            return shadowed
        curr = curr.parent
    return False


# ------------------------------------------------------------------- Computed calls


def _is_non_object_call(core, expr) -> bool:
    from .core import _unwrap_expr_wrappers

    fn = _unwrap_expr_wrappers(expr.child_by_field_name("function"))
    if fn is None:
        return False
    if fn.type == "identifier":
        return core._get_text(fn) == "Array"
    if fn.type != "member_expression":
        return False
    obj = _unwrap_expr_wrappers(fn.child_by_field_name("object"))
    prop = fn.child_by_field_name("property")
    if obj is None or prop is None or obj.type != "identifier":
        return False
    return (core._get_text(obj), core._get_text(prop)) in _STATIC_ARRAY_FACTORIES


def _is_non_object_expr(core, node) -> bool:
    from .core import _unwrap_expr_wrappers

    expr = _unwrap_expr_wrappers(node)
    if expr is None:
        return False
    if expr.type in _NON_OBJECT_LITERAL_TYPES:
        return True
    if expr.type == "new_expression":
        ctor = _unwrap_expr_wrappers(expr.child_by_field_name("constructor"))
        return (
            ctor is not None
            and ctor.type == "identifier"
            and core._get_text(ctor) in _ARRAY_CTORS
        )
    return expr.type == "call_expression" and _is_non_object_call(core, expr)


def _shadow_pattern_for_node(node):
    if node.type in _FUNCTION_SCOPES:
        return node.child_by_field_name("parameters") or node.child_by_field_name(
            "parameter"
        )
    if node.type == "catch_clause":
        return node.child_by_field_name("parameter")
    if node.type == "for_in_statement" and node.child_by_field_name("kind") is not None:
        return node.child_by_field_name("left")
    return None


def _record_non_object_node(
    core, scopes, node, scope_ids: tuple[int, int, int]
) -> None:
    from .core import _pattern_bound_identifiers

    block_id, next_block, func_id = scope_ids
    if node.type == "variable_declarator":
        parent = node.parent
        owner = (
            func_id
            if parent is not None and parent.type == "variable_declaration"
            else block_id
        )
        pattern = node.child_by_field_name("name")
        non_obj = (
            pattern is not None
            and pattern.type == "identifier"
            and _is_non_object_expr(core, node.child_by_field_name("value"))
        )
        bucket = scopes.setdefault(owner, {})
        for ident in _pattern_bound_identifiers(pattern):
            name = core._get_text(ident)
            bucket[name] = False if name in bucket else non_obj
        return
    pattern = _shadow_pattern_for_node(node)
    if pattern is not None:
        bucket = scopes.setdefault(next_block, {})
        for ident in _pattern_bound_identifiers(pattern):
            bucket[core._get_text(ident)] = False


def _reassignment_target(node):
    if node.type in {"assignment_expression", "augmented_assignment_expression"}:
        return node.child_by_field_name("left")
    if node.type == "for_in_statement" and node.child_by_field_name("kind") is None:
        return node.child_by_field_name("left")
    if node.type == "update_expression":
        return node.child_by_field_name("argument")
    return None


def _clear_scoped_non_object(core, scopes, ident) -> None:
    from .core import _CONST_SCOPE_NODES

    name = core._get_text(ident)
    curr = ident.parent
    while curr is not None:
        if curr.type in _CONST_SCOPE_NODES:
            bucket = scopes.get(curr.id)
            if bucket is not None and name in bucket:
                bucket[name] = False
                return
        curr = curr.parent


def build_non_object_binding_scopes(core) -> dict[int, dict[str, bool]]:
    """Track non-reassigned lexical bindings initialized to array/scalar literals."""
    from .core import _CONST_SCOPE_NODES, _pattern_bound_identifiers

    scopes: dict[int, dict[str, bool]] = {}
    if core.root_node is None:
        return scopes
    nodes = []
    root_id = core.root_node.id
    stack = [(core.root_node, root_id, root_id)]
    while stack:
        node, block_id, func_id = stack.pop()
        nodes.append(node)
        next_block = node.id if node.type in _CONST_SCOPE_NODES else block_id
        body = (
            node.child_by_field_name("body")
            if node.type in _FUNCTION_SCOPES
            else None
        )
        _record_non_object_node(core, scopes, node, (block_id, next_block, func_id))
        stack.extend(
            (child, next_block, _child_func_scope_id(node, child, body, func_id))
            for child in reversed(node.named_children)
        )
    for node in nodes:
        targets = _reassignment_target(node)
        if targets is not None:
            for ident in _pattern_bound_identifiers(targets):
                _clear_scoped_non_object(core, scopes, ident)
    return scopes


def _is_known_non_object_receiver(core, obj_node, non_object_scopes) -> bool:
    from .core import _CONST_SCOPE_NODES, _unwrap_expr_wrappers

    obj = _unwrap_expr_wrappers(obj_node)
    if obj is None:
        return False
    if _is_non_object_expr(core, obj):
        return True
    if obj.type != "identifier":
        return False
    name = core._get_text(obj)
    curr = obj.parent
    while curr is not None:
        if curr.type in _CONST_SCOPE_NODES:
            bucket = non_object_scopes.get(curr.id)
            if bucket is not None and name in bucket:
                return bucket[name]
        curr = curr.parent
    return False


def is_computed_callable_subscript(
    core, sub_node, non_object_scopes, local_scopes: dict[int, set[str]] | None = None
) -> bool:
    """Whether a dynamic subscript ``obj[k]`` is invoked as a callable."""
    del local_scopes
    from .ts_computed_calls import get_computed_callable_index

    return get_computed_callable_index(core).is_callable_subscript(
        core, sub_node, non_object_scopes
    )
