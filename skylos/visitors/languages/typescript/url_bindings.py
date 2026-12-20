"""Lexically scoped URL binding resolution and mutation tracking for TS/JS."""

from __future__ import annotations

from dataclasses import dataclass, field

from skylos.core.js_ast import call_arguments

_MAX_URL_EXPR_STEPS = 2048
_URL_MUTABLE_PROPS = frozenset(
    {
        "href",
        "pathname",
        "host",
        "hostname",
        "protocol",
        "port",
        "username",
        "password",
    }
)
_LOOP_NODES = frozenset(
    {"for_statement", "for_in_statement", "while_statement", "do_statement"}
)
_OBJECT_MUTATOR_PAIRS = frozenset(
    {
        ("Object", "assign"),
        ("Object", "defineProperty"),
        ("Object", "defineProperties"),
        ("Reflect", "set"),
        ("Reflect", "defineProperty"),
    }
)
_FUNCTIONS = frozenset(
    {
        "function_declaration",
        "function_expression",
        "generator_function_declaration",
        "generator_function",
        "arrow_function",
        "method_definition",
    }
)
_BLOCKS = frozenset(
    {
        "statement_block",
        "catch_clause",
        "for_statement",
        "for_in_statement",
        "switch_body",
    }
)
_OUTER_DECLS = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "class_declaration",
        "abstract_class_declaration",
        "enum_declaration",
        "internal_module",
    }
)
_CLASS_SCOPES = frozenset({"class", "class_declaration", "abstract_class_declaration"})
_URL_HREF_PROPS = frozenset({"href", "pathname"})


@dataclass(eq=False)
class _UrlScope:
    parent: _UrlScope | None
    function: bool = False
    bindings: dict[str, list[_UrlBinding]] = field(default_factory=dict)


@dataclass(eq=False)
class _UrlBinding:
    scope: _UrlScope
    name: str
    kind: str
    value_node: object | None = None
    prop_name: str | None = None
    reassigned: bool = False
    mutated_at: int | None = None
    resolved: tuple[str, str] | None = None
    origin_new_expr_id: int | None = None

    @property
    def mutated(self) -> bool:
        return self.mutated_at is not None

    @property
    def invalidated(self) -> bool:
        return self.reassigned or self.mutated_at is not None

    def record_mutation(self, byte_pos: int) -> None:
        if self.mutated_at is None or byte_pos < self.mutated_at:
            self.mutated_at = byte_pos


def _hoist_function_scope(scope: _UrlScope) -> _UrlScope:
    owner = scope
    while owner.parent is not None and not owner.function:
        owner = owner.parent
    return owner


def _step_url_call(core, expr):
    from .core import _unwrap_expr_wrappers

    fn = _unwrap_expr_wrappers(expr.child_by_field_name("function"))
    args = call_arguments(expr.child_by_field_name("arguments"))
    if core._is_zero_arg_to_string(fn, args):
        return fn.child_by_field_name("object"), False, True
    if len(args) == 1 and core._is_string_converter(fn):
        return args[0], True, True
    return None


def _step_url_wrapper(core, expr, allow_href: bool):
    """Peel one ``.href`` / ``.pathname`` / ``.toString()`` / ``String(...)`` wrapper."""
    if not allow_href:
        return None
    if expr.type == "member_expression":
        prop = expr.child_by_field_name("property")
        if prop is None or core._get_text(prop) not in _URL_HREF_PROPS:
            return None
        return expr.child_by_field_name("object"), False, True
    if expr.type == "subscript_expression":
        key = core._static_subscript_string(expr.child_by_field_name("index"))
        if key not in _URL_HREF_PROPS:
            return None
        return expr.child_by_field_name("object"), False, True
    if expr.type == "call_expression":
        return _step_url_call(core, expr)
    return None


def _find_origin_new_expr_id(core, node) -> int | None:
    """Iteratively unwrap URL-producing wrappers to locate a ``new URL(...)`` node."""
    from .core import _unwrap_expr_wrappers

    current = node
    allow_href = True
    for _ in range(_MAX_URL_EXPR_STEPS):
        expr = _unwrap_expr_wrappers(current)
        if expr is None:
            return None
        if expr.type == "new_expression":
            return expr.id if core._new_url_import_source(expr) else None
        step = _step_url_wrapper(core, expr, allow_href)
        if step is None:
            return None
        current, allow_href, _becomes = step
    return None


def _object_pattern_prop_key(core, key_node) -> str | None:
    if key_node is None:
        return None
    if key_node.type in {"property_identifier", "shorthand_property_identifier_pattern"}:
        return core._get_text(key_node)
    if key_node.type == "string":
        return core._static_string_literal(key_node)
    return None


def _destructured_url_props(core, pattern) -> dict[int, str]:
    """Map identifier node IDs in ``{ href, href: link }`` to property names."""
    if pattern is None or pattern.type != "object_pattern":
        return {}
    found: dict[int, str] = {}
    for child in pattern.named_children:
        if child.type == "shorthand_property_identifier_pattern":
            name = core._get_text(child)
            if name in _URL_HREF_PROPS:
                found[child.id] = name
        elif child.type == "pair_pattern":
            key = _object_pattern_prop_key(core, child.child_by_field_name("key"))
            val = child.child_by_field_name("value")
            if key in _URL_HREF_PROPS and val is not None and val.type == "identifier":
                found[val.id] = key
    return found


def _is_mutable_url_member(core, target) -> bool:
    if target.type == "member_expression":
        prop = target.child_by_field_name("property")
        return prop is not None and core._get_text(prop) in _URL_MUTABLE_PROPS
    key = core._static_subscript_string(target.child_by_field_name("index"))
    return key is None or key in _URL_MUTABLE_PROPS


def _is_object_mutator_fn(core, fn) -> bool:
    from .core import _unwrap_expr_wrappers

    if fn is None or fn.type != "member_expression":
        return False
    owner = _unwrap_expr_wrappers(fn.child_by_field_name("object"))
    prop = fn.child_by_field_name("property")
    if owner is None or prop is None or owner.type != "identifier":
        return False
    return (core._get_text(owner), core._get_text(prop)) in _OBJECT_MUTATOR_PAIRS


class UrlBindingContext:
    """Lexical URL bindings, mutation invalidation, and iterative evaluation."""

    def __init__(self, core) -> None:
        self._core = core
        self._scopes: dict[int, _UrlScope] = {}
        self._in_loop: set[int] = set()
        self._bindings: list[_UrlBinding] = []
        self._invalidated_new_expr_ids: set[int] = set()
        if core.root_node is not None and b"URL" in core.source:
            self._build()

    @property
    def invalidated_new_expr_ids(self) -> set[int]:
        return self._invalidated_new_expr_ids

    def _add_binding(
        self,
        scope: _UrlScope,
        name: str,
        kind: str,
        *,
        value_node=None,
        prop_name: str | None = None,
        origin_new_expr_id: int | None = None,
    ) -> _UrlBinding:
        binding = _UrlBinding(
            scope=scope,
            name=name,
            kind=kind,
            value_node=value_node,
            prop_name=prop_name,
            origin_new_expr_id=origin_new_expr_id,
        )
        bucket = scope.bindings.setdefault(name, [])
        bucket.append(binding)
        if len(bucket) > 1:
            for existing in bucket:
                existing.reassigned = True
        self._bindings.append(binding)
        return binding

    def _bind_opaque_pattern(self, scope: _UrlScope, pattern) -> None:
        from .core import _pattern_bound_identifiers

        for ident in _pattern_bound_identifiers(pattern):
            self._add_binding(scope, self._core._get_text(ident), "opaque")

    def _bind_destructured(self, owner: _UrlScope, pattern, val_node) -> None:
        from .core import _pattern_bound_identifiers

        props = _destructured_url_props(self._core, pattern)
        origin_id = _find_origin_new_expr_id(self._core, val_node) if props else None
        for ident in _pattern_bound_identifiers(pattern):
            prop_name = props.get(ident.id)
            if prop_name is not None:
                self._add_binding(
                    owner,
                    self._core._get_text(ident),
                    "destructured_prop",
                    value_node=val_node,
                    prop_name=prop_name,
                    origin_new_expr_id=origin_id,
                )
            else:
                self._add_binding(owner, self._core._get_text(ident), "opaque")

    def _bind_declarator(self, node, scope: _UrlScope) -> None:
        parent = node.parent
        owner = (
            _hoist_function_scope(scope)
            if parent is not None and parent.type == "variable_declaration"
            else scope
        )
        pattern = node.child_by_field_name("name")
        val_node = node.child_by_field_name("value")
        if pattern is None or val_node is None or self._core._in_dead_branch(node):
            self._bind_opaque_pattern(owner, pattern)
            return
        if pattern.type == "identifier":
            self._add_binding(
                owner,
                self._core._get_text(pattern),
                "expr",
                value_node=val_node,
                origin_new_expr_id=_find_origin_new_expr_id(self._core, val_node),
            )
            return
        self._bind_destructured(owner, pattern, val_node)

    def _bind_name_field(self, scope: _UrlScope, node) -> None:
        name_node = node.child_by_field_name("name")
        if name_node is not None:
            self._add_binding(scope, self._core._get_text(name_node), "opaque")

    def _enter_function_scope(self, node, outer: _UrlScope) -> _UrlScope:
        scope = _UrlScope(outer, function=True)
        if node.type in {"function_expression", "generator_function"}:
            self._bind_name_field(scope, node)
        params = node.child_by_field_name("parameters") or node.child_by_field_name(
            "parameter"
        )
        self._bind_opaque_pattern(scope, params)
        return scope

    def _enter_block_scope(self, node, outer: _UrlScope) -> _UrlScope:
        fn_body = bool(
            node.parent is not None
            and node.parent.type in _FUNCTIONS
            and node.parent.child_by_field_name("body") == node
        )
        scope = _UrlScope(outer, function=fn_body)
        if node.type == "catch_clause":
            self._bind_opaque_pattern(scope, node.child_by_field_name("parameter"))
        return scope

    def _enter_scope(self, node, outer: _UrlScope) -> _UrlScope:
        if node.type in _FUNCTIONS:
            return self._enter_function_scope(node, outer)
        if node.type in _CLASS_SCOPES:
            scope = _UrlScope(outer)
            if node.type == "class":
                self._bind_name_field(scope, node)
            return scope
        if node is not self._core.root_node and node.type in _BLOCKS:
            return self._enter_block_scope(node, outer)
        return outer

    def _bind_node(self, node, scope: _UrlScope) -> None:
        if node.type == "variable_declarator":
            self._bind_declarator(node, scope)
        elif node.type == "for_in_statement":
            kind = node.child_by_field_name("kind")
            if kind is not None:
                owner = _hoist_function_scope(scope) if kind.type == "var" else scope
                self._bind_opaque_pattern(owner, node.child_by_field_name("left"))

    def _build_scopes(self) -> list:
        nodes = []
        module = _UrlScope(None, function=True)
        stack: list[tuple[object, _UrlScope, bool]] = [(self._core.root_node, module, False)]
        while stack:
            node, outer, in_loop = stack.pop()
            nodes.append(node)
            if node.type in _OUTER_DECLS:
                self._bind_name_field(outer, node)
            scope = self._enter_scope(node, outer)
            self._scopes[node.id] = scope
            next_loop = False if node.type in _FUNCTIONS else (in_loop or node.type in _LOOP_NODES)
            if next_loop:
                self._in_loop.add(node.id)
            self._bind_node(node, scope)
            stack.extend((child, scope, next_loop) for child in reversed(node.named_children))
        return nodes

    def _resolve_binding(self, ident_node) -> _UrlBinding | None:
        if ident_node is None or ident_node.type != "identifier":
            return None
        scope = self._scopes.get(ident_node.id)
        name = self._core._get_text(ident_node)
        while scope is not None:
            candidates = scope.bindings.get(name)
            if candidates:
                return candidates[0] if len(candidates) == 1 else None
            scope = scope.parent
        return None

    def _mark_pattern_reassigned(self, pattern) -> None:
        from .core import _pattern_bound_identifiers

        for ident in _pattern_bound_identifiers(pattern):
            binding = self._resolve_binding(ident)
            if binding is not None:
                binding.reassigned = True

    def _mutation_byte(self, binding: _UrlBinding, mut_node) -> int:
        mut_scope = self._scopes.get(mut_node.id)
        if (
            mut_scope is None
            or mut_node.id in self._in_loop
            or _hoist_function_scope(mut_scope) is not _hoist_function_scope(binding.scope)
        ):
            return 0
        return mut_node.start_byte

    def _check_member_mutation(self, left, stmt_node) -> None:
        from .core import _unwrap_expr_wrappers

        target = _unwrap_expr_wrappers(left)
        if target is None or target.type not in {"member_expression", "subscript_expression"}:
            return
        obj = _unwrap_expr_wrappers(target.child_by_field_name("object"))
        if obj is None or obj.type != "identifier" or not _is_mutable_url_member(self._core, target):
            return
        binding = self._resolve_binding(obj)
        if binding is not None:
            binding.record_mutation(self._mutation_byte(binding, stmt_node))

    def _check_call_mutation(self, node) -> None:
        from .core import _unwrap_expr_wrappers

        fn = _unwrap_expr_wrappers(node.child_by_field_name("function"))
        args = call_arguments(node.child_by_field_name("arguments"))
        if args and _is_object_mutator_fn(self._core, fn):
            binding = self._resolve_binding(_unwrap_expr_wrappers(args[0]))
            if binding is not None:
                binding.record_mutation(self._mutation_byte(binding, node))

    def _scan_mutations_and_reassignments(self, nodes: list) -> None:
        for node in nodes:
            if self._core._in_dead_branch(node):
                continue
            if node.type in {"assignment_expression", "augmented_assignment_expression"}:
                left = node.child_by_field_name("left")
                self._mark_pattern_reassigned(left)
                self._check_member_mutation(left, node)
            elif node.type == "for_in_statement" and node.child_by_field_name("kind") is None:
                self._mark_pattern_reassigned(node.child_by_field_name("left"))
            elif node.type == "update_expression":
                binding = self._resolve_binding(node.child_by_field_name("argument"))
                if binding is not None:
                    binding.reassigned = True
            elif node.type == "call_expression":
                self._check_call_mutation(node)

    def _propagate_alias_mutation_pass(self) -> bool:
        from .core import _unwrap_expr_wrappers

        changed = False
        for binding in self._bindings:
            if binding.mutated_at is None or binding.kind != "expr":
                continue
            val = _unwrap_expr_wrappers(binding.value_node)
            target = self._resolve_binding(val)
            if target is None:
                continue
            same_fn = _hoist_function_scope(binding.scope) is _hoist_function_scope(target.scope)
            propagated = binding.mutated_at if same_fn else 0
            if target.mutated_at is None or propagated < target.mutated_at:
                target.mutated_at = propagated
                changed = True
        return changed

    def _resolve_single_binding(self, binding: _UrlBinding) -> tuple[str, str] | None:
        if binding.kind == "expr":
            return self.eval_expr(binding.value_node, allow_href=True)
        if binding.kind == "destructured_prop":
            base = self.eval_expr(binding.value_node, allow_href=False, snapshot=True)
            if base is not None and base[0] == "url":
                return ("href", base[1])
        return None

    def _resolve_candidates(self) -> None:
        max_passes = min(len(self._bindings) + 1, 64)
        for _ in range(max_passes):
            changed = False
            for binding in self._bindings:
                if binding.reassigned or binding.resolved is not None or binding.kind == "opaque":
                    continue
                resolved = self._resolve_single_binding(binding)
                if resolved is not None:
                    binding.resolved = resolved
                    changed = True
            if not changed:
                break

    def _build(self) -> None:
        nodes = self._build_scopes()
        self._scan_mutations_and_reassignments(nodes)
        for _ in range(min(len(self._bindings) + 1, 64)):
            if not self._propagate_alias_mutation_pass():
                break
        self._resolve_candidates()
        self._invalidated_new_expr_ids = {
            binding.origin_new_expr_id
            for binding in self._bindings
            if binding.invalidated and binding.origin_new_expr_id is not None
        }

    def _binding_valid_at(self, binding: _UrlBinding, expr, *, snapshot: bool) -> bool:
        if binding.reassigned:
            return False
        if binding.mutated_at is None:
            return True
        if not snapshot or expr.id in self._in_loop:
            return False
        read_scope = self._scopes.get(expr.id)
        if read_scope is None or _hoist_function_scope(read_scope) is not _hoist_function_scope(binding.scope):
            return False
        return expr.end_byte < binding.mutated_at

    def _eval_binding_url(
        self, expr, *, allow_href: bool, need_href: bool, snapshot: bool
    ) -> tuple[str, str] | None:
        binding = self._resolve_binding(expr)
        if binding is None or binding.resolved is None:
            return None
        if not self._binding_valid_at(binding, expr, snapshot=snapshot or need_href):
            return None
        kind, spec = binding.resolved
        if kind == "href" and not allow_href:
            return None
        return ("href" if need_href else kind, spec)

    def _eval_leaf_url(
        self, expr, *, allow_href: bool, need_href: bool, snapshot: bool
    ) -> tuple[str, str] | None:
        if expr.type == "new_expression":
            spec = self._core._new_url_import_source(expr)
            return ("href" if need_href else "url", spec) if spec else None
        return self._eval_binding_url(
            expr, allow_href=allow_href, need_href=need_href, snapshot=snapshot
        )

    def eval_expr(
        self, node, *, allow_href: bool = True, snapshot: bool = False
    ) -> tuple[str, str] | None:
        """Iteratively evaluate a URL / href expression without recursion."""
        from .core import _unwrap_expr_wrappers

        current = node
        need_href = False
        for _ in range(_MAX_URL_EXPR_STEPS):
            expr = _unwrap_expr_wrappers(current)
            if expr is None:
                return None
            if expr.type in {"new_expression", "identifier"}:
                return self._eval_leaf_url(
                    expr, allow_href=allow_href, need_href=need_href, snapshot=snapshot
                )
            step = _step_url_wrapper(self._core, expr, allow_href)
            if step is None:
                return None
            current, allow_href, becomes_href = step
            need_href = need_href or becomes_href
        return None
