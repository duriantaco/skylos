"""Lexically scoped URL binding resolution and mutation tracking for TS/JS."""

from __future__ import annotations

from dataclasses import dataclass, field

from skylos.core.js_ast import call_arguments

from .url_mutations import (
    _MAX_URL_EXPR_STEPS,
    _URL_HREF_PROPS,
    UrlMutation,
    destructured_url_props,
    evaluate_mutated_url_specs,
    evaluate_mutated_url_specs_range,
    find_origin_new_expr_id,
    is_conditional_mutation,
    is_object_mutator_fn,
    mutable_url_prop_name,
    step_url_wrapper,
)
from .url_scope_timing import UrlTimingIndex, _hoist_fn_scope as _hoist_function_scope

_LOOP_NODES = frozenset(
    {"for_statement", "for_in_statement", "while_statement", "do_statement"}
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


@dataclass(eq=False)
class _UrlScope:
    parent: _UrlScope | None
    function: bool = False
    node_id: int | None = None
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
    mutations: list[UrlMutation] = field(default_factory=list)
    alias_of: _UrlBinding | None = None
    resolved_all: tuple[tuple[str, str], ...] = ()
    origin_new_expr_id: int | None = None
    decl_byte: int = 0
    in_loop: bool = False

    @property
    def resolved(self) -> tuple[str, str] | None:
        return self.resolved_all[0] if self.resolved_all else None

    def root_binding(self) -> _UrlBinding:
        curr = self
        seen: set[int] = set()
        while curr.alias_of is not None and id(curr) not in seen:
            seen.add(id(curr))
            curr = curr.alias_of
        return curr

    @property
    def mutated(self) -> bool:
        return self.mutated_at is not None

    @property
    def invalidated(self) -> bool:
        return self.reassigned or self.mutated_at is not None

    def record_mutation(self, mutation: UrlMutation) -> None:
        self.mutations.append(mutation)
        if self.mutated_at is None or mutation.byte_pos < self.mutated_at:
            self.mutated_at = mutation.byte_pos


class UrlBindingContext:
    """Lexical URL bindings, mutation invalidation, and iterative evaluation."""

    def __init__(self, core) -> None:
        self._core = core
        self._scopes: dict[int, _UrlScope] = {}
        self._in_loop: set[int] = set()
        self._bindings: list[_UrlBinding] = []
        self._invalidated_new_expr_ids: set[int] = set()
        self._timing: UrlTimingIndex | None = None
        self._timeline_cache: dict[tuple[int, str], tuple[list[int], list[tuple[str, ...]]]] = {}
        self._timeline_in_progress: set[tuple[int, str]] = set()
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
        decl_byte: int = 0,
        in_loop: bool = False,
    ) -> _UrlBinding:
        binding = _UrlBinding(
            scope=scope,
            name=name,
            kind=kind,
            value_node=value_node,
            prop_name=prop_name,
            origin_new_expr_id=origin_new_expr_id,
            decl_byte=decl_byte,
            in_loop=in_loop,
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

    def _bind_destructured(self, owner: _UrlScope, pattern, val_node, *, decl_byte: int, in_loop: bool) -> None:
        from .core import _pattern_bound_identifiers

        props = destructured_url_props(self._core, pattern)
        origin_id = find_origin_new_expr_id(self._core, val_node) if props else None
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
                    decl_byte=decl_byte,
                    in_loop=in_loop,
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
        in_loop = node.id in self._in_loop
        if pattern.type == "identifier":
            self._add_binding(
                owner,
                self._core._get_text(pattern),
                "expr",
                value_node=val_node,
                origin_new_expr_id=find_origin_new_expr_id(self._core, val_node),
                decl_byte=val_node.end_byte,
                in_loop=in_loop,
            )
            return
        self._bind_destructured(owner, pattern, val_node, decl_byte=val_node.end_byte, in_loop=in_loop)

    def _bind_name_field(self, scope: _UrlScope, node) -> None:
        name_node = node.child_by_field_name("name")
        if name_node is not None:
            self._add_binding(scope, self._core._get_text(name_node), "opaque")

    def _enter_function_scope(self, node, outer: _UrlScope) -> _UrlScope:
        scope = _UrlScope(outer, function=True, node_id=node.id)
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
        scope = _UrlScope(outer, function=fn_body, node_id=node.id)
        if node.type == "catch_clause":
            self._bind_opaque_pattern(scope, node.child_by_field_name("parameter"))
        return scope

    def _enter_scope(self, node, outer: _UrlScope) -> _UrlScope:
        if node.type in _FUNCTIONS:
            return self._enter_function_scope(node, outer)
        if node.type in _CLASS_SCOPES:
            scope = _UrlScope(outer, node_id=node.id)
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
        module = _UrlScope(None, function=True, node_id=self._core.root_node.id)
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

    def _mutation_timing(self, binding: _UrlBinding, mut_node) -> tuple[int, bool]:
        if self._timing is not None:
            return self._timing.mutation_timing(binding, mut_node)
        mut_scope = self._scopes.get(mut_node.id)
        if (
            mut_scope is None
            or mut_node.id in self._in_loop
            or _hoist_function_scope(mut_scope) is not _hoist_function_scope(binding.scope)
        ):
            return 0, False
        return mut_node.start_byte, True

    def _build_member_mutation(
        self, binding: _UrlBinding, prop_name: str | None, stmt_node
    ) -> UrlMutation:
        byte_pos, ordered = self._mutation_timing(binding, stmt_node)
        op_node = stmt_node.child_by_field_name("operator")
        op = self._core._get_text(op_node) if op_node is not None else "="
        if op not in {"=", "+="} or prop_name not in _URL_HREF_PROPS:
            op = "opaque"
        rhs = stmt_node.child_by_field_name("right") if op != "opaque" else None
        conditional = is_conditional_mutation(stmt_node, binding.scope.node_id)
        return UrlMutation(byte_pos, prop_name, op, rhs, conditional, ordered)

    def _check_member_mutation(self, left, stmt_node) -> None:
        from .core import _unwrap_expr_wrappers

        target = _unwrap_expr_wrappers(left)
        if target is None or target.type not in {"member_expression", "subscript_expression"}:
            return
        obj = _unwrap_expr_wrappers(target.child_by_field_name("object"))
        is_mutable, prop_name = mutable_url_prop_name(self._core, target)
        if not is_mutable or obj is None or obj.type != "identifier":
            return
        binding = self._resolve_binding(obj)
        if binding is not None:
            binding.record_mutation(self._build_member_mutation(binding, prop_name, stmt_node))

    def _check_call_mutation(self, node) -> None:
        from .core import _unwrap_expr_wrappers

        fn = _unwrap_expr_wrappers(node.child_by_field_name("function"))
        args = call_arguments(node.child_by_field_name("arguments"))
        if args and is_object_mutator_fn(self._core, fn):
            binding = self._resolve_binding(_unwrap_expr_wrappers(args[0]))
            if binding is not None:
                byte_pos, ordered = self._mutation_timing(binding, node)
                conditional = is_conditional_mutation(node, binding.scope.node_id)
                binding.record_mutation(
                    UrlMutation(byte_pos, None, "opaque", None, conditional, ordered)
                )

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

    def _propagate_alias_mutations(self, binding: _UrlBinding) -> None:
        root = binding.root_binding()
        if root is binding or not binding.mutations:
            return
        same_fn = _hoist_function_scope(binding.scope) is _hoist_function_scope(root.scope)
        for mut in binding.mutations:
            root.record_mutation(
                mut if same_fn else UrlMutation(0, None, "opaque", None, False, False)
            )

    def _link_url_aliases(self) -> None:
        from .core import _unwrap_expr_wrappers

        for binding in self._bindings:
            if binding.reassigned or binding.kind != "expr":
                continue
            target = self._resolve_binding(_unwrap_expr_wrappers(binding.value_node))
            if target is not None and target is not binding and not target.reassigned:
                binding.alias_of = target
        for binding in self._bindings:
            self._propagate_alias_mutations(binding)

    def _resolve_single_binding(self, binding: _UrlBinding) -> tuple[tuple[str, str], ...]:
        if binding.alias_of is not None:
            return binding.root_binding().resolved_all
        if binding.kind == "expr":
            return tuple(self.eval_expr_all(binding.value_node, allow_href=True, snapshot=True))
        if binding.kind == "destructured_prop":
            bases = self.eval_expr_all(binding.value_node, allow_href=False, snapshot=True)
            return tuple(("href", spec) for kind, spec in bases if kind == "url")
        return ()

    def _resolve_direct_new_urls(self) -> None:
        from .core import _unwrap_expr_wrappers

        for binding in self._bindings:
            if binding.reassigned or binding.kind != "expr":
                continue
            val = _unwrap_expr_wrappers(binding.value_node)
            if val is not None and val.type == "new_expression":
                resolved = self._resolve_single_binding(binding)
                if resolved:
                    binding.resolved_all = resolved

    def _resolve_candidates(self) -> None:
        self._resolve_direct_new_urls()
        max_passes = min(len(self._bindings) + 1, 64)
        for _ in range(max_passes):
            changed = False
            for binding in self._bindings:
                if binding.reassigned or binding.resolved_all or binding.kind == "opaque":
                    continue
                resolved = self._resolve_single_binding(binding)
                if resolved:
                    binding.resolved_all = resolved
                    changed = True
            if not changed:
                break

    def _build(self) -> None:
        nodes = self._build_scopes()
        self._timing = UrlTimingIndex(self, nodes)
        self._scan_mutations_and_reassignments(nodes)
        self._link_url_aliases()
        self._resolve_candidates()
        self._invalidated_new_expr_ids = {
            binding.origin_new_expr_id
            for binding in self._bindings
            if (binding.invalidated or binding.root_binding().invalidated)
            and binding.origin_new_expr_id is not None
        }

    def _active_binding_entries(
        self, expr, *, allow_href: bool
    ) -> tuple[_UrlBinding, list[tuple[str, str]]] | None:
        binding = self._resolve_binding(expr)
        if binding is None or binding.reassigned or not binding.resolved_all:
            return None
        root = binding.root_binding()
        if root.reassigned:
            return None
        entries = [
            (kind, spec)
            for kind, spec in binding.resolved_all
            if allow_href or kind != "href"
        ]
        return (root, entries) if entries else None

    def _can_order_mutations_at(self, root: _UrlBinding, expr, *, snapshot: bool) -> bool:
        if not snapshot or expr.id in self._in_loop:
            return False
        read_scope = self._scopes.get(expr.id)
        return (
            read_scope is not None
            and _hoist_function_scope(read_scope) is _hoist_function_scope(root.scope)
        )

    def _eval_mutated_specs_at(self, root: _UrlBinding, spec: str, expr) -> list[str]:
        if self._can_order_mutations_at(root, expr, snapshot=True):
            return evaluate_mutated_url_specs(
                self._core, spec, root.mutations, root, expr.end_byte, self
            )
        if self._timing is None:
            return []
        closure = self._timing.closure_read_timing(root, expr)
        if closure is None:
            return []
        mode, payload = closure
        if mode == "calls":
            specs: list[str] = []
            for call_byte in payload:
                specs.extend(
                    evaluate_mutated_url_specs(
                        self._core, spec, root.mutations, root, call_byte, self
                    )
                )
            return list(dict.fromkeys(specs))
        return evaluate_mutated_url_specs_range(
            self._core, spec, root.mutations, root, payload, self
        )

    def _eval_binding_urls(
        self, expr, *, allow_href: bool, need_href: bool, snapshot: bool
    ) -> list[tuple[str, str]]:
        info = self._active_binding_entries(expr, allow_href=allow_href)
        if info is None:
            return []
        root, entries = info
        results: list[tuple[str, str]] = []
        for kind, spec in entries:
            out_kind = "href" if need_href else kind
            if kind == "href" or not root.mutations:
                results.append((out_kind, spec))
            elif snapshot or need_href:
                results.extend(
                    (out_kind, s) for s in self._eval_mutated_specs_at(root, spec, expr)
                )
        return list(dict.fromkeys(results))

    def _eval_leaf_urls(
        self, expr, *, allow_href: bool, need_href: bool, snapshot: bool
    ) -> list[tuple[str, str]]:
        if expr.type == "new_expression":
            spec = self._core._new_url_import_source(expr)
            return [("href" if need_href else "url", spec)] if spec else []
        return self._eval_binding_urls(
            expr, allow_href=allow_href, need_href=need_href, snapshot=snapshot
        )

    def eval_expr_all(
        self, node, *, allow_href: bool = True, snapshot: bool = False
    ) -> list[tuple[str, str]]:
        """Iteratively evaluate a URL / href expression to all reachable specifiers."""
        from .core import _unwrap_expr_wrappers

        current = node
        need_href = False
        for _ in range(_MAX_URL_EXPR_STEPS):
            expr = _unwrap_expr_wrappers(current)
            if expr is None:
                return []
            if expr.type in {"new_expression", "identifier"}:
                return self._eval_leaf_urls(
                    expr, allow_href=allow_href, need_href=need_href, snapshot=snapshot
                )
            step = step_url_wrapper(self._core, expr, allow_href)
            if step is None:
                return []
            current, allow_href, becomes_href = step
            need_href = need_href or becomes_href
        return []

    def eval_expr(
        self, node, *, allow_href: bool = True, snapshot: bool = False
    ) -> tuple[str, str] | None:
        """Iteratively evaluate a URL / href expression without recursion."""
        results = self.eval_expr_all(node, allow_href=allow_href, snapshot=snapshot)
        return results[0] if results else None
