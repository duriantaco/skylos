"""Lexical binding and class-hierarchy receiver index for TS private members."""

from __future__ import annotations

from collections import defaultdict

from skylos.core.js_ast import iter_import_clause_bindings, string_literal_value

from ._pattern_imports import node_text as _text
from .core import dead_branch_node
from .namespace_references import _pattern_names
from .ts_private_graph import (
    _CLASS_NODES,
    _FUNCTION_SCOPE_NODES,
    _WRAPPER_EXPRS,
    BindingKey,
    ClassRef,
    TsFileClassContext,
    ValNode,
    _cjs_destructured_entries,
    _cjs_require_specifier,
    _expand_expr_leaves,
    _import_clause_spec,
    _is_async_fn,
    _iter_extends_clauses,
    _iter_return_exprs,
    _LexScope,
    _literal_key,
    _member_prop_name,
    _private_member_names_of_class,
    _unwrap_expr,
    anon_class_name,
    propagate_graph_values,
)

__all__ = [
    "_CLASS_NODES",
    "_WRAPPER_EXPRS",
    "ClassRef",
    "TsFileClassContext",
    "_iter_extends_clauses",
    "_literal_key",
    "_unwrap_expr",
    "build_ts_file_class_context",
    "propagate_graph_values",
]

_BLOCK_SCOPE_NODES = frozenset(
    {"statement_block", "module", "internal_module", "namespace_body", "switch_body", "for_statement", "for_in_statement", "catch_clause"}
)
_REBOUND_THIS_FUNCTIONS = frozenset(
    {"function_declaration", "generator_function_declaration", "function_expression", "generator_function"}
)
_OUTER_UNKNOWN_DECLS = frozenset(
    {"generator_function_declaration", "enum_declaration", "internal_module", "module"}
)
_LOCAL_FN_EXPRS = frozenset({"arrow_function", "function_expression"})
_PATTERN_ASSIGN_NODES = frozenset({"object_pattern", "array_pattern"})


class _LexicalIndexBuilder:
    def __init__(self, root_node, source: bytes) -> None:
        self.root_node = root_node
        self.source = source
        self.next_scope_id = 0
        self.root_scope: _LexScope | None = None
        self.node_scopes: dict[int, _LexScope] = {}
        self.node_owners: dict[int, ClassRef | None] = {}
        self.class_ref_by_node: dict[int, ClassRef] = {}
        self.class_nodes: dict[ClassRef, tuple[object, _LexScope]] = {}
        self.local_classes: set[ClassRef] = set()
        self.private_local_classes: set[ClassRef] = set()
        self.local_private_member_names: set[str] = set()
        self.namespace_imports: dict[BindingKey, str] = {}
        self.imported_bindings: dict[BindingKey, tuple[str, str]] = {}
        self.ctor_edges: dict[BindingKey, set[BindingKey]] = defaultdict(set)
        self.own_ctors: dict[BindingKey, set[ClassRef]] = defaultdict(set)
        self.val_edges: dict[ValNode, set[ValNode]] = defaultdict(set)
        self.own_vals: dict[ValNode, set[ClassRef]] = defaultdict(set)
        self.val_from_ctor: dict[ValNode, set[BindingKey]] = defaultdict(set)
        self.unknown_vals: set[ValNode] = set()
        self.unknown_ctors: set[BindingKey] = set()
        self.fn_body_nodes: list[tuple[BindingKey, object]] = []
        self.var_inits: list[tuple[BindingKey, object | None, _LexScope, ClassRef | None]] = []
        self.reassignments: list[tuple[str, object | None, object | None, _LexScope, ClassRef | None]] = []

    def _new_scope(self, parent: _LexScope | None, *, is_function: bool) -> _LexScope:
        scope = _LexScope(self.next_scope_id, parent, is_function)
        self.next_scope_id += 1
        return scope

    @staticmethod
    def _hoist_scope(scope: _LexScope, *, is_var: bool) -> _LexScope:
        curr = scope
        while is_var and curr.parent is not None and not curr.is_function:
            curr = curr.parent
        return curr

    def _bind_node_unknown(self, scope: _LexScope, name_node) -> None:
        if name_node is not None and (name := _text(name_node, self.source)):
            key = scope.bindings.setdefault(name, (scope.scope_id, name))
            self.unknown_vals.add(("val", key))
            self.unknown_vals.add(("ret", key))
            self.unknown_ctors.add(key)

    def _bind_pattern_unknown(self, scope: _LexScope, pattern) -> None:
        if pattern is None:
            return
        for ident in _pattern_names(pattern):
            self._bind_node_unknown(scope, ident)

    def _register_class_ref(self, cls_node, cls_name: str, outer: _LexScope) -> ClassRef:
        if (existing := self.class_ref_by_node.get(cls_node.id)) is not None:
            return existing
        cls_ref: ClassRef = ("local", cls_node.start_byte, cls_node.end_byte, cls_name or anon_class_name(cls_node))
        self.class_ref_by_node[cls_node.id] = cls_ref
        self.class_nodes[cls_ref] = (cls_node, outer)
        self.local_classes.add(cls_ref)
        if priv_names := _private_member_names_of_class(cls_node, self.source):
            self.private_local_classes.add(cls_ref)
            self.local_private_member_names.update(priv_names)
        return cls_ref

    def _bind_class(self, scope: _LexScope, name: str, cls_ref: ClassRef) -> BindingKey:
        key = scope.bindings.setdefault(name, (scope.scope_id, name))
        self.own_ctors[key].add(cls_ref)
        self.own_vals[("val", key)].add(cls_ref)
        self.unknown_vals.add(("ret", key))
        return key

    def _bind_imported(
        self, outer: _LexScope, local: str, spec: str | None, imported: str, kind: str
    ) -> BindingKey:
        key = outer.bindings.setdefault(local, (outer.scope_id, local))
        self.unknown_vals.add(("val", key))
        self.unknown_vals.add(("ret", key))
        if kind == "namespace" and spec:
            self.namespace_imports[key] = spec
            self.unknown_ctors.add(key)
        elif kind in {"named", "default"} and imported and spec:
            self.own_ctors[key].add(("imp", spec, imported))
            self.imported_bindings[key] = (spec, imported)
        elif kind == "named" and imported:
            self.own_ctors[key].add(("ext", imported))
        else:
            self.unknown_ctors.add(key)
        return key

    def _record_import_clause(self, node, outer: _LexScope) -> None:
        spec, stmt_type_only = _import_clause_spec(node, self.source)
        for item in iter_import_clause_bindings(self.source, node):
            if item.local:
                kind = "opaque" if (stmt_type_only or item.type_only) else item.kind
                self._bind_imported(outer, item.local, spec, item.imported, kind)

    def _record_import_require(self, node, outer: _LexScope) -> None:
        ident = next((c for c in node.named_children if c.type == "identifier"), None)
        if ident is None or not (local := _text(ident, self.source)):
            return
        src_node = node.child_by_field_name("source")
        spec = string_literal_value(self.source, src_node) if src_node is not None else None
        key = self._bind_imported(outer, local, spec, "default", "default")
        if spec:
            self.namespace_imports[key] = spec

    def _record_function_decl(self, node, outer: _LexScope) -> None:
        name_node = node.child_by_field_name("name")
        if name_node is None or not (fn_name := _text(name_node, self.source)):
            return
        key = outer.bindings.setdefault(fn_name, (outer.scope_id, fn_name))
        self.unknown_vals.add(("val", key))
        self.unknown_ctors.add(key)
        if _is_async_fn(node):
            self.unknown_vals.add(("ret", key))
        else:
            self.fn_body_nodes.append((key, node))

    def _record_class_decl(self, node, outer: _LexScope) -> None:
        name_node = node.child_by_field_name("name")
        cls_name = _text(name_node, self.source) if name_node is not None else ""
        cls_ref = self._register_class_ref(node, cls_name, outer)
        if cls_name:
            self._bind_class(outer, cls_name, cls_ref)

    def _record_outer_decl(self, node, outer: _LexScope) -> None:
        ntype = node.type
        if ntype in {"class_declaration", "abstract_class_declaration"}:
            self._record_class_decl(node, outer)
        elif ntype == "function_declaration":
            self._record_function_decl(node, outer)
        elif ntype in _OUTER_UNKNOWN_DECLS:
            self._bind_node_unknown(outer, node.child_by_field_name("name"))
        elif ntype == "import_clause":
            self._record_import_clause(node, outer)
        elif ntype == "import_require_clause":
            self._record_import_require(node, outer)
        elif ntype == "import_alias":
            ident = next((c for c in node.named_children if c.type == "identifier"), None)
            self._bind_node_unknown(outer, ident)

    def _enter_scope(self, node, outer: _LexScope) -> _LexScope:
        ntype = node.type
        if ntype in _FUNCTION_SCOPE_NODES:
            fn_scope = self._new_scope(outer, is_function=True)
            if ntype in {"function_expression", "generator_function"}:
                self._bind_node_unknown(fn_scope, node.child_by_field_name("name"))
            self._bind_pattern_unknown(fn_scope, node.child_by_field_name("parameters"))
            self._bind_pattern_unknown(fn_scope, node.child_by_field_name("parameter"))
            return fn_scope
        if ntype == "class":
            cls_scope = self._new_scope(outer, is_function=False)
            name_node = node.child_by_field_name("name")
            inner_name = _text(name_node, self.source) if name_node is not None else ""
            cls_ref = self._register_class_ref(node, inner_name, outer)
            if inner_name:
                self._bind_class(cls_scope, inner_name, cls_ref)
            return cls_scope
        if ntype in _BLOCK_SCOPE_NODES:
            fn_body = bool(
                node.parent is not None
                and node.parent.type in _FUNCTION_SCOPE_NODES
                and node.parent.child_by_field_name("body") == node
            )
            blk = self._new_scope(outer, is_function=fn_body)
            if ntype == "catch_clause":
                self._bind_pattern_unknown(blk, node.child_by_field_name("parameter"))
            return blk
        return outer

    def _try_bind_cjs_require(
        self, target: _LexScope, pattern, value, scope: _LexScope
    ) -> bool:
        req_spec = _cjs_require_specifier(value, scope, self.source)
        if req_spec is None:
            return False
        if pattern.type == "identifier" and (var_name := _text(pattern, self.source)):
            key = self._bind_imported(target, var_name, req_spec, "default", "default")
            self.namespace_imports[key] = req_spec
            return True
        if pattern.type != "object_pattern":
            return False
        entries = _cjs_destructured_entries(pattern, self.source)
        bound = {ident_id for ident_id, _, _ in entries}
        for _, local, prop in entries:
            self._bind_imported(target, local, req_spec, prop, "named")
        for ident in _pattern_names(pattern):
            if ident.id not in bound:
                self._bind_node_unknown(target, ident)
        return True

    def _record_var_decl(self, node, scope: _LexScope, owner: ClassRef | None) -> None:
        is_var = node.parent is not None and node.parent.type == "variable_declaration"
        target = self._hoist_scope(scope, is_var=is_var)
        pattern = node.child_by_field_name("name")
        if pattern is None:
            return
        value = _unwrap_expr(node.child_by_field_name("value"))
        if self._try_bind_cjs_require(target, pattern, value, scope):
            return
        if pattern.type != "identifier":
            self._bind_pattern_unknown(target, pattern)
            return
        if not (var_name := _text(pattern, self.source)):
            return
        if value is not None and value.type in _CLASS_NODES:
            inner = value.child_by_field_name("name")
            cls_name = _text(inner, self.source) if inner is not None else anon_class_name(value)
            self._bind_class(target, var_name, self._register_class_ref(value, cls_name, scope))
            return
        key = target.bindings.setdefault(var_name, (target.scope_id, var_name))
        self.var_inits.append((key, value, scope, owner))

    def _record_node_effects(self, node, scope: _LexScope, owner: ClassRef | None) -> None:
        ntype = node.type
        if ntype == "variable_declarator":
            self._record_var_decl(node, scope, owner)
        elif ntype == "for_in_statement":
            kind, left = node.child_by_field_name("kind"), node.child_by_field_name("left")
            if kind is None:
                self.reassignments.append(("unknown", _unwrap_expr(left), None, scope, owner))
            else:
                self._bind_pattern_unknown(self._hoist_scope(scope, is_var=kind.type == "var"), left)
        elif ntype == "assignment_expression":
            self.reassignments.append(
                ("assign", _unwrap_expr(node.child_by_field_name("left")), _unwrap_expr(node.child_by_field_name("right")), scope, owner)
            )
        elif ntype in {"augmented_assignment_expression", "update_expression"}:
            field_name = "left" if ntype == "augmented_assignment_expression" else "argument"
            self.reassignments.append(("unknown", _unwrap_expr(node.child_by_field_name(field_name)), None, scope, owner))

    def _collect_scopes(self) -> None:
        self.root_scope = self._new_scope(None, is_function=True)
        stack: list[tuple[object, _LexScope, ClassRef | None]] = [
            (self.root_node, self.root_scope, None)
        ]
        while stack:
            node, outer, owner = stack.pop()
            if node.type == "ambient_declaration":
                continue
            self._record_outer_decl(node, outer)
            scope = self._enter_scope(node, outer)
            self.node_scopes[node.id] = scope
            self.node_owners[node.id] = owner
            self._record_node_effects(node, scope, owner)
            dead = dead_branch_node(node, self.source)
            dead_id = dead.id if dead is not None else None
            if node.type in _CLASS_NODES:
                child_owner = self.class_ref_by_node.get(node.id)
            elif node.type in _REBOUND_THIS_FUNCTIONS:
                child_owner = None
            else:
                child_owner = owner
            stack.extend((c, scope, child_owner) for c in reversed(node.named_children) if c.id != dead_id)

    def _namespace_member_ref(self, expr, scope: _LexScope) -> ClassRef | None:
        obj = _unwrap_expr(expr.child_by_field_name("object"))
        prop = _member_prop_name(expr, self.source)
        if obj is None or obj.type != "identifier" or not prop:
            return None
        obj_key = TsFileClassContext.resolve_name(scope, _text(obj, self.source))
        spec = self.namespace_imports.get(obj_key) if obj_key is not None else None
        return ("imp", spec, prop) if spec else None

    def _resolve_new_target(self, target: ValNode, new_node, scope: _LexScope) -> None:
        ctor = _unwrap_expr(new_node.child_by_field_name("constructor"))
        if ctor is None:
            self.unknown_vals.add(target)
            return
        if ctor.type == "identifier" and (ctor_name := _text(ctor, self.source)):
            ctor_key = TsFileClassContext.resolve_name(scope, ctor_name)
            if ctor_key is not None:
                self.val_from_ctor[target].add(ctor_key)
            else:
                self.own_vals[target].add(("ext", ctor_name))
            return
        if ctor.type == "member_expression" and (name := _member_prop_name(ctor, self.source)):
            self.own_vals[target].add(self._namespace_member_ref(ctor, scope) or ("ext", name))
            return
        self.unknown_vals.add(target)

    def _resolve_ident_leaf(self, target: ValNode, expr, scope: _LexScope) -> None:
        rhs_name = _text(expr, self.source)
        rhs_key = TsFileClassContext.resolve_name(scope, rhs_name) if rhs_name else None
        if rhs_key is not None:
            self.val_edges[target].add(("val", rhs_key))
        else:
            self.unknown_vals.add(target)

    def _resolve_call_leaf(self, target: ValNode, expr, scope: _LexScope) -> None:
        callee = _unwrap_expr(expr.child_by_field_name("function"))
        if callee is not None and callee.type == "identifier" and (name := _text(callee, self.source)):
            callee_key = TsFileClassContext.resolve_name(scope, name)
            if callee_key is not None:
                self.val_edges[target].add(("ret", callee_key))
                return
        self.unknown_vals.add(target)

    def _resolve_expr_leaf(
        self, target: ValNode, expr, scope: _LexScope, owner: ClassRef | None
    ) -> None:
        if expr.type == "identifier":
            self._resolve_ident_leaf(target, expr, scope)
        elif expr.type == "this":
            if owner is not None:
                self.own_vals[target].add(owner)
            else:
                self.unknown_vals.add(target)
        elif expr.type == "new_expression":
            self._resolve_new_target(target, expr, scope)
        elif expr.type == "call_expression":
            self._resolve_call_leaf(target, expr, scope)
        elif expr.type not in {"null", "undefined"}:
            self.unknown_vals.add(target)

    def _resolve_expr_into(
        self, target: ValNode, value, scope: _LexScope, owner: ClassRef | None
    ) -> None:
        leaves, hit_unknown = _expand_expr_leaves(value, self.source)
        if hit_unknown:
            self.unknown_vals.add(target)
        for expr in leaves:
            self._resolve_expr_leaf(target, expr, scope, owner)

    def _resolve_ident_assignment(self, key: BindingKey, value, scope: _LexScope) -> None:
        rhs_name = _text(value, self.source)
        rhs_key = TsFileClassContext.resolve_name(scope, rhs_name) if rhs_name else None
        if rhs_key is not None:
            self.ctor_edges[key].add(rhs_key)
            self.val_edges[("val", key)].add(("val", rhs_key))
            self.val_edges[("ret", key)].add(("ret", rhs_key))
            return
        if rhs_name:
            self.own_ctors[key].add(("ext", rhs_name))
        self.unknown_vals.add(("val", key))
        self.unknown_vals.add(("ret", key))

    def _resolve_value_assignment(
        self, key: BindingKey, value, scope: _LexScope, owner: ClassRef | None
    ) -> None:
        if value is None:
            return
        if value.type == "identifier":
            self._resolve_ident_assignment(key, value, scope)
            return
        if value.type == "member_expression" and (imp_ref := self._namespace_member_ref(value, scope)) is not None:
            self.own_ctors[key].add(imp_ref)
            self.unknown_vals.add(("val", key))
            self.unknown_vals.add(("ret", key))
            return
        self.unknown_ctors.add(key)
        if value.type in _LOCAL_FN_EXPRS:
            self.unknown_vals.add(("val", key))
            if _is_async_fn(value):
                self.unknown_vals.add(("ret", key))
            else:
                self.fn_body_nodes.append((key, value))
            return
        self.unknown_vals.add(("ret", key))
        self._resolve_expr_into(("val", key), value, scope, owner)

    def _mark_unknown_targets(self, left, scope: _LexScope) -> None:
        for ident in _pattern_names(left):
            name = _text(ident, self.source)
            key = TsFileClassContext.resolve_name(scope, name) if name else None
            if key is not None:
                self.unknown_vals.add(("val", key))
                self.unknown_vals.add(("ret", key))
                self.unknown_ctors.add(key)

    def _apply_reassignment(self, entry) -> None:
        kind, left, right, scope, owner = entry
        if left is None:
            return
        if kind == "unknown" or left.type in _PATTERN_ASSIGN_NODES:
            self._mark_unknown_targets(left, scope)
            return
        if left.type != "identifier" or not (name := _text(left, self.source)):
            return
        if (key := TsFileClassContext.resolve_name(scope, name)) is None:
            return
        if right is None:
            self.unknown_vals.add(("val", key))
            self.unknown_vals.add(("ret", key))
            self.unknown_ctors.add(key)
        else:
            self._resolve_value_assignment(key, right, scope, owner)

    def _resolve_heritage_base(self, cls_ref: ClassRef, heritage, outer: _LexScope, state: tuple) -> None:
        resolved_ctors, unknown_ctors, class_bases, unknown_bases = state
        value = _unwrap_expr(heritage.child_by_field_name("value"))
        if value is None:
            unknown_bases.add(cls_ref)
            return
        if value.type == "identifier" and (name := _text(value, self.source)):
            base_key = TsFileClassContext.resolve_name(outer, name)
            if base_key is None:
                class_bases[cls_ref].add(("ext", name))
                return
            targets = resolved_ctors.get(base_key, frozenset())
            class_bases[cls_ref].update(targets)
            if base_key in unknown_ctors or not targets:
                unknown_bases.add(cls_ref)
            return
        if value.type == "member_expression" and (name := _member_prop_name(value, self.source)):
            if (imp_ref := self._namespace_member_ref(value, outer)) is not None:
                class_bases[cls_ref].add(imp_ref)
                return
            class_bases[cls_ref].add(("ext", name))
        unknown_bases.add(cls_ref)

    def _resolve_class_bases(
        self, resolved_ctors: dict[BindingKey, frozenset[ClassRef]], unknown_ctors: set[BindingKey]
    ) -> tuple[dict[ClassRef, frozenset[ClassRef]], set[ClassRef]]:
        class_bases: dict[ClassRef, set[ClassRef]] = defaultdict(set)
        unknown_bases: set[ClassRef] = set()
        state = (resolved_ctors, unknown_ctors, class_bases, unknown_bases)
        for cls_ref, (cls_node, outer) in self.class_nodes.items():
            for heritage in _iter_extends_clauses(cls_node):
                self._resolve_heritage_base(cls_ref, heritage, outer, state)
        return {k: frozenset(v) for k, v in class_bases.items() if v}, unknown_bases

    def _seed_vals_from_ctors(
        self, resolved_ctors: dict[BindingKey, frozenset[ClassRef]], unknown_ctors: set[BindingKey]
    ) -> set[ValNode]:
        val_unknown = set(self.unknown_vals)
        for target, ctor_keys in self.val_from_ctor.items():
            for ctor_key in ctor_keys:
                targets = resolved_ctors.get(ctor_key, frozenset())
                self.own_vals[target].update(targets)
                if ctor_key in unknown_ctors or not targets:
                    val_unknown.add(target)
        return val_unknown

    def _collect_fn_returns(self) -> None:
        for fn_key, fn_node in self.fn_body_nodes:
            default_scope = self.node_scopes.get(fn_node.id)
            for ret_expr in _iter_return_exprs(fn_node, self.source):
                ret_scope = self.node_scopes.get(ret_expr.id) or default_scope
                if ret_scope is None:
                    self.unknown_vals.add(("ret", fn_key))
                    continue
                ret_owner = self.node_owners.get(ret_expr.id)
                self._resolve_expr_into(("ret", fn_key), ret_expr, ret_scope, ret_owner)

    def _partition_resolved_vals(
        self, resolved_vals: dict[ValNode, frozenset[ClassRef]]
    ) -> tuple[dict[BindingKey, frozenset[ClassRef]], dict[BindingKey, frozenset[ClassRef]]]:
        binding_classes = {k: r for (t, k), r in resolved_vals.items() if t == "val" and r}
        binding_returns = {k: r for (t, k), r in resolved_vals.items() if t == "ret" and r}
        return binding_classes, binding_returns

    def build(self) -> TsFileClassContext:
        if self.root_node is not None:
            self._collect_scopes()
        for key, value, scope, owner in self.var_inits:
            self._resolve_value_assignment(key, value, scope, owner)
        for entry in self.reassignments:
            self._apply_reassignment(entry)
        self._collect_fn_returns()
        ctor_keys = set(self.ctor_edges) | set(self.own_ctors) | self.unknown_ctors
        resolved_ctors, unknown_ctors = propagate_graph_values(
            ctor_keys, self.ctor_edges, self.own_ctors, self.unknown_ctors
        )
        class_bases, unknown_bases = self._resolve_class_bases(resolved_ctors, unknown_ctors)
        val_unknown = self._seed_vals_from_ctors(resolved_ctors, unknown_ctors)
        val_nodes = set(self.val_edges) | set(self.own_vals) | val_unknown
        resolved_vals, resolved_unknown = propagate_graph_values(
            val_nodes, self.val_edges, self.own_vals, val_unknown
        )
        binding_classes, binding_returns = self._partition_resolved_vals(resolved_vals)
        top_level = dict(self.root_scope.bindings) if self.root_scope is not None else {}
        return TsFileClassContext(
            self.source, self.node_scopes, self.node_owners, self.local_classes,
            class_bases, unknown_bases, binding_classes,
            {key for tag, key in resolved_unknown if tag == "val"},
            binding_returns,
            {key for tag, key in resolved_unknown if tag == "ret"},
            resolved_ctors, unknown_ctors,
            namespace_imports=self.namespace_imports,
            imported_bindings=self.imported_bindings,
            private_local_classes=frozenset(self.private_local_classes),
            local_private_member_names=frozenset(self.local_private_member_names),
            top_level_bindings=top_level,
        )


def build_ts_file_class_context(root_node, source: bytes) -> TsFileClassContext:
    return _LexicalIndexBuilder(root_node, source).build()
