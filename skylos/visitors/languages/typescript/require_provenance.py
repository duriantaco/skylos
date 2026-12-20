"""Provenance-based CJS ``require`` and Node ``createRequire`` shadow analysis."""

from __future__ import annotations

from dataclasses import dataclass, field

from skylos.core.js_ast import call_arguments, string_literal_value

from .require_provenance_ast import (
    _NODE_MODULE_SPECS,
    BindingInfo,
    BindingKey,
    RequireScopeCollector,
    enclosing_direct_call,
    is_ident_read,
    iter_return_exprs,
    resolve_scope_name,
    static_prop,
    unwrap_expr,
)
from .ts_private_graph import _LexScope

_LITERAL_NON_LOADERS = frozenset(
    {
        "object",
        "array",
        "string",
        "template_string",
        "number",
        "true",
        "false",
        "null",
        "undefined",
        "regex",
        "unary_expression",
    }
)
_FN_LITERAL_NODES = frozenset(
    {"arrow_function", "function_expression", "generator_function", "class"}
)


def _node_in_span(node, span: tuple[int, int] | None) -> bool:
    return span is not None and span[0] <= node.start_byte and node.end_byte <= span[1]


@dataclass
class RequireProvenance:
    """Lexical shadow map for ``require`` and proven ``createRequire`` loaders."""

    shadow_scopes: dict[int, bool] = field(default_factory=dict)
    node_scopes: dict[int, _LexScope] = field(default_factory=dict)
    proven_loaders: frozenset[BindingKey] = frozenset()

    def is_shadowed_require(self, ident_node) -> bool:
        return is_shadowed_require_at(self.shadow_scopes, ident_node)

    def is_proven_loader(self, core, ident_node) -> bool:
        if not self.proven_loaders or ident_node is None or ident_node.type != "identifier":
            return False
        scope = self.node_scopes.get(ident_node.id)
        key = resolve_scope_name(scope, core._get_text(ident_node))
        return key is not None and key in self.proven_loaders


class _RequireProvenanceAnalyzer:
    def __init__(self, core, collector: RequireScopeCollector) -> None:
        self.core = core
        self.c = collector
        self.proven_node_mod: set[BindingKey] = set()
        self.proven_cr: set[BindingKey] = set()
        self.proven_loaders: set[BindingKey] = set()

    def _is_unshadowed_require_ident(self, ident, exclude_key: BindingKey | None = None) -> bool:
        if ident is None or ident.type != "identifier" or self.core._get_text(ident) != "require":
            return False
        key = resolve_scope_name(self.c.node_scopes.get(ident.id), "require")
        if key is None:
            return True
        if key == exclude_key:
            return False
        info = self.c.bindings.get(key)
        if info is not None and _node_in_span(ident, info.init_span):
            return False
        return key in self.proven_loaders

    def _expr_is_node_module(self, expr, exclude_key: BindingKey | None = None) -> bool:
        expr = unwrap_expr(expr)
        if expr is None:
            return False
        if expr.type == "identifier":
            key = resolve_scope_name(self.c.node_scopes.get(expr.id), self.core._get_text(expr))
            return key is not None and key != exclude_key and key in self.proven_node_mod
        if expr.type != "call_expression":
            return False
        fn = unwrap_expr(expr.child_by_field_name("function"))
        if not self._expr_is_proven_loader(fn, exclude_key):
            return False
        args = call_arguments(expr.child_by_field_name("arguments"))
        return (
            len(args) == 1
            and string_literal_value(self.core.source, unwrap_expr(args[0])) in _NODE_MODULE_SPECS
        )

    def _expr_is_create_require(self, expr, exclude_key: BindingKey | None = None) -> bool:
        expr = unwrap_expr(expr)
        if expr is None:
            return False
        if expr.type == "identifier":
            key = resolve_scope_name(self.c.node_scopes.get(expr.id), self.core._get_text(expr))
            return key is not None and key != exclude_key and key in self.proven_cr
        if expr.type in {"member_expression", "subscript_expression"}:
            if static_prop(self.core, expr) == "createRequire":
                return self._expr_is_node_module(expr.child_by_field_name("object"), exclude_key)
        return False

    def _expr_is_proven_loader(self, expr, exclude_key: BindingKey | None = None) -> bool:
        expr = unwrap_expr(expr)
        if expr is None:
            return False
        if expr.type == "identifier":
            name = self.core._get_text(expr)
            if name == "require":
                return self._is_unshadowed_require_ident(expr, exclude_key)
            key = resolve_scope_name(self.c.node_scopes.get(expr.id), name)
            return key is not None and key != exclude_key and key in self.proven_loaders
        if expr.type == "call_expression":
            return self._expr_is_create_require(expr.child_by_field_name("function"), exclude_key)
        return False

    def _step_var_provenance(self, key: BindingKey, info: BindingInfo) -> bool:
        changed = False
        if info.destructured_from is not None and key not in self.proven_cr:
            rhs, prop = info.destructured_from
            if prop == "createRequire" and self._expr_is_node_module(rhs, key):
                self.proven_cr.add(key)
                changed = True
        if info.init_expr is None:
            return changed
        checks = (
            (self.proven_node_mod, self._expr_is_node_module),
            (self.proven_cr, self._expr_is_create_require),
            (self.proven_loaders, self._expr_is_proven_loader),
        )
        for bucket, predicate in checks:
            if key not in bucket and predicate(info.init_expr, key):
                bucket.add(key)
                changed = True
        return changed

    def _seed_import_provenance(self) -> None:
        for key, info in self.c.bindings.items():
            if info.reassigned:
                continue
            if info.kind == "import_node_module":
                self.proven_node_mod.add(key)
            elif info.kind == "import_create_require":
                self.proven_cr.add(key)

    def _propagate_provenance(self) -> None:
        self._seed_import_provenance()
        var_items = [
            (key, info)
            for key, info in self.c.bindings.items()
            if not info.reassigned and info.kind == "var"
        ]
        for _ in range(16):
            if not any(self._step_var_provenance(k, info) for k, info in var_items):
                break

    def _node_may_load(self, node) -> bool:
        if node.type == "import":
            return True
        if node.type != "identifier" or not is_ident_read(node):
            return False
        name = self.core._get_text(node)
        key = resolve_scope_name(self.c.node_scopes.get(node.id), name)
        if name == "require" and (key is None or key in self.proven_loaders):
            return True
        return key in (self.proven_loaders | self.proven_cr | self.proven_node_mod)

    def _fn_body_may_load(self, fn_node) -> bool:
        body = fn_node.child_by_field_name("body")
        if body is None:
            return False
        stack = [body]
        while stack:
            node = stack.pop()
            if self.core._in_dead_branch(node):
                continue
            if self._node_may_load(node):
                return True
            stack.extend(node.named_children)
        return False

    def _is_non_loader_binary(self, expr, depth: int) -> bool:
        op_node = expr.child_by_field_name("operator")
        op = self.core._get_text(op_node) if op_node is not None else ""
        if op in {"||", "??", "&&"}:
            return self._is_proven_non_loader_expr(
                expr.child_by_field_name("left"), depth + 1
            ) and self._is_proven_non_loader_expr(
                expr.child_by_field_name("right"), depth + 1
            )
        return True

    def _is_non_loader_ident(self, expr, depth: int) -> bool:
        name = self.core._get_text(expr)
        if name == "undefined":
            return True
        key = resolve_scope_name(self.c.node_scopes.get(expr.id), name)
        info = self.c.bindings.get(key) if (key is not None and key not in self.proven_loaders) else None
        if info is None or info.reassigned:
            return False
        if info.kind == "class":
            return True
        if info.kind == "function":
            return info.fn_node is not None and not self._fn_body_may_load(info.fn_node)
        return info.kind == "var" and self._is_proven_non_loader_expr(info.init_expr, depth + 1)

    def _is_non_loader_call(self, expr, depth: int) -> bool:
        fn = unwrap_expr(expr.child_by_field_name("function"))
        if fn is None or fn.type != "identifier":
            return False
        key = resolve_scope_name(self.c.node_scopes.get(fn.id), self.core._get_text(fn))
        blocked = self.proven_cr | self.proven_loaders
        info = self.c.bindings.get(key) if (key is not None and key not in blocked) else None
        if info is None or info.reassigned or info.fn_node is None or self._fn_body_may_load(info.fn_node):
            return False
        return all(
            self._is_proven_non_loader_expr(ret, depth + 1)
            for ret in iter_return_exprs(self.core, info.fn_node)
        )

    def _is_non_loader_new(self, expr, _depth: int) -> bool:
        ctor = unwrap_expr(expr.child_by_field_name("constructor"))
        return ctor is None or ctor.type != "identifier" or self.core._get_text(ctor) != "Function"

    def _is_non_loader_ternary(self, expr, depth: int) -> bool:
        return self._is_proven_non_loader_expr(
            expr.child_by_field_name("consequence"), depth + 1
        ) and self._is_proven_non_loader_expr(
            expr.child_by_field_name("alternative"), depth + 1
        )

    def _is_proven_non_loader_expr(self, expr, depth: int = 0) -> bool:
        expr = unwrap_expr(expr)
        if expr is None or depth > 12:
            return False
        etype = expr.type
        if etype in _LITERAL_NON_LOADERS:
            return True
        if etype in _FN_LITERAL_NODES:
            return not self._fn_body_may_load(expr)
        handlers = {
            "new_expression": self._is_non_loader_new,
            "ternary_expression": self._is_non_loader_ternary,
            "binary_expression": self._is_non_loader_binary,
            "identifier": self._is_non_loader_ident,
            "call_expression": self._is_non_loader_call,
        }
        handler = handlers.get(etype)
        return handler(expr, depth) if handler is not None else False

    def _fn_direct_call_sites(self, fn_node) -> list | None:
        if (iife := enclosing_direct_call(fn_node)) is not None:
            return [iife]
        owner_key = self.c.fn_owner_key.get(fn_node.id)
        if owner_key is None:
            return None
        info = self.c.bindings.get(owner_key)
        if info is None or info.exported or info.reassigned:
            return None
        reads = self.c.reads_by_key.get(owner_key, ())
        if not reads:
            return None
        calls = []
        for read_node in reads:
            call = enclosing_direct_call(read_node)
            if call is None:
                return None
            calls.append(call)
        return calls

    def _call_passes_non_loader(self, call, param_idx: int, default_expr) -> bool:
        args = call_arguments(call.child_by_field_name("arguments"))
        if any(a.type == "spread_element" for a in args[: param_idx + 1]):
            return False
        if param_idx < len(args):
            arg = unwrap_expr(args[param_idx])
            if arg is not None and arg.type == "undefined" and default_expr is not None:
                return self._is_proven_non_loader_expr(default_expr)
            return self._is_proven_non_loader_expr(arg)
        return True if default_expr is None else self._is_proven_non_loader_expr(default_expr)

    def _param_require_is_shadowed(self, info: BindingInfo) -> bool:
        if info.reassigned and not all(
            rhs is not None and self._is_proven_non_loader_expr(rhs)
            for rhs in info.reassigned_rhs
        ):
            return False
        if info.param_info is None:
            return False
        fn_node, param_idx, default_expr, pkind = info.param_info
        if pkind == "rest":
            return True
        if pkind != "direct":
            return False
        calls = self._fn_direct_call_sites(fn_node)
        if not calls:
            return False
        return all(self._call_passes_non_loader(c, param_idx, default_expr) for c in calls)

    def _classify_require_binding(self, info: BindingInfo) -> bool:
        if info.key in self.proven_loaders:
            return False
        if info.kind == "param":
            return self._param_require_is_shadowed(info)
        if info.reassigned and any(
            rhs is not None and self._expr_is_proven_loader(rhs, info.key)
            for rhs in info.reassigned_rhs
        ):
            return False
        return True

    def build(self) -> RequireProvenance:
        self._propagate_provenance()
        shadow_scopes: dict[int, bool] = {}
        for key, info in self.c.bindings.items():
            if key[1] != "require":
                continue
            shadowed = self._classify_require_binding(info)
            prev = shadow_scopes.get(info.scope_node_id)
            shadow_scopes[info.scope_node_id] = shadowed if prev is None else (prev or shadowed)
        return RequireProvenance(
            shadow_scopes=shadow_scopes,
            node_scopes=self.c.node_scopes,
            proven_loaders=frozenset(self.proven_loaders),
        )


def build_require_provenance(core) -> RequireProvenance:
    """Build lexical ``require`` shadow map and proven ``createRequire`` loader index."""
    if core.root_node is None or (
        b"require" not in core.source and b"createRequire" not in core.source
    ):
        return RequireProvenance()
    collector = RequireScopeCollector(core)
    collector.collect()
    return _RequireProvenanceAnalyzer(core, collector).build()


def build_require_shadow_scopes(core) -> dict[int, bool]:
    """Map lexical/module scope IDs binding ``require`` to whether they shadow CJS ``require``."""
    return build_require_provenance(core).shadow_scopes


def is_shadowed_require_at(scopes: dict[int, bool], ident_node) -> bool:
    """Whether ``require`` at ``ident_node`` is shadowed by a non-loader binding."""
    if not scopes:
        return False
    curr = ident_node.parent
    while curr is not None:
        if (shadowed := scopes.get(curr.id)) is not None:
            return shadowed
        curr = curr.parent
    return False
