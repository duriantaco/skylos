"""Provenance-based CJS ``require`` and Node ``createRequire`` shadow analysis."""

from __future__ import annotations

from collections import deque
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
from .require_provenance_base import (
    build_var_dependents,
    direct_base_url_node_id,
    extract_create_require_base_dirs,
)
from .require_provenance_mutations import BuiltinHelperProvenance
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
    loader_base_dirs: dict[BindingKey, tuple[str, ...]] = field(default_factory=dict)
    direct_cr_call_bases: dict[int, tuple[str, ...]] = field(default_factory=dict)
    create_require_base_url_ids: frozenset[int] = frozenset()

    def is_shadowed_require(self, ident_node) -> bool:
        return is_shadowed_require_at(self.shadow_scopes, ident_node)

    def _ident_key(self, core, ident_node) -> BindingKey | None:
        if ident_node is None or ident_node.type != "identifier":
            return None
        scope = self.node_scopes.get(ident_node.id)
        return resolve_scope_name(scope, core._get_text(ident_node))

    def is_proven_loader(self, core, ident_node) -> bool:
        if not self.proven_loaders:
            return False
        key = self._ident_key(core, ident_node)
        return key is not None and key in self.proven_loaders

    def loader_base_dir(self, core, ident_node) -> str | None:
        if not self.loader_base_dirs:
            return None
        key = self._ident_key(core, ident_node)
        dirs = self.loader_base_dirs.get(key) if key is not None else None
        return dirs[0] if dirs and len(dirs) == 1 else None

    def live_require_call_bases(self, core, fn_node) -> tuple[bool, tuple[str, ...]]:
        expr = unwrap_expr(fn_node)
        if expr is None:
            return False, ()
        if expr.type == "identifier":
            if core._get_text(expr) == "require":
                if self.is_shadowed_require(expr):
                    return False, ()
                key = self._ident_key(core, expr)
                return True, (self.loader_base_dirs.get(key, ()) if key is not None else ())
            key = self._ident_key(core, expr)
            if key is not None and key in self.proven_loaders:
                return True, self.loader_base_dirs.get(key, ())
            return False, ()
        if expr.type == "call_expression" and expr.id in self.direct_cr_call_bases:
            return True, self.direct_cr_call_bases[expr.id]
        return False, ()

    def live_require_call_info(self, core, fn_node) -> tuple[bool, str | None]:
        is_live, dirs = self.live_require_call_bases(core, fn_node)
        return is_live, (dirs[0] if len(dirs) == 1 else None)


class _RequireProvenanceAnalyzer:
    def __init__(self, core, collector: RequireScopeCollector) -> None:
        self.core = core
        self.c = collector
        self.proven_node_mod: set[BindingKey] = set()
        self.proven_cr: set[BindingKey] = set()
        self.proven_loaders: set[BindingKey] = set()
        self.loader_base_dirs: dict[BindingKey, tuple[str, ...]] = {}
        self.helpers = BuiltinHelperProvenance(self)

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

    def _step_builtin_mod(
        self, expr, specs: frozenset[str], proven_set: set[BindingKey], exclude_key: BindingKey | None
    ) -> bool | tuple[str, object]:
        if expr.type == "identifier":
            key = resolve_scope_name(self.c.node_scopes.get(expr.id), self.core._get_text(expr))
            return key is not None and key != exclude_key and key in proven_set
        if expr.type != "call_expression":
            return False
        args = call_arguments(expr.child_by_field_name("arguments"))
        if len(args) != 1 or string_literal_value(self.core.source, unwrap_expr(args[0])) not in specs:
            return False
        return ("loader", expr.child_by_field_name("function"))

    def _step_create_require(self, expr, exclude_key: BindingKey | None) -> bool | tuple[str, object]:
        if expr.type == "identifier":
            key = resolve_scope_name(self.c.node_scopes.get(expr.id), self.core._get_text(expr))
            return key is not None and key != exclude_key and key in self.proven_cr
        if expr.type not in {"member_expression", "subscript_expression"} or static_prop(self.core, expr) != "createRequire":
            return False
        obj = expr.child_by_field_name("object")
        if self.helpers.is_prop_mutated_before("module", obj, "createRequire", expr):
            return False
        return ("builtin_mod", obj)

    def _step_proven_loader(self, expr, exclude_key: BindingKey | None) -> bool | tuple[str, object]:
        if expr.type == "identifier":
            name = self.core._get_text(expr)
            if name == "require":
                return self._is_unshadowed_require_ident(expr, exclude_key)
            key = resolve_scope_name(self.c.node_scopes.get(expr.id), name)
            return key is not None and key != exclude_key and key in self.proven_loaders
        if expr.type != "call_expression" or not call_arguments(expr.child_by_field_name("arguments")):
            return False
        return ("create_require", expr.child_by_field_name("function"))

    def _eval_provenance(
        self, state: str, expr, exclude_key: BindingKey | None = None, *,
        specs: frozenset[str] = _NODE_MODULE_SPECS,
        proven_set: set[BindingKey] | None = None,
        cache: dict[tuple[str, int], bool] | None = None,
    ) -> bool:
        cur_specs, cur_proven = specs, (self.proven_node_mod if proven_set is None else proven_set)
        cur_expr, trail, result = expr, [], False
        while (cur_expr := unwrap_expr(cur_expr)) is not None:
            ckey = (state, cur_expr.id)
            if cache is not None and ckey in cache:
                result = cache[ckey]
                break
            trail.append(ckey)
            if state == "builtin_mod":
                step = self._step_builtin_mod(cur_expr, cur_specs, cur_proven, exclude_key)
                cur_specs, cur_proven = _NODE_MODULE_SPECS, self.proven_node_mod
            elif state == "create_require":
                step = self._step_create_require(cur_expr, exclude_key)
            else:
                step = self._step_proven_loader(cur_expr, exclude_key)
            if isinstance(step, bool):
                result = step
                break
            state, cur_expr = step
        if cache is not None:
            cache.update(dict.fromkeys(trail, result))
        return result

    def _expr_is_builtin_mod(
        self, expr, specs: frozenset[str], proven_set: set[BindingKey], exclude_key: BindingKey | None = None
    ) -> bool:
        return self._eval_provenance("builtin_mod", expr, exclude_key, specs=specs, proven_set=proven_set)

    def _step_destructured(self, key: BindingKey, info: BindingInfo) -> bool:
        if info.destructured_from is None:
            return False
        rhs, prop = info.destructured_from
        if prop == "createRequire" and key not in self.proven_cr:
            if not self.helpers.is_prop_mutated_before(
                "module", rhs, "createRequire", rhs
            ) and self._eval_provenance("builtin_mod", rhs, key):
                self.proven_cr.add(key)
                return True
        return self.helpers.step_destructured(key, rhs, prop)

    def _step_var_provenance(self, key: BindingKey, info: BindingInfo) -> bool:
        changed = self._step_destructured(key, info)
        if info.init_expr is None:
            return changed
        checks = (
            (self.proven_node_mod, "builtin_mod"),
            (self.proven_cr, "create_require"),
            (self.proven_loaders, "loader"),
        )
        for bucket, state in checks:
            if key not in bucket and self._eval_provenance(state, info.init_expr, key):
                bucket.add(key)
                changed = True
        return self.helpers.step_var(key, info.init_expr) or changed

    def _seed_import_provenance(self) -> None:
        for key, info in self.c.bindings.items():
            if info.reassigned:
                continue
            if info.kind == "import_node_module":
                self.proven_node_mod.add(key)
            elif info.kind == "import_create_require":
                self.proven_cr.add(key)
            else:
                self.helpers.seed_import(key, info.kind)

    def _run_worklist(
        self,
        var_items: list[tuple[BindingKey, BindingInfo]],
        var_map: dict[BindingKey, BindingInfo],
        dependents: dict[BindingKey, list[BindingKey]],
    ) -> None:
        queue = deque(k for k, _ in var_items)
        in_queue = set(queue)
        while queue:
            key = queue.popleft()
            in_queue.discard(key)
            if not self._step_var_provenance(key, var_map[key]):
                continue
            for dep in dependents.get(key, ()):
                if dep not in in_queue:
                    in_queue.add(dep)
                    queue.append(dep)

    def _seed_loader_base_entry(
        self,
        key: BindingKey,
        expr,
        queue: deque[BindingKey],
        alias_dependents: dict[BindingKey, list[BindingKey]],
    ) -> None:
        if expr.type == "call_expression":
            args = call_arguments(expr.child_by_field_name("arguments"))
            if not args:
                return
            dirs = extract_create_require_base_dirs(self.core, args[0], self.c, self.helpers)
            if dirs and dirs != (".",):
                self.loader_base_dirs[key] = dirs
                queue.append(key)
        elif expr.type == "identifier":
            src_key = resolve_scope_name(self.c.node_scopes.get(expr.id), self.core._get_text(expr))
            if src_key is not None and src_key != key:
                alias_dependents.setdefault(src_key, []).append(key)

    def _resolve_loader_base_dirs(self) -> None:
        alias_dependents: dict[BindingKey, list[BindingKey]] = {}
        queue: deque[BindingKey] = deque()
        for key in self.proven_loaders:
            info = self.c.bindings.get(key)
            expr = unwrap_expr(info.init_expr) if (info is not None and info.init_expr is not None) else None
            if expr is not None:
                self._seed_loader_base_entry(key, expr, queue, alias_dependents)
        while queue:
            src_key = queue.popleft()
            dirs = self.loader_base_dirs[src_key]
            for dst_key in alias_dependents.get(src_key, ()):
                if dst_key not in self.loader_base_dirs:
                    self.loader_base_dirs[dst_key] = dirs
                    queue.append(dst_key)

    def _propagate_provenance(self) -> None:
        self.helpers.init_mutations()
        self._seed_import_provenance()
        self.helpers.sync_singleton_mutations(self.proven_node_mod)
        var_items = [
            (key, info)
            for key, info in self.c.bindings.items()
            if not info.reassigned and info.kind == "var"
        ]
        var_map = dict(var_items)
        dependents = build_var_dependents(self.core, self.c, var_items)
        for _ in range(3):
            self._run_worklist(var_items, var_map, dependents)
            if not self.helpers.sync_singleton_mutations(self.proven_node_mod):
                break
            self.proven_node_mod.clear()
            self.proven_cr.clear()
            self.proven_loaders.clear()
            self.helpers.clear()
            self._seed_import_provenance()
        self._resolve_loader_base_dirs()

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
            rhs is not None and self._eval_provenance("loader", rhs, info.key)
            for rhs in info.reassigned_rhs
        ):
            return False
        return True

    def _collect_direct_cr_calls(self) -> tuple[dict[int, tuple[str, ...]], set[int]]:
        call_bases: dict[int, tuple[str, ...]] = {}
        base_url_ids: set[int] = set()
        chain_cache: dict[tuple[str, int], bool] = {}
        for node in self.c.nodes:
            if node.type != "call_expression" or self.core._in_dead_branch(node):
                continue
            if not self._eval_provenance(
                "create_require", node.child_by_field_name("function"), cache=chain_cache
            ):
                continue
            args = call_arguments(node.child_by_field_name("arguments"))
            if not args:
                continue
            if (url_id := direct_base_url_node_id(self.core, args[0], self.helpers)) is not None:
                base_url_ids.add(url_id)
            dirs = extract_create_require_base_dirs(self.core, args[0], self.c, self.helpers)
            call_bases[node.id] = dirs if (dirs and dirs != (".",)) else ()
        return call_bases, base_url_ids

    def build(self) -> RequireProvenance:
        self._propagate_provenance()
        direct_cr_call_bases, base_url_ids = self._collect_direct_cr_calls()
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
            loader_base_dirs=dict(self.loader_base_dirs),
            direct_cr_call_bases=direct_cr_call_bases,
            create_require_base_url_ids=frozenset(base_url_ids),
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
