"""Execution-order timing, O(1) mutation index, and path/url provenance."""

from __future__ import annotations

from operator import itemgetter

from .require_provenance_ast import (
    _FUNCTION_SCOPES,
    _NODE_PATH_SPECS,
    _NODE_URL_SPECS,
    _PATH_HELPER_NAMES,
    _URL_HELPER_NAMES,
    BindingKey,
    RequireScopeCollector,
    enclosing_direct_call,
    ident_text,
    resolve_scope_name,
    static_prop,
    unwrap_expr,
)
from .require_provenance_mutations import (
    _GENERATOR_FN_TYPES,
    AwaitOrderIndex,
    EdgeMap,
    PropMutationRecorder,
    Timestamp,
    add_min_edge,
    append_ts,
    bfs_reachable,
    build_mutated_obj_mutations,
    generator_advance_sites,
    is_awaited_call,
    is_lazy_generator,
    iter_binding_alias_reads,
    relax_min_ts,
    seed_min_ts,
    ts_precedes,
)

__all__ = [
    "BuiltinHelperProvenance",
    "PropMutationRecorder",
    "PropMutationTiming",
    "build_mutated_obj_mutations",
]

_HOISTED_FN_TYPES = frozenset({"function_declaration", "generator_function_declaration"})


class PropMutationTiming:
    """Execution-order and uncalled-function filter for property mutations."""

    def __init__(self, collector: RequireScopeCollector) -> None:
        self.c = collector
        self._await_order = AwaitOrderIndex(collector.core)
        self.fn_earliest_ts: dict[int, Timestamp] = {}
        self.fn_read_ts: dict[int, Timestamp] = {}
        self._edges: EdgeMap = {}
        self._read_edges: EdgeMap = {}
        self._earliest_seeds: dict[int, Timestamp] = {}
        self._read_seeds: dict[int, Timestamp] = {}
        self._read_escaped: set[int] = set()
        self._read_unawaited: set[int] = set()
        self._read_unawaited_all: set[int] = set()
        self._read_racing: set[int] = set()
        self._build_fn_timing()

    def _add_site_edge(self, fn_node, site, byte_pos: int) -> None:
        enc = self.c.node_enclosing_fn.get(site.id)
        epoch = int(self._await_order.is_post_await(enc, site))
        if enc is None:
            seed_min_ts(self._earliest_seeds, fn_node.id, byte_pos, epoch)
        elif enc.id != fn_node.id:
            add_min_edge(self._edges, enc.id, fn_node.id, byte_pos, epoch)

    def _add_call_edges(self, fn_node, call) -> None:
        if is_lazy_generator(fn_node):
            for site, byte_pos in generator_advance_sites(self.c, call):
                self._add_site_edge(fn_node, site, byte_pos)
            return
        self._add_site_edge(fn_node, call, call.end_byte)

    def _record_owned_fn_timing(self, fn_node, owner_key: BindingKey) -> None:
        info = self.c.bindings.get(owner_key)
        if info is None or info.exported or info.reassigned:
            byte_pos = 0 if fn_node.type in _HOISTED_FN_TYPES else fn_node.start_byte
            seed_min_ts(self._earliest_seeds, fn_node.id, byte_pos)
            return
        for read in iter_binding_alias_reads(self.c, owner_key):
            call = enclosing_direct_call(read)
            if call is not None:
                self._add_call_edges(fn_node, call)
            else:
                self._add_site_edge(fn_node, read, read.start_byte)

    def _record_fn_node(self, fn_node) -> None:
        if (iife := enclosing_direct_call(fn_node)) is not None:
            self._add_call_edges(fn_node, iife)
            return
        if (owner_key := self.c.fn_owner_key.get(fn_node.id)) is not None:
            self._record_owned_fn_timing(fn_node, owner_key)
            return
        self._add_site_edge(fn_node, fn_node, fn_node.start_byte)

    def _inner_fn_name_reads(self, fn_node) -> list:
        if fn_node.type not in {"function_expression", "generator_function"}:
            return []
        name_node = fn_node.child_by_field_name("name")
        scope = self.c.node_scopes.get(fn_node.id)
        if name_node is None or scope is None:
            return []
        inner_key = scope.bindings.get(self.c.core._get_text(name_node))
        return iter_binding_alias_reads(self.c, inner_key) if inner_key is not None else []

    def _record_read_calls(self, fn_node, reads: list) -> None:
        call_sites: list[tuple[object | None, int, int]] = []
        all_awaited = True
        for read in reads:
            call = enclosing_direct_call(read)
            if call is None:
                self._read_escaped.add(fn_node.id)
                return
            if not is_awaited_call(call):
                all_awaited = False
            enc = self.c.node_enclosing_fn.get(call.id)
            if enc is not fn_node:
                epoch = int(self._await_order.is_post_await(enc, call))
                call_sites.append((enc, call.end_byte, epoch))
        if not all_awaited:
            self._read_unawaited.add(fn_node.id)
        for enc, byte_pos, epoch in call_sites:
            if enc is None:
                seed_min_ts(self._read_seeds, fn_node.id, byte_pos, epoch)
            else:
                add_min_edge(self._read_edges, enc.id, fn_node.id, byte_pos, epoch)

    def _record_read_fn_node(self, fn_node) -> None:
        if fn_node.type in _GENERATOR_FN_TYPES:
            self._read_escaped.add(fn_node.id)
            return
        if enclosing_direct_call(fn_node) is not None:
            self._record_read_calls(fn_node, [fn_node])
            return
        owner_key = self.c.fn_owner_key.get(fn_node.id)
        info = self.c.bindings.get(owner_key) if owner_key is not None else None
        if info is None or info.exported or info.reassigned:
            self._read_escaped.add(fn_node.id)
            return
        reads = iter_binding_alias_reads(self.c, owner_key) + self._inner_fn_name_reads(fn_node)
        if reads:
            self._record_read_calls(fn_node, reads)

    def _build_fn_timing(self) -> None:
        for node in self.c.nodes:
            if node.type in _FUNCTION_SCOPES and not self.c.core._in_dead_branch(node):
                self._record_fn_node(node)
                self._record_read_fn_node(node)
        self.fn_earliest_ts = relax_min_ts(self._earliest_seeds, self._edges)
        escaped = bfs_reachable(self._read_escaped, self._read_edges)
        self.fn_read_ts = relax_min_ts(self._read_seeds, self._read_edges, escaped)
        self._read_unawaited_all = bfs_reachable(self._read_unawaited | escaped, self._read_edges)
        post_entries = {
            dst_id
            for src_id in self._read_unawaited_all
            for dst_id, (_, async_b) in self._read_edges.get(src_id, {}).items()
            if async_b is not None
        }
        self._read_racing = bfs_reachable(post_entries, self._read_edges)

    def mut_timestamp(self, mut_node) -> tuple[Timestamp, int | None] | None:
        mut_fn = self.c.node_enclosing_fn.get(mut_node.id)
        post = int(self._await_order.is_post_await(mut_fn, mut_node))
        if mut_fn is None:
            return (post, mut_node.start_byte), None
        fn_ts = self.fn_earliest_ts.get(mut_fn.id)
        if fn_ts is None:
            return None
        return append_ts(fn_ts, mut_node.start_byte, post), mut_fn.id

    def read_timestamp(self, read_node) -> tuple[Timestamp | None, int | None]:
        read_fn = self.c.node_enclosing_fn.get(read_node.id)
        post = int(self._await_order.is_post_await(read_fn, read_node))
        if read_fn is None:
            return (post, read_node.start_byte), None
        fn_ts = self.fn_read_ts.get(read_fn.id)
        if fn_ts is None:
            return None, read_fn.id
        if read_fn.id in self._read_racing or (post and read_fn.id in self._read_unawaited_all):
            return None, read_fn.id
        return append_ts(fn_ts, read_node.start_byte, post), read_fn.id

    def precedes_read(self, mut_node, read_node) -> bool:
        mut_info = self.mut_timestamp(mut_node)
        if mut_info is None:
            return False
        mut_ts, mut_fn_id = mut_info
        read_ts, read_fn_id = self.read_timestamp(read_node)
        if mut_fn_id == read_fn_id:
            return mut_node.start_byte < read_node.start_byte
        if read_ts is None:
            return True
        return ts_precedes(mut_ts, read_ts)


class _MutationIndex:
    """O(1)-query timing index over a set of property mutation events."""

    def __init__(self, timing: PropMutationTiming) -> None:
        self._timing = timing
        self._min_in_fn: dict[str | None, dict[int | None, int]] = {}
        self._top2: dict[str | None, list[tuple[Timestamp, int | None]]] = {}

    def add(self, prop: str | None, mut_node) -> None:
        mut_info = self._timing.mut_timestamp(mut_node)
        if mut_info is None:
            return
        mut_ts, mut_fn_id = mut_info
        by_fn = self._min_in_fn.setdefault(prop, {})
        prev = by_fn.get(mut_fn_id)
        if prev is None or mut_node.start_byte < prev:
            by_fn[mut_fn_id] = mut_node.start_byte
        self._update_top2(self._top2.setdefault(prop, []), mut_ts, mut_fn_id)

    @staticmethod
    def _update_top2(
        top2: list[tuple[Timestamp, int | None]], mut_ts: Timestamp, fn_id: int | None
    ) -> None:
        for idx, (cur_ts, cur_fn) in enumerate(top2):
            if cur_fn == fn_id:
                if mut_ts < cur_ts:
                    top2[idx] = (mut_ts, fn_id)
                    top2.sort(key=itemgetter(0))
                return
        if len(top2) < 2:
            top2.append((mut_ts, fn_id))
            top2.sort(key=itemgetter(0))
        elif mut_ts < top2[1][0]:
            top2[1] = (mut_ts, fn_id)
            top2.sort(key=itemgetter(0))

    def _other_fn_precedes(
        self, key: str | None, read_fn_id: int | None, read_ts: Timestamp | None
    ) -> bool:
        for mut_ts, fn_id in self._top2.get(key, ()):
            if fn_id == read_fn_id:
                continue
            return read_ts is None or ts_precedes(mut_ts, read_ts)
        return False

    def has_preceding(self, prop: str, read_node) -> bool:
        read_ts, read_fn_id = self._timing.read_timestamp(read_node)
        read_byte = read_node.start_byte
        for key in (prop, None):
            min_in_fn = self._min_in_fn.get(key)
            if min_in_fn is None:
                continue
            same_byte = min_in_fn.get(read_fn_id)
            if same_byte is not None and same_byte < read_byte:
                return True
            if self._other_fn_precedes(key, read_fn_id, read_ts):
                return True
        return False


class BuiltinHelperProvenance:
    """Strict provenance tracking for Node ``path`` and ``url`` base helpers."""

    def __init__(self, analyzer) -> None:
        self.a = analyzer
        self.core = analyzer.core
        self.c = analyzer.c
        self.path_mod: set[BindingKey] = set()
        self.path_fn: dict[BindingKey, str] = {}
        self.url_mod: set[BindingKey] = set()
        self.url_passthrough: set[BindingKey] = set()
        self.obj_mutations: dict[BindingKey, list[tuple[str | None, object]]] = {}
        self.singleton_mutations: dict[str, list[tuple[str | None, object]]] = {}
        self._singleton_seen: dict[str, set[tuple[str | None, int]]] = {}
        self._singleton_indices: dict[str, _MutationIndex] = {}
        self._obj_indices: dict[int, _MutationIndex] = {}
        self._synced_obj_events: set[tuple[str, int]] = set()
        self._synced_direct_mutations: set[tuple[str, int]] = set()
        self.mut_timing = PropMutationTiming(analyzer.c)

    def init_mutations(self) -> None:
        self.obj_mutations = build_mutated_obj_mutations(self.core, self.c)
        self._obj_indices.clear()
        self._synced_obj_events.clear()
        self._synced_direct_mutations.clear()

    def add_singleton_events(
        self, tag: str, events: list[tuple[str | None, object]]
    ) -> bool:
        added = False
        seen = self._singleton_seen.setdefault(tag, set())
        target = self.singleton_mutations.setdefault(tag, [])
        index = self._singleton_indices.setdefault(tag, _MutationIndex(self.mut_timing))
        for mprop, mut_node in events:
            marker = (mprop, mut_node.id)
            if marker not in seen:
                seen.add(marker)
                target.append((mprop, mut_node))
                index.add(mprop, mut_node)
                added = True
        return added

    def _sync_direct_module_mutations(self) -> bool:
        added = False
        chain_cache: dict[tuple[str, int], bool] = {}
        for tag, entries in self.c.direct_module_mutations.items():
            for idx, (callee, prop, stmt_node) in enumerate(entries):
                sync_key = (tag, idx)
                if sync_key in self._synced_direct_mutations:
                    continue
                if self.a._eval_provenance("loader", callee, cache=chain_cache):
                    self._synced_direct_mutations.add(sync_key)
                    added = self.add_singleton_events(tag, [(prop, stmt_node)]) or added
        return added

    def _sync_obj_mutations(self, tag: str, keys: set[BindingKey]) -> bool:
        added = False
        for key in keys:
            events = self.obj_mutations.get(key)
            if not events:
                continue
            ev_key = (tag, id(events))
            if ev_key in self._synced_obj_events:
                continue
            self._synced_obj_events.add(ev_key)
            added = self.add_singleton_events(tag, events) or added
        return added

    def sync_singleton_mutations(self, node_mod_keys: set[BindingKey]) -> bool:
        mod_added = self._sync_obj_mutations("module", node_mod_keys)
        path_added = self._sync_obj_mutations("path", self.path_mod)
        url_added = self._sync_obj_mutations("url", self.url_mod)
        if mod_added:
            return True
        return self._sync_direct_module_mutations() or path_added or url_added

    def _obj_mutation_index(self, events: list[tuple[str | None, object]]) -> _MutationIndex:
        key = id(events)
        index = self._obj_indices.get(key)
        if index is None:
            index = _MutationIndex(self.mut_timing)
            for mprop, mut_node in events:
                index.add(mprop, mut_node)
            self._obj_indices[key] = index
        return index

    def _unwrap_path_subobj(self, mod_tag: str, obj_expr):
        obj = unwrap_expr(obj_expr)
        if (
            mod_tag == "path"
            and obj is not None
            and obj.type in {"member_expression", "subscript_expression"}
            and static_prop(self.core, obj) in {"posix", "win32"}
        ):
            return unwrap_expr(obj.child_by_field_name("object"))
        return obj

    def is_prop_mutated_before(self, mod_tag: str, obj_expr, prop: str, read_node) -> bool:
        s_idx = self._singleton_indices.get(mod_tag)
        if s_idx is not None and s_idx.has_preceding(prop, read_node):
            return True
        obj = self._unwrap_path_subobj(mod_tag, obj_expr)
        if obj is None or obj.type != "identifier":
            return False
        key = resolve_scope_name(self.c.node_scopes.get(obj.id), self.core._get_text(obj))
        events = self.obj_mutations.get(key) if key is not None else None
        return bool(events) and self._obj_mutation_index(events).has_preceding(prop, read_node)

    def clear(self) -> None:
        self.path_mod.clear()
        self.path_fn.clear()
        self.url_mod.clear()
        self.url_passthrough.clear()

    def seed_import(self, key: BindingKey, kind: str) -> None:
        if kind == "import_node_path":
            self.path_mod.add(key)
        elif kind == "import_path_join":
            self.path_fn[key] = "join"
        elif kind == "import_path_resolve":
            self.path_fn[key] = "resolve"
        elif kind == "import_node_url":
            self.url_mod.add(key)
        elif kind == "import_url_passthrough":
            self.url_passthrough.add(key)

    def expr_is_node_path(self, expr, exclude_key: BindingKey | None = None) -> bool:
        unwrapped = unwrap_expr(expr)
        if (
            unwrapped is not None
            and unwrapped.type in {"member_expression", "subscript_expression"}
            and (sub := static_prop(self.core, unwrapped)) in {"posix", "win32"}
        ):
            owner = unwrapped.child_by_field_name("object")
            if self.is_prop_mutated_before("path", owner, sub, unwrapped):
                return False
            return self.a._expr_is_builtin_mod(owner, _NODE_PATH_SPECS, self.path_mod, exclude_key)
        return self.a._expr_is_builtin_mod(unwrapped, _NODE_PATH_SPECS, self.path_mod, exclude_key)

    def can_read_path_prop(
        self, obj_expr, prop: str, read_node, exclude_key: BindingKey | None = None
    ) -> bool:
        if self.is_prop_mutated_before("path", obj_expr, prop, read_node):
            return False
        return self.expr_is_node_path(obj_expr, exclude_key)

    def can_read_url_prop(
        self, obj_expr, prop: str, read_node, exclude_key: BindingKey | None = None
    ) -> bool:
        if self.is_prop_mutated_before("url", obj_expr, prop, read_node):
            return False
        return self.a._expr_is_builtin_mod(obj_expr, _NODE_URL_SPECS, self.url_mod, exclude_key)

    def expr_path_fn_kind(self, expr, exclude_key: BindingKey | None = None) -> str | None:
        expr = unwrap_expr(expr)
        if expr is None:
            return None
        if expr.type == "identifier":
            key = resolve_scope_name(self.c.node_scopes.get(expr.id), ident_text(self.core, expr))
            return self.path_fn.get(key) if (key is not None and key != exclude_key) else None
        if expr.type in {"member_expression", "subscript_expression"}:
            prop = static_prop(self.core, expr)
            if prop in _PATH_HELPER_NAMES and self.can_read_path_prop(
                expr.child_by_field_name("object"), prop, expr, exclude_key
            ):
                return prop
        return None

    def expr_is_url_passthrough(self, expr, exclude_key: BindingKey | None = None) -> bool:
        expr = unwrap_expr(expr)
        if expr is None:
            return False
        if expr.type == "identifier":
            key = resolve_scope_name(self.c.node_scopes.get(expr.id), ident_text(self.core, expr))
            return key is not None and key != exclude_key and key in self.url_passthrough
        if expr.type in {"member_expression", "subscript_expression"}:
            prop = static_prop(self.core, expr)
            return prop in _URL_HELPER_NAMES and self.can_read_url_prop(
                expr.child_by_field_name("object"), prop, expr, exclude_key
            )
        return False

    def is_proven_url_passthrough(self, fn_expr, _call_node) -> bool:
        expr = unwrap_expr(fn_expr)
        if expr is None:
            return False
        if self.core._is_string_converter(expr):
            if expr.type == "identifier":
                return resolve_scope_name(self.c.node_scopes.get(expr.id), "String") is None
            return True
        return self.expr_is_url_passthrough(expr)

    def step_destructured(self, key: BindingKey, rhs, prop: str) -> bool:
        if prop in _PATH_HELPER_NAMES and key not in self.path_fn:
            if self.can_read_path_prop(rhs, prop, rhs, key):
                self.path_fn[key] = prop
                return True
        if prop in {"posix", "win32"} and key not in self.path_mod:
            if self.can_read_path_prop(rhs, prop, rhs, key):
                self.path_mod.add(key)
                return True
        if prop in _URL_HELPER_NAMES and key not in self.url_passthrough:
            if self.can_read_url_prop(rhs, prop, rhs, key):
                self.url_passthrough.add(key)
                return True
        return False

    def step_var(self, key: BindingKey, init_expr) -> bool:
        changed = False
        if key not in self.path_mod and self.expr_is_node_path(init_expr, key):
            self.path_mod.add(key)
            changed = True
        if key not in self.url_mod and self.a._expr_is_builtin_mod(
            init_expr, _NODE_URL_SPECS, self.url_mod, key
        ):
            self.url_mod.add(key)
            changed = True
        if key not in self.url_passthrough and self.expr_is_url_passthrough(init_expr, key):
            self.url_passthrough.add(key)
            changed = True
        if key not in self.path_fn and (pfn := self.expr_path_fn_kind(init_expr, key)) is not None:
            self.path_fn[key] = pfn
            changed = True
        return changed
