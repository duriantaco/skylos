"""Execution-order timing, O(1) mutation index, and path/url provenance."""

from __future__ import annotations

from collections import defaultdict, deque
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
    PropMutationRecorder,
    bfs_reachable,
    build_mutated_obj_mutations,
)

__all__ = [
    "BuiltinHelperProvenance",
    "PropMutationRecorder",
    "PropMutationTiming",
    "build_mutated_obj_mutations",
]

_HOISTED_FN_TYPES = frozenset({"function_declaration", "generator_function_declaration"})


def _seed_min(table: dict[int, int], key: int, byte_pos: int) -> None:
    prev = table.get(key)
    if prev is None or byte_pos < prev:
        table[key] = byte_pos


def _relax_min_top(
    seeds: dict[int, int],
    edges: dict[int, set[int]],
    blocked: set[int] | frozenset[int] = frozenset(),
) -> dict[int, int]:
    top = {fid: pos for fid, pos in seeds.items() if fid not in blocked}
    queue = deque(top)
    while queue:
        src_id = queue.popleft()
        src_byte = top[src_id]
        for dst_id in edges.get(src_id, ()):
            if dst_id not in blocked and (dst_id not in top or src_byte < top[dst_id]):
                top[dst_id] = src_byte
                queue.append(dst_id)
    return top


class PropMutationTiming:
    """Execution-order and uncalled-function filter for property mutations."""

    def __init__(self, collector: RequireScopeCollector) -> None:
        self.c = collector
        self.fn_earliest_top: dict[int, int] = {}
        self.fn_read_top: dict[int, int | None] = {}
        self._edges: dict[int, set[int]] = defaultdict(set)
        self._read_edges: dict[int, set[int]] = defaultdict(set)
        self._read_seeds: dict[int, int] = {}
        self._read_escaped: set[int] = set()
        self._build_fn_timing()

    def _record_owned_fn_timing(self, fn_node, owner_key: BindingKey) -> None:
        info = self.c.bindings.get(owner_key)
        if info is None or info.exported or info.reassigned:
            byte_pos = 0 if fn_node.type in _HOISTED_FN_TYPES else fn_node.start_byte
            _seed_min(self.fn_earliest_top, fn_node.id, byte_pos)
            return
        for read in self.c.reads_by_key.get(owner_key, ()):
            enc = self.c.node_enclosing_fn.get(read.id)
            if enc is None:
                _seed_min(self.fn_earliest_top, fn_node.id, read.start_byte)
            elif enc.id != fn_node.id:
                self._edges[enc.id].add(fn_node.id)

    def _record_fn_node(self, fn_node) -> None:
        if (iife := enclosing_direct_call(fn_node)) is not None:
            enc = self.c.node_enclosing_fn.get(iife.id)
            if enc is None:
                _seed_min(self.fn_earliest_top, fn_node.id, iife.start_byte)
            else:
                self._edges[enc.id].add(fn_node.id)
            return
        if (owner_key := self.c.fn_owner_key.get(fn_node.id)) is not None:
            self._record_owned_fn_timing(fn_node, owner_key)
            return
        enc = self.c.node_enclosing_fn.get(fn_node.id)
        if enc is None:
            _seed_min(self.fn_earliest_top, fn_node.id, fn_node.start_byte)
        else:
            self._edges[enc.id].add(fn_node.id)

    def _inner_fn_name_reads(self, fn_node) -> list:
        if fn_node.type not in {"function_expression", "generator_function"}:
            return []
        name_node = fn_node.child_by_field_name("name")
        scope = self.c.node_scopes.get(fn_node.id)
        if name_node is None or scope is None:
            return []
        inner_key = scope.bindings.get(self.c.core._get_text(name_node))
        return list(self.c.reads_by_key.get(inner_key, ())) if inner_key is not None else []

    def _record_read_calls(self, fn_node, reads: list) -> None:
        call_bytes: list[int] = []
        callers: list[int] = []
        for read in reads:
            call = enclosing_direct_call(read)
            if call is None:
                self._read_escaped.add(fn_node.id)
                return
            enc = self.c.node_enclosing_fn.get(call.id)
            if enc is fn_node:
                continue
            if enc is None:
                call_bytes.append(call.start_byte)
            else:
                callers.append(enc.id)
        for byte_pos in call_bytes:
            _seed_min(self._read_seeds, fn_node.id, byte_pos)
        for caller_id in callers:
            self._read_edges[caller_id].add(fn_node.id)

    def _record_read_fn_node(self, fn_node) -> None:
        if (iife := enclosing_direct_call(fn_node)) is not None:
            enc = self.c.node_enclosing_fn.get(iife.id)
            if enc is None:
                _seed_min(self._read_seeds, fn_node.id, iife.start_byte)
            else:
                self._read_edges[enc.id].add(fn_node.id)
            return
        owner_key = self.c.fn_owner_key.get(fn_node.id)
        info = self.c.bindings.get(owner_key) if owner_key is not None else None
        if info is None or info.exported or info.reassigned:
            self._read_escaped.add(fn_node.id)
            return
        reads = list(self.c.reads_by_key.get(owner_key, ())) + self._inner_fn_name_reads(fn_node)
        if reads:
            self._record_read_calls(fn_node, reads)

    def _build_fn_timing(self) -> None:
        for node in self.c.nodes:
            if node.type in _FUNCTION_SCOPES and not self.c.core._in_dead_branch(node):
                self._record_fn_node(node)
                self._record_read_fn_node(node)
        self.fn_earliest_top = _relax_min_top(self.fn_earliest_top, self._edges)
        escaped = bfs_reachable(self._read_escaped, self._read_edges)
        self.fn_read_top = _relax_min_top(self._read_seeds, self._read_edges, escaped)

    def precedes_read(self, mut_node, read_node) -> bool:
        mut_fn = self.c.node_enclosing_fn.get(mut_node.id)
        if mut_fn is not None and mut_fn.id not in self.fn_earliest_top:
            return False
        read_fn = self.c.node_enclosing_fn.get(read_node.id)
        if mut_fn is read_fn:
            return mut_node.start_byte < read_node.start_byte
        mut_top = mut_node.start_byte if mut_fn is None else self.fn_earliest_top[mut_fn.id]
        if read_fn is None:
            return mut_top < read_node.start_byte
        read_top = self.fn_read_top.get(read_fn.id)
        return True if read_top is None else mut_top < read_top


class _MutationIndex:
    """O(1)-query timing index over a set of property mutation events."""

    def __init__(self, timing: PropMutationTiming) -> None:
        self._timing = timing
        self._min_in_fn: dict[str | None, dict[int | None, int]] = {}
        self._top2: dict[str | None, list[tuple[int, int | None]]] = {}

    def add(self, prop: str | None, mut_node) -> None:
        mut_fn = self._timing.c.node_enclosing_fn.get(mut_node.id)
        if mut_fn is not None and mut_fn.id not in self._timing.fn_earliest_top:
            return
        mut_fn_id = None if mut_fn is None else mut_fn.id
        mut_top = mut_node.start_byte if mut_fn is None else self._timing.fn_earliest_top[mut_fn_id]
        by_fn = self._min_in_fn.setdefault(prop, {})
        prev = by_fn.get(mut_fn_id)
        if prev is None or mut_node.start_byte < prev:
            by_fn[mut_fn_id] = mut_node.start_byte
        self._update_top2(self._top2.setdefault(prop, []), mut_top, mut_fn_id)

    @staticmethod
    def _update_top2(top2: list[tuple[int, int | None]], mut_top: int, fn_id: int | None) -> None:
        for idx, (cur_top, cur_fn) in enumerate(top2):
            if cur_fn == fn_id:
                top2[idx] = (min(cur_top, mut_top), fn_id)
                top2.sort(key=itemgetter(0))
                return
        if len(top2) < 2:
            top2.append((mut_top, fn_id))
            top2.sort(key=itemgetter(0))
        elif mut_top < top2[1][0]:
            top2[1] = (mut_top, fn_id)
            top2.sort(key=itemgetter(0))

    def _other_fn_precedes(self, key: str | None, read_fn_id: int | None, read_byte: int) -> bool:
        for mut_top, fn_id in self._top2.get(key, ()):
            if fn_id == read_fn_id:
                continue
            if read_fn_id is None:
                return mut_top < read_byte
            read_top = self._timing.fn_read_top.get(read_fn_id)
            return read_top is None or mut_top < read_top
        return False

    def has_preceding(self, prop: str, read_node) -> bool:
        read_fn = self._timing.c.node_enclosing_fn.get(read_node.id)
        read_fn_id = None if read_fn is None else read_fn.id
        read_byte = read_node.start_byte
        for key in (prop, None):
            min_in_fn = self._min_in_fn.get(key)
            if min_in_fn is None:
                continue
            same_byte = min_in_fn.get(read_fn_id)
            if same_byte is not None and same_byte < read_byte:
                return True
            if self._other_fn_precedes(key, read_fn_id, read_byte):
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
        self.mut_timing = PropMutationTiming(analyzer.c)

    def init_mutations(self) -> None:
        self.obj_mutations = build_mutated_obj_mutations(self.core, self.c)
        self._obj_indices.clear()
        for tag, events in self.c.direct_module_mutations.items():
            self.add_singleton_events(tag, events)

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

    def sync_singleton_mutations(self, node_mod_keys: set[BindingKey]) -> bool:
        added = False
        for tag, keys in (("module", node_mod_keys), ("path", self.path_mod), ("url", self.url_mod)):
            for key in keys:
                if (events := self.obj_mutations.get(key)):
                    added = self.add_singleton_events(tag, events) or added
        return added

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
