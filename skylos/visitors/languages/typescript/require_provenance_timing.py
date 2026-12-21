"""Execution-order timing graph and O(1) mutation index for require provenance."""

from __future__ import annotations

from operator import itemgetter

from .require_provenance_ast import (
    _FUNCTION_SCOPES,
    BindingKey,
    RequireScopeCollector,
    enclosing_direct_call,
)
from .require_provenance_order import (
    _GENERATOR_FN_TYPES,
    AwaitOrderIndex,
    EdgeMap,
    Timestamp,
    add_min_edge,
    append_ts,
    bfs_reachable,
    collect_fn_yield_info,
    generator_advance_sites,
    generator_read_advance_sites,
    is_awaited_call,
    is_lazy_generator,
    iter_binding_alias_reads,
    relax_min_ts,
    seed_min_ts,
    ts_precedes,
)

__all__ = [
    "PropMutationTiming",
    "_MutationIndex",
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
        self._read_unawaited_top: set[int] = set()
        self._read_unawaited_inner: set[int] = set()
        self._read_inner_unawaited_all: set[int] = set()
        self._read_top_unawaited_all: set[int] = set()
        self._read_racing: set[int] = set()
        self._read_top_racing: set[int] = set()
        self._gen_full_drain: set[int] = set()
        self._gen_yield_info: dict[int, tuple[int | None, frozenset[int]]] = {}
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

    def _has_yield_before(self, fn_node, target_node) -> bool:
        if fn_node is None or fn_node.type not in _GENERATOR_FN_TYPES:
            return False
        info = self._gen_yield_info.get(fn_node.id)
        if info is None:
            info = collect_fn_yield_info(self.c.core, fn_node)
            self._gen_yield_info[fn_node.id] = info
        min_end, yield_loops = info
        if min_end is not None and min_end <= target_node.start_byte:
            return True
        if not yield_loops:
            return False
        curr = target_node.parent
        while curr is not None and curr.id != fn_node.id:
            if curr.id in yield_loops:
                return True
            curr = curr.parent
        return False

    def _collect_direct_read_sites(self, reads: list) -> list[tuple[object, int, bool]] | None:
        sites: list[tuple[object, int, bool]] = []
        for read in reads:
            call = enclosing_direct_call(read)
            if call is None:
                return None
            sites.append((call, call.end_byte, is_awaited_call(call)))
        return sites

    def _collect_generator_read_sites(
        self, fn_node, reads: list
    ) -> list[tuple[object, int, bool]] | None:
        sites: list[tuple[object, int, bool]] = []
        all_full_drain = True
        for read in reads:
            call = enclosing_direct_call(read)
            if call is None:
                return None
            escaped, adv_sites = generator_read_advance_sites(self.c, call)
            if escaped:
                return None
            for site, byte_pos, awaited, full_drain in adv_sites:
                sites.append((site, byte_pos, awaited))
                if not full_drain:
                    all_full_drain = False
        if sites and all_full_drain and not any(c.type == "async" for c in fn_node.children):
            self._gen_full_drain.add(fn_node.id)
        return sites

    def _classify_read_sites(
        self, fn_node, sites: list[tuple[object, int, bool]]
    ) -> tuple[list[tuple[object | None, int, int]], int, bool] | None:
        call_sites: list[tuple[object | None, int, int]] = []
        top_unawaited = 0
        inner_unawaited = False
        for site, byte_pos, awaited in sites:
            enc = self.c.node_enclosing_fn.get(site.id)
            if enc is not None and self._has_yield_before(enc, site):
                return None
            if not awaited:
                top_unawaited += int(enc is None)
                inner_unawaited = inner_unawaited or (enc is not None)
            if enc is not fn_node:
                epoch = int(self._await_order.is_post_await(enc, site))
                call_sites.append((enc, byte_pos, epoch))
        return call_sites, top_unawaited, inner_unawaited

    def _commit_read_sites(
        self, fn_node, sites: list[tuple[object, int, bool]]
    ) -> None:
        classified = self._classify_read_sites(fn_node, sites)
        if classified is None:
            self._read_escaped.add(fn_node.id)
            return
        call_sites, top_unawaited, inner_unawaited = classified
        if inner_unawaited or top_unawaited > 1:
            self._read_unawaited_inner.add(fn_node.id)
        elif top_unawaited:
            self._read_unawaited_top.add(fn_node.id)
        for enc, byte_pos, epoch in call_sites:
            if enc is None:
                seed_min_ts(self._read_seeds, fn_node.id, byte_pos, epoch)
            else:
                add_min_edge(self._read_edges, enc.id, fn_node.id, byte_pos, epoch)

    def _record_read_calls(self, fn_node, reads: list) -> None:
        if fn_node.type in _GENERATOR_FN_TYPES:
            sites = self._collect_generator_read_sites(fn_node, reads)
        else:
            sites = self._collect_direct_read_sites(reads)
        if sites is None:
            self._read_escaped.add(fn_node.id)
            return
        self._commit_read_sites(fn_node, sites)

    def _record_read_fn_node(self, fn_node) -> None:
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

    def _post_await_racing(self, unawaited_all: set[int]) -> set[int]:
        post_entries = {
            dst_id
            for src_id in unawaited_all
            for dst_id, (_, async_b) in self._read_edges.get(src_id, {}).items()
            if async_b is not None
        }
        return bfs_reachable(post_entries, self._read_edges)

    def _build_fn_timing(self) -> None:
        for node in self.c.nodes:
            if node.type in _FUNCTION_SCOPES and not self.c.core._in_dead_branch(node):
                self._record_fn_node(node)
                self._record_read_fn_node(node)
        self.fn_earliest_ts = relax_min_ts(self._earliest_seeds, self._edges)
        escaped = bfs_reachable(self._read_escaped, self._read_edges)
        self.fn_read_ts = relax_min_ts(self._read_seeds, self._read_edges, escaped)
        self._read_inner_unawaited_all = bfs_reachable(
            self._read_unawaited_inner | escaped, self._read_edges
        )
        self._read_racing = self._post_await_racing(self._read_inner_unawaited_all)
        self._read_top_unawaited_all = bfs_reachable(
            self._read_unawaited_top, self._read_edges
        )
        self._read_top_racing = self._post_await_racing(self._read_top_unawaited_all)

    def mut_timestamp(self, mut_node) -> tuple[Timestamp, int | None] | None:
        mut_fn = self.c.node_enclosing_fn.get(mut_node.id)
        post = int(self._await_order.is_post_await(mut_fn, mut_node))
        if mut_fn is None:
            return (post, mut_node.start_byte), None
        fn_ts = self.fn_earliest_ts.get(mut_fn.id)
        if fn_ts is None:
            return None
        return append_ts(fn_ts, mut_node.start_byte, post), mut_fn.id

    def _is_post_yield_read(self, read_fn, read_node) -> bool:
        return (
            read_fn.type in _GENERATOR_FN_TYPES
            and read_fn.id not in self._gen_full_drain
            and self._has_yield_before(read_fn, read_node)
        )

    @staticmethod
    def _is_racing_read(
        read_fn_id: int, post: int, racing: set[int], unawaited: set[int]
    ) -> bool:
        return read_fn_id in racing or bool(post and read_fn_id in unawaited)

    def _read_timing_info(self, read_node) -> tuple[Timestamp | None, int | None, bool]:
        read_fn = self.c.node_enclosing_fn.get(read_node.id)
        post = int(self._await_order.is_post_await(read_fn, read_node))
        if read_fn is None:
            return (post, read_node.start_byte), None, False
        fn_ts = self.fn_read_ts.get(read_fn.id)
        if fn_ts is None or self._is_post_yield_read(read_fn, read_node):
            return None, read_fn.id, False
        read_ts = append_ts(fn_ts, read_node.start_byte, post)
        if read_ts[0] == 1 and self._is_racing_read(
            read_fn.id, post, self._read_racing, self._read_inner_unawaited_all
        ):
            return None, read_fn.id, False
        top_racing = read_ts[0] == 1 and self._is_racing_read(
            read_fn.id, post, self._read_top_racing, self._read_top_unawaited_all
        )
        return read_ts, read_fn.id, top_racing

    def read_timestamp(self, read_node) -> tuple[Timestamp | None, int | None]:
        read_ts, read_fn_id, _ = self._read_timing_info(read_node)
        return read_ts, read_fn_id

    def precedes_read(self, mut_node, read_node) -> bool:
        mut_info = self.mut_timestamp(mut_node)
        if mut_info is None:
            return False
        mut_ts, mut_fn_id = mut_info
        read_ts, read_fn_id, top_racing = self._read_timing_info(read_node)
        if mut_fn_id == read_fn_id:
            return mut_node.start_byte < read_node.start_byte
        if read_ts is None:
            return True
        if top_racing and mut_ts[0] == 1 and mut_ts[1] != read_ts[1]:
            return True
        return ts_precedes(mut_ts, read_ts)


class _MutationIndex:
    """O(1)-query timing index over a set of property mutation events."""

    def __init__(self, timing: PropMutationTiming) -> None:
        self._timing = timing
        self._min_in_fn: dict[str | None, dict[int | None, int]] = {}
        self._top2: dict[str | None, list[tuple[Timestamp, int | None]]] = {}
        self._async_top3: dict[str | None, dict[int, set[int | None]]] = {}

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
        self._record_async_witness(prop, mut_ts, mut_fn_id)

    def _record_async_witness(
        self, prop: str | None, mut_ts: Timestamp, fn_id: int | None
    ) -> None:
        if mut_ts[0] != 1:
            return
        by_top = self._async_top3.setdefault(prop, {})
        top_call = mut_ts[1]
        bucket = by_top.get(top_call)
        if bucket is None:
            if len(by_top) < 3:
                by_top[top_call] = {fn_id}
        elif len(bucket) < 2:
            bucket.add(fn_id)

    def _has_async_race(
        self, key: str | None, read_fn_id: int | None, read_ts: Timestamp
    ) -> bool:
        read_top = read_ts[1]
        for top_call, fn_ids in self._async_top3.get(key, {}).items():
            if top_call != read_top and any(fid != read_fn_id for fid in fn_ids):
                return True
        return False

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
        self,
        key: str | None,
        read_fn_id: int | None,
        read_ts: Timestamp | None,
        top_racing: bool,
    ) -> bool:
        for mut_ts, fn_id in self._top2.get(key, ()):
            if fn_id == read_fn_id:
                continue
            if read_ts is None or ts_precedes(mut_ts, read_ts):
                return True
            break
        return bool(
            top_racing
            and read_ts is not None
            and self._has_async_race(key, read_fn_id, read_ts)
        )

    def has_preceding(self, prop: str, read_node) -> bool:
        read_ts, read_fn_id, top_racing = self._timing._read_timing_info(read_node)
        read_byte = read_node.start_byte
        for key in (prop, None):
            min_in_fn = self._min_in_fn.get(key)
            if min_in_fn is None:
                continue
            same_byte = min_in_fn.get(read_fn_id)
            if same_byte is not None and same_byte < read_byte:
                return True
            if self._other_fn_precedes(key, read_fn_id, read_ts, top_racing):
                return True
        return False
