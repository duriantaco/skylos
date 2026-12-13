"""Unified Basic-Block Control-Flow Graph (CFG) & Cooper-Harvey-Kennedy Dominators.

Builds a lightweight, strictly O(|V|+|E|), AST-non-mutating intra-procedural
basic-block CFG for any Python function (FunctionDef / AsyncFunctionDef) or
module, along with Reverse Post-Order (RPO) traversal and Cooper-Harvey-Kennedy
immediate dominators.

Design invariants:
- Zero mutation of AST nodes (all statement/expression lookups use out-of-band
  id(node) dicts).
- Does NOT descend into nested FunctionDef / AsyncFunctionDef / ClassDef bodies
  when building an enclosing scope's CFG.
- Inside ``try`` bodies, statements are placed in individual micro-blocks with
  pre-statement ``EXCEPT`` edges to every handler, so exception-swallowing
  handlers faithfully see pre-statement variable state (e.g., ``try: x = int(x)
  except ValueError: pass`` preserves taint on ``x`` along the ``EXCEPT`` edge).
- ``assert cond`` models a branch whose ``TRUE`` edge continues execution and
  whose ``FALSE`` edge terminates to exit, enabling dominating guard narrowing.
- Cached per AST node identity with automatic invalidation via ``ast_cache``.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Callable, Iterable

from skylos.analysis.ast_cache import register_dependent_clear

EDGE_FALLTHROUGH = "fallthrough"
EDGE_TRUE = "true"
EDGE_FALSE = "false"
EDGE_EXCEPT = "except"
EDGE_FINALLY = "finally"
EDGE_BACKEDGE = "backedge"
EDGE_JUMP = "jump"

_NESTED_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_TRY_TYPES = (
    (ast.Try, ast.TryStar) if hasattr(ast, "TryStar") else (ast.Try,)
)

_MAX_CFG_CACHE = 4096
_CFG_CACHE: dict[int, FunctionCFG] = {}


def _clear_cfg_cache() -> None:
    _CFG_CACHE.clear()


register_dependent_clear(_clear_cfg_cache)


@dataclass(slots=True, frozen=True)
class CFGEdge:
    """Directed edge between two BasicBlocks."""

    src: int
    dst: int
    kind: str = EDGE_FALLTHROUGH
    condition: ast.AST | None = None


@dataclass(slots=True)
class BasicBlock:
    """Straight-line sequence of AST statements with explicit CFG edges."""

    id: int
    stmts: list[ast.AST] = field(default_factory=list)
    succs: list[CFGEdge] = field(default_factory=list)
    preds: list[CFGEdge] = field(default_factory=list)
    is_entry: bool = False
    is_exit: bool = False
    # For compound headers (With / For / AsyncFor / ExceptHandler / MatchCase)
    # that bind targets or evaluate expressions before entering their body.
    header_node: ast.AST | None = None


class FunctionCFG:
    """Intra-procedural basic-block CFG with RPO ordering and CHK dominators."""

    __slots__ = (
        "node",
        "entry_id",
        "exit_id",
        "blocks",
        "rpo",
        "rpo_index",
        "idom",
        "dom_children",
        "stmt_to_block",
        "_node_to_block",
        "_node_to_stmt_idx",
        "_reachable_set",
    )

    def __init__(
        self,
        node: ast.AST,
        entry_id: int,
        exit_id: int,
        blocks: list[BasicBlock],
        stmt_to_block: dict[int, int],
    ) -> None:
        self.node = node
        self.entry_id = entry_id
        self.exit_id = exit_id
        self.blocks = blocks
        self.stmt_to_block = stmt_to_block
        self._node_to_block: dict[int, int] | None = None
        self._node_to_stmt_idx: dict[int, int] | None = None

        self.rpo = _compute_rpo(blocks, entry_id)
        self.rpo_index = {bid: idx for idx, bid in enumerate(self.rpo)}
        self._reachable_set = frozenset(self.rpo)
        self.idom = _compute_chk_dominators(blocks, entry_id, self.rpo, self.rpo_index)
        dom_children: dict[int, list[int]] = {bid: [] for bid in self.rpo}
        for bid, dom in self.idom.items():
            if bid != entry_id and dom in dom_children:
                dom_children[dom].append(bid)
        self.dom_children = dom_children

    @property
    def reachable_blocks(self) -> frozenset[int]:
        return self._reachable_set

    def dominates(self, a: int, b: int) -> bool:
        """Return True iff block ``a`` dominates block ``b``."""
        if a == b:
            return b in self._reachable_set
        if b not in self.idom or a not in self._reachable_set:
            return False
        cur = b
        entry = self.entry_id
        idom = self.idom
        while cur != entry:
            parent = idom.get(cur)
            if parent is None or parent == cur:
                return False
            if parent == a:
                return True
            cur = parent
        return a == entry

    def block_for_node(self, node: ast.AST) -> int | None:
        """Return the BasicBlock id owning AST node ``node`` in this scope."""
        bid = self.stmt_to_block.get(id(node))
        if bid is not None:
            return bid
        if self._node_to_block is None:
            self._build_node_index()
        return self._node_to_block.get(id(node))

    def block_and_stmt_index(self, node: ast.AST) -> tuple[int, int] | None:
        """Return (block_id, stmt_index) in O(1); stmt_index=-1 means header."""
        if self._node_to_block is None:
            self._build_node_index()
        nid = id(node)
        bid = self._node_to_block.get(nid)
        if bid is None:
            return None
        return bid, self._node_to_stmt_idx.get(nid, -1)

    def _build_node_index(self) -> None:
        mapping: dict[int, int] = dict(self.stmt_to_block)
        stmt_idx_map: dict[int, int] = {}
        for blk in self.blocks:
            bid = blk.id
            entries: list[tuple[ast.AST, int]] = []
            if blk.header_node is not None:
                entries.append((blk.header_node, -1))
            for idx, stmt in enumerate(blk.stmts):
                entries.append((stmt, idx))
            # Condition expressions carried on outgoing edges sit after block stmts.
            after_idx = len(blk.stmts)
            for edge in blk.succs:
                if edge.condition is not None:
                    entries.append((edge.condition, after_idx))
            for root, sidx in entries:
                stack = [root]
                while stack:
                    cur = stack.pop()
                    cid = id(cur)
                    if cid not in mapping:
                        mapping[cid] = bid
                    if cid not in stmt_idx_map:
                        stmt_idx_map[cid] = sidx
                    if isinstance(cur, _NESTED_SCOPES) and cur is not self.node:
                        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            for child in cur.decorator_list:
                                stack.append(child)
                            for child in cur.args.defaults:
                                stack.append(child)
                            for child in cur.args.kw_defaults:
                                if child is not None:
                                    stack.append(child)
                        elif isinstance(cur, ast.ClassDef):
                            for child in cur.decorator_list:
                                stack.append(child)
                            for child in cur.bases:
                                stack.append(child)
                            for kw in cur.keywords:
                                stack.append(kw.value)
                        continue
                    if isinstance(cur, (ast.If, ast.While, ast.For, ast.AsyncFor)):
                        if isinstance(cur, ast.If):
                            stack.append(cur.test)
                        elif isinstance(cur, ast.While):
                            stack.append(cur.test)
                        else:
                            stack.append(cur.target)
                            stack.append(cur.iter)
                        continue
                    if isinstance(cur, (ast.With, ast.AsyncWith)):
                        for item in cur.items:
                            stack.append(item)
                        continue
                    if isinstance(cur, _TRY_TYPES):
                        continue
                    if isinstance(cur, ast.ExceptHandler):
                        if cur.type is not None:
                            stack.append(cur.type)
                        continue
                    if hasattr(ast, "Match") and isinstance(cur, ast.Match):
                        stack.append(cur.subject)
                        continue
                    if hasattr(ast, "match_case") and isinstance(cur, ast.match_case):
                        stack.append(cur.pattern)
                        if cur.guard is not None:
                            stack.append(cur.guard)
                        continue
                    for child in ast.iter_child_nodes(cur):
                        stack.append(child)
        self._node_to_block = mapping
        self._node_to_stmt_idx = stmt_idx_map

    def unreachable_blocks(self) -> list[BasicBlock]:
        """Return structurally unreachable non-exit blocks."""
        reach = self._reachable_set
        return [
            blk
            for blk in self.blocks
            if blk.id not in reach and not blk.is_exit and (blk.stmts or blk.header_node)
        ]


def _compute_rpo(blocks: list[BasicBlock], entry_id: int) -> list[int]:
    """Iterative DFS Reverse Post-Order reachable from ``entry_id``."""
    visited = bytearray(len(blocks))
    postorder: list[int] = []
    # Explicit stack of (block_id, next_succ_index) avoids RecursionError on deep CFGs.
    stack: list[tuple[int, int]] = [(entry_id, 0)]
    visited[entry_id] = 1
    while stack:
        bid, idx = stack[-1]
        succs = blocks[bid].succs
        if idx < len(succs):
            stack[-1] = (bid, idx + 1)
            dst = succs[idx].dst
            if not visited[dst]:
                visited[dst] = 1
                stack.append((dst, 0))
        else:
            stack.pop()
            postorder.append(bid)
    postorder.reverse()
    return postorder


def _compute_chk_dominators(
    blocks: list[BasicBlock],
    entry_id: int,
    rpo: list[int],
    rpo_index: dict[int, int],
) -> dict[int, int]:
    """Cooper-Harvey-Kennedy (2001) iterative immediate dominator algorithm."""
    doms: dict[int, int] = {entry_id: entry_id}

    def intersect(b1: int, b2: int) -> int:
        f1 = b1
        f2 = b2
        while f1 != f2:
            while rpo_index[f1] > rpo_index[f2]:
                f1 = doms[f1]
            while rpo_index[f2] > rpo_index[f1]:
                f2 = doms[f2]
        return f1

    changed = True
    while changed:
        changed = False
        for bid in rpo:
            if bid == entry_id:
                continue
            new_idom: int | None = None
            for edge in blocks[bid].preds:
                p = edge.src
                if p in doms:
                    if new_idom is None:
                        new_idom = p
                    else:
                        new_idom = intersect(p, new_idom)
            if new_idom is not None and doms.get(bid) != new_idom:
                doms[bid] = new_idom
                changed = True
    return doms


@dataclass(slots=True)
class _LoopContext:
    header_id: int
    after_id: int


@dataclass(slots=True)
class _TryContext:
    handler_entries: list[int]
    finally_entry: int | None


class _CFGBuilder:
    """Single-pass linear Python AST -> BasicBlock CFG builder."""

    def __init__(
        self,
        root: ast.AST,
        never_returns: Callable[[ast.Call], bool] | None = None,
    ) -> None:
        self.root = root
        self._never_returns = never_returns
        self.blocks: list[BasicBlock] = []
        self.stmt_to_block: dict[int, int] = {}
        self.entry_id = self._new_block(is_entry=True)
        self.exit_id = self._new_block(is_exit=True)
        self._loop_stack: list[_LoopContext] = []
        self._try_stack: list[_TryContext] = []

    def _new_block(
        self,
        *,
        is_entry: bool = False,
        is_exit: bool = False,
        header_node: ast.AST | None = None,
    ) -> int:
        bid = len(self.blocks)
        blk = BasicBlock(
            id=bid,
            is_entry=is_entry,
            is_exit=is_exit,
            header_node=header_node,
        )
        self.blocks.append(blk)
        if header_node is not None:
            self.stmt_to_block[id(header_node)] = bid
        return bid

    def _add_edge(
        self,
        src: int,
        dst: int,
        kind: str = EDGE_FALLTHROUGH,
        condition: ast.AST | None = None,
    ) -> None:
        src_blk = self.blocks[src]
        for existing in src_blk.succs:
            if (
                existing.dst == dst
                and existing.kind == kind
                and existing.condition is condition
            ):
                return
        edge = CFGEdge(src=src, dst=dst, kind=kind, condition=condition)
        src_blk.succs.append(edge)
        self.blocks[dst].preds.append(edge)

    def _add_except_edges_from(self, src: int) -> None:
        """Connect ``src`` to active enclosing try-handlers (and finally)."""
        if not self._try_stack:
            return
        ctx = self._try_stack[-1]
        for h_entry in ctx.handler_entries:
            self._add_edge(src, h_entry, EDGE_EXCEPT)
        if not ctx.handler_entries and ctx.finally_entry is not None:
            self._add_edge(src, ctx.finally_entry, EDGE_EXCEPT)

    def _in_try(self) -> bool:
        return bool(self._try_stack)

    def _emit_stmt(self, cur: int, stmt: ast.AST) -> int:
        """Emit a simple statement into ``cur`` (splitting in try blocks)."""
        if self._in_try():
            # Pre-statement block gets the EXCEPT edge so handlers see
            # state BEFORE a potentially-raising statement completes.
            self._add_except_edges_from(cur)
            if self.blocks[cur].stmts or self.blocks[cur].header_node is not None:
                nxt = self._new_block()
                self._add_edge(cur, nxt, EDGE_FALLTHROUGH)
                self._add_except_edges_from(nxt)
                cur = nxt
            self.blocks[cur].stmts.append(stmt)
            self.stmt_to_block[id(stmt)] = cur
            after = self._new_block()
            self._add_edge(cur, after, EDGE_FALLTHROUGH)
            return after
        self.blocks[cur].stmts.append(stmt)
        self.stmt_to_block[id(stmt)] = cur
        return cur

    def build(self) -> FunctionCFG:
        body: Iterable[ast.stmt] = getattr(self.root, "body", ()) or ()
        end = self._build_stmts(self.entry_id, list(body))
        if end is not None:
            self._add_edge(end, self.exit_id, EDGE_FALLTHROUGH)
        return FunctionCFG(
            node=self.root,
            entry_id=self.entry_id,
            exit_id=self.exit_id,
            blocks=self.blocks,
            stmt_to_block=self.stmt_to_block,
        )

    def _build_stmts(self, cur: int, stmts: list[ast.stmt]) -> int | None:
        for stmt in stmts:
            if cur is None:
                # Statements after an unconditional terminator go into a
                # disconnected unreachable block so CFG reachability sees them.
                cur = self._new_block()
            cur = self._build_stmt(cur, stmt)
        return cur

    def _build_stmt(self, cur: int, stmt: ast.stmt) -> int | None:
        if isinstance(stmt, ast.If):
            return self._build_if(cur, stmt)
        if isinstance(stmt, ast.While):
            return self._build_while(cur, stmt)
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            return self._build_for(cur, stmt)
        if isinstance(stmt, _TRY_TYPES):
            return self._build_try(cur, stmt)
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            return self._build_with(cur, stmt)
        if hasattr(ast, "Match") and isinstance(stmt, ast.Match):
            return self._build_match(cur, stmt)
        if isinstance(stmt, ast.Assert):
            return self._build_assert(cur, stmt)
        if isinstance(stmt, ast.Return):
            cur = self._emit_stmt(cur, stmt)
            self._jump_to_exit(cur, EDGE_JUMP)
            return None
        if isinstance(stmt, ast.Raise) or self._is_never_returning(stmt):
            cur = self._emit_stmt(cur, stmt)
            if self._try_stack:
                self._add_except_edges_from(cur)
                if not self._try_stack[-1].handler_entries:
                    self._jump_to_exit(cur, EDGE_JUMP)
            else:
                self._jump_to_exit(cur, EDGE_JUMP)
            return None
        if isinstance(stmt, ast.Break):
            cur = self._emit_stmt(cur, stmt)
            if self._loop_stack:
                self._add_edge(cur, self._loop_stack[-1].after_id, EDGE_JUMP)
            else:
                self._add_edge(cur, self.exit_id, EDGE_JUMP)
            return None
        if isinstance(stmt, ast.Continue):
            cur = self._emit_stmt(cur, stmt)
            if self._loop_stack:
                self._add_edge(cur, self._loop_stack[-1].header_id, EDGE_BACKEDGE)
            else:
                self._add_edge(cur, self.exit_id, EDGE_JUMP)
            return None
        # Simple statements (Assign, AnnAssign, AugAssign, Expr, Import,
        # FunctionDef, ClassDef, Pass, Delete, Global, Nonlocal, TypeAlias...)
        return self._emit_stmt(cur, stmt)

    def _is_never_returning(self, stmt: ast.stmt) -> bool:
        return (
            self._never_returns is not None
            and isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Call)
            and self._never_returns(stmt.value)
        )

    def _jump_to_exit(self, src: int, kind: str) -> None:
        # If enclosed in a try-finally, route through finally before exiting.
        for ctx in reversed(self._try_stack):
            if ctx.finally_entry is not None:
                self._add_edge(src, ctx.finally_entry, EDGE_FINALLY)
                return
        self._add_edge(src, self.exit_id, kind)

    def _build_assert(self, cur: int, stmt: ast.Assert) -> int:
        if self._in_try():
            self._add_except_edges_from(cur)
        self.stmt_to_block[id(stmt)] = cur
        # Keep the assert stmt in cur so its expressions are mapped, then
        # branch on stmt.test: TRUE continues, FALSE raises AssertionError.
        self.blocks[cur].stmts.append(stmt)
        after = self._new_block()
        self._add_edge(cur, after, EDGE_TRUE, condition=stmt.test)
        fail = self._new_block()
        self._add_edge(cur, fail, EDGE_FALSE, condition=stmt.test)
        if self._try_stack:
            self._add_except_edges_from(fail)
        else:
            self._add_edge(fail, self.exit_id, EDGE_JUMP)
        return after

    def _build_if(self, cur: int, stmt: ast.If) -> int | None:
        if self._in_try():
            self._add_except_edges_from(cur)
        if self.blocks[cur].stmts or self.blocks[cur].header_node is not None:
            cond_blk = self._new_block(header_node=stmt)
            self._add_edge(cur, cond_blk, EDGE_FALLTHROUGH)
            cur = cond_blk
        else:
            self.blocks[cur].header_node = stmt
            self.stmt_to_block[id(stmt)] = cur

        then_entry = self._new_block()
        self._add_edge(cur, then_entry, EDGE_TRUE, condition=stmt.test)
        then_end = self._build_stmts(then_entry, stmt.body)

        if stmt.orelse:
            else_entry = self._new_block()
            self._add_edge(cur, else_entry, EDGE_FALSE, condition=stmt.test)
            else_end = self._build_stmts(else_entry, stmt.orelse)
        else:
            else_entry = self._new_block()
            self._add_edge(cur, else_entry, EDGE_FALSE, condition=stmt.test)
            else_end = else_entry

        if then_end is None and else_end is None:
            return None
        merge = self._new_block()
        if then_end is not None:
            self._add_edge(then_end, merge, EDGE_FALLTHROUGH)
        if else_end is not None:
            self._add_edge(else_end, merge, EDGE_FALLTHROUGH)
        return merge

    def _build_while(self, cur: int, stmt: ast.While) -> int:
        header = self._new_block(header_node=stmt)
        self._add_edge(cur, header, EDGE_FALLTHROUGH)
        if self._in_try():
            self._add_except_edges_from(header)

        body_entry = self._new_block()
        after = self._new_block()
        self._add_edge(header, body_entry, EDGE_TRUE, condition=stmt.test)

        self._loop_stack.append(_LoopContext(header_id=header, after_id=after))
        body_end = self._build_stmts(body_entry, stmt.body)
        self._loop_stack.pop()

        if body_end is not None:
            self._add_edge(body_end, header, EDGE_BACKEDGE)

        if stmt.orelse:
            else_entry = self._new_block()
            self._add_edge(header, else_entry, EDGE_FALSE, condition=stmt.test)
            else_end = self._build_stmts(else_entry, stmt.orelse)
            if else_end is not None:
                self._add_edge(else_end, after, EDGE_FALLTHROUGH)
        else:
            self._add_edge(header, after, EDGE_FALSE, condition=stmt.test)

        return after

    def _build_for(self, cur: int, stmt: ast.For | ast.AsyncFor) -> int:
        header = self._new_block(header_node=stmt)
        self._add_edge(cur, header, EDGE_FALLTHROUGH)
        if self._in_try():
            self._add_except_edges_from(header)

        body_entry = self._new_block()
        after = self._new_block()
        self._add_edge(header, body_entry, EDGE_TRUE)

        self._loop_stack.append(_LoopContext(header_id=header, after_id=after))
        body_end = self._build_stmts(body_entry, stmt.body)
        self._loop_stack.pop()

        if body_end is not None:
            self._add_edge(body_end, header, EDGE_BACKEDGE)

        if stmt.orelse:
            else_entry = self._new_block()
            self._add_edge(header, else_entry, EDGE_FALSE)
            else_end = self._build_stmts(else_entry, stmt.orelse)
            if else_end is not None:
                self._add_edge(else_end, after, EDGE_FALLTHROUGH)
        else:
            self._add_edge(header, after, EDGE_FALSE)

        return after

    def _build_with(self, cur: int, stmt: ast.With | ast.AsyncWith) -> int | None:
        hdr = self._new_block(header_node=stmt)
        self._add_edge(cur, hdr, EDGE_FALLTHROUGH)
        if self._in_try():
            self._add_except_edges_from(hdr)
        # Python context managers may suppress exceptions via __exit__ returning
        # True, so exceptions raised inside a ``with`` body can resume after it.
        after = self._new_block()
        self._try_stack.append(
            _TryContext(handler_entries=[after], finally_entry=None)
        )
        body_end = self._build_stmts(hdr, stmt.body)
        self._try_stack.pop()
        if body_end is not None:
            self._add_edge(body_end, after, EDGE_FALLTHROUGH)
        if not self.blocks[after].preds:
            return None
        return after

    def _build_try(self, cur: int, stmt: ast.Try) -> int | None:
        self.stmt_to_block[id(stmt)] = cur
        handler_entries = [self._new_block(header_node=h) for h in stmt.handlers]
        finally_entry = self._new_block() if stmt.finalbody else None

        self._try_stack.append(
            _TryContext(handler_entries=handler_entries, finally_entry=finally_entry)
        )
        try_entry = self._new_block()
        self._add_edge(cur, try_entry, EDGE_FALLTHROUGH)
        try_end = self._build_stmts(try_entry, stmt.body)
        self._try_stack.pop()

        # orelse runs only when try finishes without raising; exceptions in
        # orelse are NOT caught by this try's handlers.
        if stmt.orelse and try_end is not None:
            normal_end = self._build_stmts(try_end, stmt.orelse)
        else:
            normal_end = try_end

        handler_ends: list[int] = []
        for handler, h_entry in zip(stmt.handlers, handler_entries):
            if finally_entry is not None:
                # Exceptions / returns inside a handler still run finally.
                self._try_stack.append(
                    _TryContext(handler_entries=[], finally_entry=finally_entry)
                )
                h_end = self._build_stmts(h_entry, handler.body)
                self._try_stack.pop()
            else:
                h_end = self._build_stmts(h_entry, handler.body)
            if h_end is not None:
                handler_ends.append(h_end)

        live_exits: list[int] = []
        if normal_end is not None:
            live_exits.append(normal_end)
        live_exits.extend(handler_ends)

        if finally_entry is not None:
            for end_id in live_exits:
                self._add_edge(end_id, finally_entry, EDGE_FINALLY)
            if not live_exits and not self.blocks[finally_entry].preds:
                # Finally unreachable on normal/handler paths (only via exit/except)
                pass
            fin_end = self._build_stmts(finally_entry, stmt.finalbody)
            if not live_exits:
                # All non-finally paths terminated (return/raise); if finally
                # itself falls through, execution still terminates.
                if fin_end is not None:
                    self._add_edge(fin_end, self.exit_id, EDGE_JUMP)
                return None
            return fin_end

        if not live_exits:
            return None
        merge = self._new_block()
        for end_id in live_exits:
            self._add_edge(end_id, merge, EDGE_FALLTHROUGH)
        return merge

    def _build_match(self, cur: int, stmt: ast.AST) -> int | None:
        hdr = self._new_block(header_node=stmt)
        self._add_edge(cur, hdr, EDGE_FALLTHROUGH)
        cur_test = hdr
        exits: list[int] = []
        has_irrefutable = False
        cases = getattr(stmt, "cases", ())
        for case in cases:
            case_entry = self._new_block(header_node=case)
            guard = getattr(case, "guard", None)
            self._add_edge(cur_test, case_entry, EDGE_TRUE, condition=guard)
            case_end = self._build_stmts(case_entry, case.body)
            if case_end is not None:
                exits.append(case_end)
            pattern = getattr(case, "pattern", None)
            is_wildcard = (
                guard is None
                and hasattr(ast, "MatchAs")
                and isinstance(pattern, ast.MatchAs)
                and pattern.pattern is None
            )
            if is_wildcard:
                has_irrefutable = True
                break
            next_test = self._new_block()
            self._add_edge(cur_test, next_test, EDGE_FALSE, condition=guard)
            cur_test = next_test

        if not has_irrefutable:
            exits.append(cur_test)
        if not exits:
            return None
        merge = self._new_block()
        for end_id in exits:
            self._add_edge(end_id, merge, EDGE_FALLTHROUGH)
        return merge


def build_function_cfg(
    node: ast.AST,
    *,
    use_cache: bool = True,
    never_returns: Callable[[ast.Call], bool] | None = None,
) -> FunctionCFG:
    """Build or retrieve cached ``FunctionCFG`` for a function or module.

    ``never_returns`` names the calls that always raise or exit, so control
    leaves the block there as it does at ``raise``. Such a graph depends on the
    caller's proof and is never shared through the cache."""
    if never_returns is not None:
        return _CFGBuilder(node, never_returns).build()
    if use_cache:
        key = id(node)
        cached = _CFG_CACHE.get(key)
        if cached is not None and cached.node is node:
            return cached
        cfg = _CFGBuilder(node).build()
        if len(_CFG_CACHE) >= _MAX_CFG_CACHE:
            _CFG_CACHE.clear()
        _CFG_CACHE[key] = cfg
        return cfg
    return _CFGBuilder(node).build()
