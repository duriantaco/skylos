"""Syntax nodes that a scan result names by position instead of holding.

A node keeps its whole module alive, so a worker that returns nodes returns
every tree it parsed and the parent keeps them all beside the shared cache.
A result carries the packed source and node positions instead. Reading a node
uses the run's shared tree, or parses the packed source again when the file
changed or its bodies were masked, so it always describes the analyzed text.
"""

from __future__ import annotations

import ast
import zlib
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path

from skylos.analysis.ast_cache import (
    MODE_STRICT,
    in_python_ast_cache_session,
    load_python_module,
)
from skylos.analysis.ast_mask import apply_body_mask


class SourceTree:
    """One analyzed module, held as text until a node is read."""

    __slots__ = ("_path", "_packed", "_mask", "_positions", "_nodes")

    def __init__(self, path, source: str, mask, positions: Iterable[int]):
        self._path = str(path)
        self._packed = zlib.compress(source.encode("utf-8", "surrogatepass"), 1)
        self._mask = mask
        self._positions = frozenset(positions)
        self._nodes = None

    def _parse(self) -> ast.Module:
        source = zlib.decompress(self._packed).decode("utf-8", "surrogatepass")
        if self._mask is None and in_python_ast_cache_session():
            current, tree = load_python_module(Path(self._path), MODE_STRICT)
            if current == source and tree is not None:
                return tree
        tree = ast.parse(source, filename=self._path)
        if self._mask is not None:
            tree, _masked = apply_body_mask(tree, self._mask)
        return tree

    def node_at(self, position: int) -> ast.AST:
        if self._nodes is None:
            self._nodes = {
                index: node
                for index, node in enumerate(ast.walk(self._parse()))
                if index in self._positions
            }
        return self._nodes[position]

    def release(self) -> None:
        self._nodes = None


class SourceNode:
    """A node of a :class:`SourceTree`, by its place in ``ast.walk`` order."""

    __slots__ = ("_tree", "_position", "lineno", "end_lineno")

    def __init__(self, tree: SourceTree, position: int, node: ast.AST):
        self._tree = tree
        self._position = position
        self.lineno = getattr(node, "lineno", None)
        self.end_lineno = getattr(node, "end_lineno", None)

    def resolve(self) -> ast.AST:
        return self._tree.node_at(self._position)

    def release(self) -> None:
        self._tree.release()


class SourceNodeMap(Mapping):
    """A read-only name to node mapping whose nodes are read on demand."""

    __slots__ = ("_items",)

    def __init__(self, items: Mapping):
        self._items = dict(items)

    def __getitem__(self, name):
        node = self._items[name]
        return node.resolve() if isinstance(node, SourceNode) else node

    def __iter__(self) -> Iterator:
        return iter(self._items)

    def __len__(self) -> int:
        return len(self._items)

    def __contains__(self, name) -> bool:
        return name in self._items


def _positions(tree, nodes: Iterable) -> dict[int, int]:
    """Place in ``ast.walk`` order of each given node, by its ``id``."""
    held = {id(node) for node in nodes if isinstance(node, ast.AST)}
    if not held:
        return {}
    return {
        id(node): index for index, node in enumerate(ast.walk(tree)) if id(node) in held
    }


def detach_source_nodes(tree, path, source: str, mask, visitors) -> None:
    """Replace the nodes held by one file's results with their positions."""
    definitions = visitors.visitor.defs
    framework = visitors.framework_visitor
    class_defs = getattr(framework, "class_defs", None) or {}
    nodes = [*(item.node for item in definitions), *class_defs.values()]
    positions = _positions(tree, nodes)
    if not positions:
        return
    source_tree = SourceTree(path, source, mask, positions.values())

    def detached(node):
        position = positions.get(id(node))
        return node if position is None else SourceNode(source_tree, position, node)

    for item in definitions:
        item.node = detached(item.node)
    if class_defs:
        framework.class_defs = SourceNodeMap(
            {name: detached(node) for name, node in class_defs.items()}
        )
