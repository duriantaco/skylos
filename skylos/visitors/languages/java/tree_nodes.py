"""List the nodes of a parsed file once for all the passes over it."""

from __future__ import annotations

from weakref import WeakValueDictionary


class TreeNodes:
    """Every node below ``root_node``, in the order of the file."""

    def __init__(self, root_node) -> None:
        self.all = []
        self._positions: dict[int, int] | None = None
        stack = [root_node]
        while stack:
            node = stack.pop()
            self.all.append(node)
            children = node.children
            if children:
                stack.extend(reversed(children))

    def below(self, node) -> list:
        """``node`` and everything inside of it."""
        if self._positions is None:
            self._positions = {
                known.id: position for position, known in enumerate(self.all)
            }
        start = self._positions[node.id]
        return self.all[start : start + node.descendant_count]


# Only while a scan of the file holds on to them.
_KNOWN: WeakValueDictionary = WeakValueDictionary()


def tree_nodes(root_node) -> TreeNodes:
    known = _KNOWN.get(root_node)
    if known is None:
        known = _KNOWN[root_node] = TreeNodes(root_node)
    return known
