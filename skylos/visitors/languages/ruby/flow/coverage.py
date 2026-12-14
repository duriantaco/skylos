"""Which Ruby operations were checked and which inputs stayed unknown."""

from __future__ import annotations


class Coverage:
    def __init__(self):
        self._sinks: set[int] = set()
        self._unresolved: dict[tuple[int, str], None] = {}
        self._waiting: dict[tuple, tuple[int, str]] = {}
        self.reviews: dict[int, object] = {}

    def sink(self, node) -> None:
        self._sinks.add(node.start_byte)

    def unresolved(self, node, reason: str) -> None:
        self._unresolved[node.start_point[0] + 1, reason] = None

    def waiting(self, key: tuple, node, reason: str) -> None:
        """The input is an argument of a method whose callers are still unknown."""
        self._waiting[key] = node.start_point[0] + 1, reason

    def answered(self, key: tuple) -> None:
        self._waiting.pop(key, None)

    def review(self, node) -> None:
        """A loader that is worth reading although no input was traced to it."""
        self.reviews[node.start_byte] = node

    def report(self) -> dict:
        found = dict.fromkeys([*self._unresolved, *self._waiting.values()])
        rows = [{"line": line, "reason": reason} for line, reason in found]
        return {
            "status": "partial" if rows else "bounded",
            "checked_sinks": len(self._sinks),
            "unresolved": rows,
        }
