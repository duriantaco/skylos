"""Private Ruby methods that other files reach through inheritance.

A call without a receiver looks the method up on the object's class. When a
parent or a mixin calls ``clone_repo``, the private override in a subclass
runs, whichever file defines it. ``super`` runs the version above.
"""

from __future__ import annotations

from collections import defaultdict

SELF_CALL_PREFIX = "~self."
SUPER_PREFIX = "~super."
LINEAGE_PREFIX = "~lineage."
ANY_METHOD = "*"

# Classes every Ruby has. They never call a method the project names.
_BUILTIN_CLASSES = frozenset(
    """
    ArgumentError Array BasicObject Binding Class ClosedQueueError Comparable Complex
    Data Delegator Dir EOFError Encoding EncodingError Enumerable Enumerator Exception
    FalseClass FiberError File FloatDomainError Float FrozenError Hash IO IOError
    IndexError Integer Interrupt Kernel KeyError LoadError LocalJumpError Marshal
    MatchData Method Module Monitor MonitorMixin Mutex NameError NilClass NoMatchingPatternError
    NoMemoryError NoMethodError NotImplementedError Numeric Object ObjectSpace OpenStruct
    Pathname Proc Process Queue Random Range RangeError Rational Regexp RegexpError
    RuntimeError ScriptError SecurityError Set SignalException SimpleDelegator Singleton
    SizedQueue StandardError StopIteration String StringIO StringScanner Struct Symbol
    SyntaxError SystemCallError SystemExit SystemStackError Tempfile Thread ThreadError
    Time TrueClass TypeError UncaughtThrowError UnboundMethod ZeroDivisionError
    """.split()
)


def lineage_reference(owner: str, base: str) -> str:
    return f"{LINEAGE_PREFIX}{owner}<{base}"


class RubyInheritance:
    """Which classes share a method lookup path, across the project."""

    def __init__(self, definitions, references):
        self._names = {
            definition.name for definition in definitions if definition.type == "class"
        }
        self._by_last = defaultdict(set)
        for name in self._names:
            self._by_last[name.rpartition(".")[2]].add(name)
        self._methods = defaultdict(list)
        for definition in definitions:
            if definition.type == "method":
                owner, _, method = definition.name.replace("#", ".").rpartition(".")
                self._methods[owner].append((method, definition))
        self._above = defaultdict(set)
        self._below = defaultdict(set)
        self._unclear = set()
        for reference in references:
            if reference.startswith(LINEAGE_PREFIX):
                owner, _, base = reference[len(LINEAGE_PREFIX) :].partition("<")
                self._connect(owner, base)
        self._related = {}

    def _connect(self, owner: str, base: str) -> None:
        lower = self._resolve(owner, owner.rpartition(".")[0]) or {owner}
        upper = self._resolve(base, owner)
        if not upper and self._may_be_generated(base):
            self._unclear |= lower
        for child in lower:
            for parent in upper - {child}:
                self._above[child].add(parent)
                self._below[parent].add(child)

    def _resolve(self, name: str, namespace: str) -> set[str]:
        """Project classes ``name`` can mean inside ``namespace``."""
        parts = namespace.split(".") if namespace else []
        for size in range(len(parts), -1, -1):
            candidate = ".".join([*parts[:size], name])
            if candidate in self._names:
                return {candidate}
        return {
            known
            for known in self._by_last.get(name.rpartition(".")[2], ())
            if known.endswith("." + name)
        }

    def _may_be_generated(self, base: str) -> bool:
        """A base the project may build at run time, such as ``TitleBase``.

        A namespace the project does not define belongs to a library, and a
        library does not call private methods it has never heard of.
        """
        root = base.partition(".")[0]
        if root != base:
            return root in self._names
        return base not in _BUILTIN_CLASSES

    @staticmethod
    def _closure(start: set[str], edges) -> set[str]:
        found, pending = set(start), list(start)
        while pending:
            for name in edges.get(pending.pop(), ()):
                if name not in found:
                    found.add(name)
                    pending.append(name)
        return found

    def _lookup_path(self, owner: str) -> set[str]:
        """Classes whose methods an object running ``owner``'s code can have."""
        related = self._related.get(owner)
        if related is None:
            below = self._closure({owner}, self._below)
            related = self._closure(below, self._above)
            self._related[owner] = related
        return related

    def called(self, reference: str) -> list:
        """Definitions a ``SELF_CALL_PREFIX`` reference can run."""
        owner, _, method = reference[len(SELF_CALL_PREFIX) :].rpartition(".")
        classes = self._lookup_path(owner)
        if ANY_METHOD not in method:
            classes = classes | self._unclear
        return self._select(classes, method)

    def above(self, reference: str) -> list:
        """Definitions a ``SUPER_PREFIX`` reference can run."""
        owner, _, method = reference[len(SUPER_PREFIX) :].rpartition(".")
        return self._select(self._closure({owner}, self._above) - {owner}, method)

    def _select(self, classes: set[str], method: str) -> list:
        start, computed, end = method.partition(ANY_METHOD)
        return [
            definition
            for name in classes
            for simple_name, definition in self._methods.get(name, ())
            if simple_name == method
            or (computed and simple_name.startswith(start) and simple_name.endswith(end))
        ]
