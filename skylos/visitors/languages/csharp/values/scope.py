"""What is known about the values in one C# body.

``ScopeValues`` records what holds where each expression runs: after
assignments, checks that leave the method, branches, loops and ``switch``. The
security scan then asks for the text of an argument with its safe parts taken
out. Code the model cannot follow is returned as written.
"""

from __future__ import annotations

import bisect
import itertools
import re
from collections.abc import Callable, Iterable

from .declared import declared_names
from .evaluator import Evaluator
from .facts import CONTAINED, NONE
from .flow import Flow, Knowledge, Record
from .parser import Expressions
from .program import Program
from .safe_text import Span, value_text

# Jumps, code that may be compiled out, pointers, and a second name for the
# same variable (``ref string same = ref input``).
_NOT_FOLLOWED_RE = re.compile(
    r"(?m)^\s*#\s*(?:if|elif|else)\b|\b(?:goto|unsafe)\b|=\s*ref\s"
)


class ScopeValues:
    def __init__(
        self,
        program: Program,
        owner,
        body: str,
        masked: str,
        params: Iterable[tuple[str, str]],
    ) -> None:
        self._program = program
        self._owner = owner
        self._body = body
        self._masked = masked
        self._types = dict(params)
        self._evaluator: Evaluator | None = None
        self._records: list[Record] = []

    def follow(
        self,
        contained: frozenset[str],
        is_tainted_path: Callable[[str], bool],
        *,
        captures: bool,
    ) -> ScopeValues:
        """``contained`` names the parameters that every caller in this file
        gives a path which stays in its folder; ``captures`` tells that the
        body may use variables of the code around it."""
        if _NOT_FOLLOWED_RE.search(self._masked):
            return self
        source = Expressions(self._body)
        declared = declared_names(source, 0, len(source.tokens))
        declared.update(self._types.keys())
        hidden = self._program.declared_names if captures else {}
        evaluator = Evaluator(
            self._program,
            self._owner,
            lambda name: declared[name] > 0 or hidden.get(name, 0) > 1,
            is_tainted_path,
            self._body,
        )
        flow = Flow(Knowledge(source, evaluator, declared, self._types), self._masked)
        env = {
            name: evaluator.declared(kind) | (CONTAINED if name in contained else NONE)
            for name, kind in self._types.items()
        }
        try:
            flow.follow({name: facts for name, facts in env.items() if facts})
        except RecursionError:
            return self
        self._evaluator = evaluator
        self._records = sorted(flow.records, key=lambda record: record.start)
        self._starts = [record.start for record in self._records]
        ends = (record.end for record in self._records)
        self._reach = list(itertools.accumulate(ends, max))
        return self

    def text(self, start: int, end: int, accepted: str = "") -> str:
        """``body[start:end]`` without the parts that are known to be safe."""
        written = self._body[start:end]
        try:
            return value_text(written, start, self._spans((start, end), accepted))
        except RecursionError:
            return written

    def _spans(self, around: Span, accepted: str) -> list[Span]:
        if self._evaluator is None:
            return []
        spans: list[Span] = []
        index = bisect.bisect_left(self._starts, around[1]) - 1
        while index >= 0 and self._reach[index] > around[0]:
            record = self._records[index]
            spans += self._evaluator.safe.spans(
                record.node, record.env, around, accepted
            )
            index -= 1
        return spans
