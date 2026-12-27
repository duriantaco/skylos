"""Go subtest names, enclosing range loops and skips on testing parameters."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from skylos.done.go_syntax import (
    _STRING_NODES,
    _arguments,
    _body_calls,
    _body_tokens,
    _digest,
    _method_on,
    _param_name,
    _parameters,
    _range_source,
    _single_pointer_param,
    _string_value,
)

# Calls on a testing parameter that skip the rest of the test.
_SKIP_METHODS = frozenset({"Skip", "Skipf", "SkipNow"})
GuardedSkips = tuple[tuple[str, int], ...]


def _skip_site(call) -> tuple[str, int]:
    """Pair unchanged guarded calls even if their line numbers changed."""
    node = call.parent
    while node.type not in {
        "if_statement",
        "func_literal",
        "function_declaration",
        "method_declaration",
    }:
        node = node.parent
    condition = node.child_by_field_name("condition")
    tokens = _body_tokens(condition) if condition else []
    tokens.extend(_body_tokens(call))
    return _digest(" ".join(tokens)), call.start_point[0] + 1


def _new_guarded_skip(before: GuardedSkips, after: GuardedSkips) -> int | None:
    """Report one new site per test. Rewording or moving a skip is neutral."""
    if len(after) <= len(before):
        return None
    known = Counter(key for key, _ in before)
    for key, line in after:
        if not known[key]:
            return line
        known[key] -= 1
    return None


# Literal names and computed expressions occupy different namespaces. A
# printed position such as "#1" is never the identity of a computed case.
SubtestKey = tuple[str | tuple[str, ...], ...]


@dataclass(frozen=True)
class GoSubtest:
    """A ``t.Run`` whose function is written in place."""

    name: tuple[str, ...]  # the names of the subtests around it, then its own
    line: int
    body_hash: str
    markers: frozenset[str]
    key: SubtestKey
    parent_skipped: bool
    # False when the name is computed (``tt.name``): ``name`` holds a position.
    literal: bool = True
    conditional_skips: GuardedSkips = ()

    @property
    def label(self) -> str:
        return f'"{"/".join(self.name)}"'


def _statements(body) -> list:
    """The statements directly in a block (newer grammars wrap them in a
    ``statement_list``)."""
    statements = []
    for child in body.named_children:
        if child.type == "statement_list":
            statements.extend(c for c in child.named_children if c.type != "comment")
        elif child.type != "comment":
            statements.append(child)
    return statements


def _skip_markers(body, receiver: str | None) -> dict[int, str]:
    """Direct, unconditional skip calls by byte offset in the source file."""
    if receiver is None:
        return {}
    markers = {}
    for statement in _statements(body):
        if statement.type != "expression_statement" or not statement.named_children:
            continue
        call = statement.named_children[0]
        method = _method_on(call, {receiver})
        if method in _SKIP_METHODS:
            markers[call.start_byte] = f"{receiver}.{method}()"
    return markers


def _conditional_skips(body, receiver: str | None) -> GuardedSkips:
    """Guarded skips on this function's own testing parameter."""
    if not receiver or b"Skip" not in body.text:
        return ()
    # go_names also uses the package inventory, which imports this module.
    from skylos.done.go_names import _Scope

    scope = None
    sites = []
    for call, guarded in _body_calls(body):
        if not guarded or _method_on(call, {receiver}) not in _SKIP_METHODS:
            continue
        selector = call.child_by_field_name("function")
        # The outer parameter is outside the body. Any binding in the
        # body at the call site shadows it, including an if initializer.
        scope = scope or _Scope(body)
        if not scope.binds(selector.child_by_field_name("operand")):
            sites.append(_skip_site(call))
    return tuple(sites)


class _SubtestNames:
    """Go numbers repeated sibling names, including collisions with explicit suffixes."""

    def __init__(self) -> None:
        self.counts: Counter[tuple[str, ...]] = Counter()
        self.used: set[tuple[str, ...]] = set()
        self.computed = 0

    def name(self, scope: tuple[str, ...], title) -> tuple[str, ...]:
        if title.type not in _STRING_NODES:
            self.computed += 1
            return (*scope, f"#{self.computed}")
        label = _string_value(title)
        base = (*scope, label)
        while True:
            number = self.counts[base]
            self.counts[base] += 1
            suffix = f"#{number:02}" if number or not label else ""
            name = (*scope, label + suffix)
            if name not in self.used:
                self.used.add(name)
                return name


def _computed_key(call, title) -> tuple[str, ...]:
    """The name expression and the inputs of its enclosing range loops."""
    parts = [" ".join(_body_tokens(title))]
    node = call.parent
    while node is not None and node.type not in {
        "func_literal",
        "function_declaration",
    }:
        source = _range_source(node)
        if source is not None:
            parts.append(" ".join(_body_tokens(source)))
        node = node.parent
    return tuple(parts)


def _subtests(body, receiver: str | None, skips: dict[int, str]) -> list[GoSubtest]:
    found: list[GoSubtest] = []
    if receiver is None or b"Run" not in body.text:
        return found
    names = _SubtestNames()
    stack = [(body, frozenset({receiver}), None, min(skips, default=body.end_byte))]
    while stack:
        node, testing, parent, stop = stack.pop()
        function = _subtest_function(node, testing)
        if function is None:
            stack.extend(
                (n, testing, parent, stop) for n in reversed(node.named_children)
            )
            continue
        inner = _param_name(_parameters(function)[0])
        block = function.child_by_field_name("body")
        markers = _skip_markers(block, inner)
        case = _subtest(
            node, block, names, parent, markers, node.start_byte > stop, inner
        )
        found.append(case)
        nested = testing | {inner} if inner else testing
        # An earlier skip in any enclosing block also prevents this call.
        stack.append(
            (block, nested, case, min(stop, min(markers, default=block.end_byte)))
        )
    return found


def _subtest(
    node,
    block,
    names: _SubtestNames,
    parent: GoSubtest | None,
    markers: dict[int, str],
    parent_skipped: bool,
    receiver: str | None,
) -> GoSubtest:
    title = _arguments(node)[0]
    literal = title.type in _STRING_NODES
    part = _string_value(title) if literal else _computed_key(node, title)
    path = parent.key if parent else ()
    return GoSubtest(
        name=names.name(parent.name if parent else (), title),
        key=(*path, part),
        line=node.start_point[0] + 1,
        body_hash=_digest(" ".join(_body_tokens(block))),
        markers=frozenset(markers.values()),
        parent_skipped=parent_skipped,
        literal=literal,
        conditional_skips=() if markers else _conditional_skips(block, receiver),
    )


def _subtest_function(node, testing: frozenset[str]):
    """The function of a ``t.Run(name, func(t *testing.T) {...})`` call."""
    if _method_on(node, testing) != "Run":
        return None
    arguments = _arguments(node)
    if len(arguments) != 2 or arguments[1].type != "func_literal":
        return None
    return (
        arguments[1] if _single_pointer_param(_parameters(arguments[1]), "T") else None
    )
