"""Synchronous lock-guard-across-await analysis for Rust async code (Q401)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from itertools import groupby

_SYNC_LOCK_TYPES = frozenset(
    {
        "std::sync::Mutex",
        "std::sync::RwLock",
        "parking_lot::Mutex",
        "parking_lot::RwLock",
    }
)
_LOCK_METHODS = frozenset({"lock", "read", "write"})
_UNWRAP_METHODS = frozenset({"unwrap", "expect"})
_ASYNC_BOUNDARIES = frozenset({"closure_expression", "async_block"})
_IDENT_NODE = "identifier"
_CALL_NODE = "call_expression"
_PAT_FIELD = "pattern"
_FUNCTION_FIELD = "function"
_BLOCK_NODE = "block"
_ARC_TYPES = frozenset({"Arc", "std::sync::Arc", "alloc::sync::Arc"})


def _node_text(node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _resolve_path(path_text: str, imports: dict[str, str]) -> str:
    cleaned = path_text.strip().removeprefix("::")
    parts = cleaned.split("::")
    if parts and parts[0] in imports:
        base = imports[parts[0]].removeprefix("::")
        return "::".join([base, *parts[1:]]) if len(parts) > 1 else base
    return cleaned


def _type_path(node, source: bytes, imports: dict[str, str]) -> str | None:
    if node is not None and node.type == "generic_type":
        node = node.child_by_field_name("type")
    return (
        _resolve_path(_node_text(node, source), imports) if node is not None else None
    )


def _is_sync_lock_type(type_node, source: bytes, imports: dict[str, str]) -> bool:
    while type_node is not None and type_node.type == "reference_type":
        type_node = type_node.child_by_field_name("type")
    path = _type_path(type_node, source, imports)
    if path in _SYNC_LOCK_TYPES:
        return True
    if path not in _ARC_TYPES:
        return False
    args = type_node.child_by_field_name("type_arguments")
    inner = args.named_children[0] if args is not None and args.named_children else None
    return _type_path(inner, source, imports) in _SYNC_LOCK_TYPES


def _constructor_type(expr, source: bytes, imports: dict[str, str]) -> str | None:
    if expr is None or expr.type != _CALL_NODE:
        return None
    fn = expr.child_by_field_name(_FUNCTION_FIELD)
    if fn is None or fn.type != "scoped_identifier":
        return None
    name = fn.child_by_field_name("name")
    path = fn.child_by_field_name("path")
    if name is None or _node_text(name, source) != "new" or path is None:
        return None
    return _type_path(path, source, imports)


def _is_lock_constructor(expr, source: bytes, imports: dict[str, str]) -> bool:
    typ = _constructor_type(expr, source, imports)
    if typ in _SYNC_LOCK_TYPES:
        return True
    if typ not in _ARC_TYPES:
        return False
    args = expr.child_by_field_name("arguments")
    return (
        args is not None
        and len(args.named_children) == 1
        and _constructor_type(args.named_children[0], source, imports)
        in _SYNC_LOCK_TYPES
    )


def _unwrap_call_step(curr, source: bytes) -> tuple[object | None, str | None, bool]:
    if curr.type == "try_expression":
        child = curr.named_children[0] if curr.named_children else None
        return child, None, True
    fn = curr.child_by_field_name(_FUNCTION_FIELD)
    if fn is None or fn.type != "field_expression":
        return None, None, False
    field = fn.child_by_field_name("field")
    obj = fn.child_by_field_name("value")
    mname = _node_text(field, source) if field is not None else ""
    if mname in _UNWRAP_METHODS:
        return obj, None, True
    if mname in _LOCK_METHODS and obj is not None and obj.type == _IDENT_NODE:
        return None, _node_text(obj, source), False
    return None, None, False


def _guard_lock_receiver(value_node, source: bytes) -> str | None:
    curr = value_node
    while curr is not None and curr.type in {"try_expression", _CALL_NODE}:
        next_node, receiver, keep_going = _unwrap_call_step(curr, source)
        if receiver is not None:
            return receiver
        if not keep_going:
            return None
        curr = next_node
    return None


@dataclass
class _Scope:
    previous: dict = field(default_factory=dict)
    guards: list[int] = field(default_factory=list)
    active: bool = True


@dataclass(frozen=True)
class _Guard:
    name: str
    node: object
    scope: _Scope


_PATTERN_GROUPS = frozenset(
    {
        "tuple_pattern",
        "slice_pattern",
        "mut_pattern",
        "ref_pattern",
        "captured_pattern",
        "reference_pattern",
        "or_pattern",
    }
)
_FIELD_PATTERN = "field_pattern"
_SHORTHAND_FIELD = "shorthand_field_identifier"


def _pattern_children(node):
    if node.type in _PATTERN_GROUPS:
        return node.named_children
    if node.type in {"tuple_struct_pattern", "struct_pattern"}:
        typ = node.child_by_field_name("type")
        return (child for child in node.named_children if child != typ)
    if node.type == _FIELD_PATTERN:
        return (
            child for child in node.named_children if child.type != "field_identifier"
        )
    return ()


def _simple_names(pattern, source: bytes):
    """Find new value bindings in common Rust destructuring patterns."""
    if pattern is None:
        return
    stack = [pattern]
    while stack:
        node = stack.pop()
        if node.type in {_IDENT_NODE, _SHORTHAND_FIELD}:
            yield _node_text(node, source)
        else:
            stack.extend(_pattern_children(node))


def is_async_callable(node) -> bool:
    if node.type == "async_block":
        return True
    return any(
        child.type == "async"
        or (
            child.type == "function_modifiers"
            and any(token.type == "async" for token in child.children)
        )
        for child in node.children
    )


_SKIP = frozenset(
    {"function_item", "macro_invocation", "macro_definition", "token_tree"}
)
_LOOPS = frozenset({"for_expression", "while_expression", "loop_expression"})
_STOPS = frozenset({"return_expression", "break_expression", "continue_expression"})
_DROP = frozenset({"std::mem::drop", "core::mem::drop"})


class _LockWalk:
    def __init__(
        self, source: bytes, imports: dict[str, str], test_lines, make_finding
    ):
        self.source = source
        self.imports = imports
        self.test_lines = test_lines
        self.make_finding = make_finding
        self.bindings: dict[str, bool | _Guard] = {}
        self.scopes: list[_Scope] = []
        self.pending: dict[int, _Guard] = {}
        self.reported: set[int] = set()
        self.releases: list[dict[int, _Guard]] = []
        self.findings: list[dict] = []

    def _leave_scope(self) -> None:
        scope = self.scopes.pop()
        scope.active = False
        for key in scope.guards:
            self.pending.pop(key, None)
        for name, previous in scope.previous.items():
            if previous is None:
                self.bindings.pop(name, None)
            else:
                self.bindings[name] = previous

    def _bind(self, name: str, binding: bool | _Guard) -> None:
        self.scopes[-1].previous.setdefault(name, self.bindings.get(name))
        self.bindings[name] = binding

    def _bind_params(self, node) -> None:
        parameters = node.child_by_field_name("parameters")
        if parameters is None:
            return
        for param in parameters.named_children:
            pattern = (
                param.child_by_field_name(_PAT_FIELD)
                if param.type == "parameter"
                else param
            )
            typ = param.child_by_field_name("type")
            lock = _is_sync_lock_type(typ, self.source, self.imports)
            for name in _simple_names(pattern, self.source):
                self._bind(name, lock and pattern.type == _IDENT_NODE)

    def _bind_let(self, stmt, in_async: bool) -> None:
        pattern = stmt.child_by_field_name(_PAT_FIELD)
        if pattern is None:
            return
        if pattern.type != _IDENT_NODE:
            for name in _simple_names(pattern, self.source):
                self._bind(name, False)
            return
        name = _node_text(pattern, self.source)
        value = stmt.child_by_field_name("value")
        receiver = _guard_lock_receiver(value, self.source) if in_async else None
        if receiver is not None and self.bindings.get(receiver) is True:
            scope = self.scopes[-1]
            guard = _Guard(name, stmt, scope)
            scope.guards.append(stmt.id)
            self.pending[stmt.id] = guard
            self._bind(name, guard)
            return
        self._bind(name, self._is_lock_value(stmt.child_by_field_name("type"), value))

    def _is_lock_value(self, typ, value) -> bool:
        if typ is None and value is not None and value.type == _IDENT_NODE:
            return self.bindings.get(_node_text(value, self.source)) is True
        return _is_sync_lock_type(
            typ, self.source, self.imports
        ) or _is_lock_constructor(value, self.source, self.imports)

    def _withdraw(self, key: int) -> None:
        guard = self.pending.pop(key, None)
        if guard is not None and self.releases:
            self.releases[-1][key] = guard

    def _release_call(self, node) -> None:
        fn = node.child_by_field_name(_FUNCTION_FIELD)
        args = node.child_by_field_name("arguments")
        if fn is None or args is None or len(args.named_children) != 1:
            return
        arg = args.named_children[0]
        guard = (
            self.bindings.get(_node_text(arg, self.source))
            if arg.type == _IDENT_NODE
            else None
        )
        if not isinstance(guard, _Guard):
            return
        name = _node_text(fn, self.source)
        if fn.type == _IDENT_NODE and name in self.bindings:
            return
        target = _resolve_path(name, self.imports)
        if target in _DROP or target == "drop":
            self._withdraw(guard.node.id)

    def _suspend(self) -> None:
        for key, guard in self.pending.items():
            self.findings.append(self.make_finding(guard.node, guard.name))
            self.reported.add(key)
        self.pending.clear()

    def _rollback(self, released: dict[int, _Guard]) -> None:
        for key, guard in released.items():
            if guard.scope.active and key not in self.reported:
                self.pending[key] = guard

    def _branch(self, arm, in_async: bool, names=()):
        self.scopes.append(_Scope())
        self.releases.append({})
        for name in names:
            self._bind(name, False)
        if arm is not None and arm.type == "match_arm":
            for name in _simple_names(arm.child_by_field_name(_PAT_FIELD), self.source):
                self._bind(name, False)
        continues = yield self._walk(arm, in_async)
        released = self.releases.pop()
        self._leave_scope()
        self._rollback(released)
        return continues, {key for key in released if key in self.pending}

    def _branches(self, arms, in_async: bool, first_names=()):
        # Only changes on an arm are recorded. The join removes a guard when
        # every arm that can fall through releases it.
        common = None
        for i, arm in enumerate(arms):
            continues, drops = yield from self._branch(
                arm, in_async, first_names if i == 0 else ()
            )
            if continues:
                common = drops if common is None else common & drops
        if common is None:
            return False
        for key in common:
            self._withdraw(key)
        return True

    def _if(self, node, in_async: bool):
        condition = node.child_by_field_name("condition")
        if not (yield self._walk(condition, in_async)):
            return False
        consequence = node.child_by_field_name("consequence")
        alternative = node.child_by_field_name("alternative")
        names = _condition_names(condition, self.source)
        return (yield from self._branches((consequence, alternative), in_async, names))

    def _match(self, node, in_async: bool):
        if not (yield self._walk(node.child_by_field_name("value"), in_async)):
            return False
        body = node.child_by_field_name("body")
        arms = (
            []
            if body is None
            else [arm for arm in body.named_children if arm.type == "match_arm"]
        )
        return (yield from self._branches(arms, in_async)) if arms else True

    def _loop(self, node, in_async: bool):
        prefix = node.child_by_field_name("condition") or node.child_by_field_name(
            "value"
        )
        if not (yield self._walk(prefix, in_async)):
            return False
        names = _simple_names(node.child_by_field_name(_PAT_FIELD), self.source)
        # A loop need not fall through its body at all. Model the first
        # iteration and retain the possible zero-iteration state.
        yield from self._branch(node.child_by_field_name("body"), in_async, names)
        return True

    def _logical(self, node, in_async: bool):
        # Tree-sitter represents a long flat logical chain as a left spine.
        # Scan optional right operands in source order without Python recursion.
        optional = []
        while (operator := _short_circuit(node)) is not None:
            optional.append((operator, node.child_by_field_name("right")))
            node = node.child_by_field_name("left")
        if not (yield self._walk(node, in_async)):
            return False
        for _, operands in groupby(reversed(optional), key=lambda entry: entry[0]):
            # Later operands in the same group run only after earlier ones
            # have run. At the end, a short circuit may have skipped all of them.
            self.scopes.append(_Scope())
            self.releases.append({})
            for _, operand in operands:
                if not (yield self._walk(operand, in_async)):
                    break
            released = self.releases.pop()
            self._leave_scope()
            self._rollback(released)
        return True

    def _isolated_body(self, node, in_async: bool):
        outer_pending = self.pending
        self.pending = {}
        self.scopes.append(_Scope())
        self._bind_params(node)
        body = node.child_by_field_name("body")
        if body is None:
            body = next(
                (child for child in node.named_children if child.type == _BLOCK_NODE),
                None,
            )
        yield self._walk(body, in_async)
        self._leave_scope()
        self.pending = outer_pending

    def _visit_boundary(self, node, in_async: bool):
        kind = node.type
        if kind in _ASYNC_BOUNDARIES:
            yield from self._isolated_body(node, is_async_callable(node))
            return True
        if kind == "if_expression":
            return (yield from self._if(node, in_async))
        if kind == "match_expression":
            return (yield from self._match(node, in_async))
        if kind in _LOOPS:
            return (yield from self._loop(node, in_async))
        return (yield from self._logical(node, in_async))

    def _after(self, node, in_async: bool) -> None:
        if node.type == _BLOCK_NODE:
            self._leave_scope()
        elif node.type == "let_declaration":
            self._bind_let(node, in_async)
        elif in_async and node.type == _CALL_NODE and self.pending:
            self._release_call(node)
        elif in_async and node.type == "await_expression":
            self._suspend()

    def _walk(self, start, in_async: bool):
        if start is None:
            return True
        stack = [(start, False)]
        initial_scopes = len(self.scopes)
        continues = True
        while stack and continues:
            node, complete = stack.pop()
            kind = node.type
            if complete:
                self._after(node, in_async)
                continues = kind not in _STOPS
                continue
            if kind in _SKIP or node.start_point[0] + 1 in self.test_lines:
                continue
            if _control_boundary(node):
                continues = yield from self._visit_boundary(node, in_async)
                continue
            self._postpone(node, stack)
        while len(self.scopes) > initial_scopes:
            self._leave_scope()
        return continues

    def _postpone(self, node, stack) -> None:
        if node.type == _BLOCK_NODE:
            self.scopes.append(_Scope())
        stack.append((node, True))
        if node.type == "let_declaration":
            value = node.child_by_field_name("value")
            if value is not None:
                stack.append((value, False))
        else:
            stack.extend((child, False) for child in reversed(node.named_children))


def _condition_names(condition, source: bytes):
    if condition is None:
        return
    items = condition.named_children if condition.type == "let_chain" else (condition,)
    for item in items:
        if item.type == "let_condition":
            yield from _simple_names(item.child_by_field_name(_PAT_FIELD), source)


def _control_boundary(node) -> bool:
    kind = node.type
    return (
        kind in _ASYNC_BOUNDARIES
        or kind in _LOOPS
        or kind in {"if_expression", "match_expression"}
        or _short_circuit(node) is not None
    )


def _short_circuit(node) -> str | None:
    if node is None or node.type != "binary_expression":
        return None
    operator = node.child_by_field_name("operator")
    return (
        operator.type
        if operator is not None and operator.type in {"&&", "||"}
        else None
    )


def _run(root) -> None:
    """Run nested branch and body walks on a stack independent of Python's."""
    pending = [root]
    result = None
    while pending:
        try:
            child = pending[-1].send(result)
        except StopIteration as done:
            pending.pop()
            result = done.value
        else:
            pending.append(child)
            result = None


def check_locks_across_await(
    function_node,
    source: bytes,
    imports: dict[str, str],
    test_lines: frozenset[int],
    make_finding: Callable[[object, str], dict],
) -> list[dict]:
    walk = _LockWalk(source, imports, test_lines, make_finding)
    _run(walk._isolated_body(function_node, is_async_callable(function_node)))
    return walk.findings
