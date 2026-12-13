"""Follows the variables of one Dart function through its statements."""

from __future__ import annotations

from .fixed_values import (
    CLOSURES,
    assigned_name,
    declared_parameter,
    descendants,
    first_child,
    text,
)
from .value_levels import CLEAN, TEXT
from .value_scopes import Variables, merged
from .value_syntax import receiver_of

# Statements that hand their expression to the caller as a whole.
REPORTED = frozenset(
    {"expression_statement", "local_variable_declaration", "return_statement"}
)
_EXITS = frozenset({"rethrow_expression", "throw_expression"})
_LOOPS = frozenset({"do_statement", "for_statement", "while_statement"})
# A value a loop body changes reaches earlier lines on the next pass. Inner
# loops get fewer passes, which bounds the work of nested loops.
_LOOP_PASSES = (3, 2)


def _update(env, state):
    env.clear()
    env.update(state)


def _between(node, start, end):
    types = [child.type for child in node.children]
    return node.children[types.index(start) + 1 : types.index(end)]


def _owner(parameter):
    """The closure that declares a parameter."""
    while parameter is not None and parameter.type not in CLOSURES:
        parameter = parameter.parent
    return parameter


class _Jumps:
    """The states at ``break`` and ``continue``, and how deep the scopes were
    where the loop or ``switch`` began."""

    def __init__(self, depth, *, loop):
        self.depth = depth
        self.loop = loop
        self.ends = []
        self.leaves = []


class Flow(Variables):
    """``report(statement, nodes, env)`` is called for the expressions of each
    statement with the levels its variables have there."""

    def __init__(self, names, levels, report):
        super().__init__(names, levels)
        self.report = report
        self.jumps = []
        self.current = None

    # --- statements -----------------------------------------------------------

    def run(self, body, env):
        self.scopes.append({})
        self.children(body.children, env)
        self.scopes.pop()

    def statement(self, node, env):
        """Run one statement. Returns whether the next one can be reached."""
        handler = {
            "assignment_expression": self.assignment,
            "block": self.block,
            "break_statement": self.jump,
            "continue_statement": self.jump,
            "if_statement": self.branch,
            "switch_statement": self.switch,
            "try_statement": self.attempt,
        }.get(node.type)
        if handler is not None:
            return handler(node, env)
        if node.type in _LOOPS:
            self.loop(node, env)
            return True
        if node.type in CLOSURES:
            self.closure(node, env)
            return True
        if node.type in REPORTED:
            return self.reported(node, env)
        self.children(node.children, env)
        return True

    def children(self, nodes, env):
        for child in nodes:
            self.statement(child, env)

    def block(self, node, env):
        self.scopes.append({})
        continuing = True
        for child in node.children:
            continuing = self.statement(child, env) and continuing
        self.leave([self.scopes.pop()], env)
        return continuing

    def reported(self, node, env):
        before, outer = dict(env), self.current
        self.current = node
        if node.type == "local_variable_declaration":
            self.declaration(node, env)
        else:
            self.children(node.children, env)
        self.report(node, node.children, merged([before, env]))
        self.current = outer
        stops = any(child.type in _EXITS for child in node.children)
        return node.type != "return_statement" and not stops

    def declaration(self, node, env):
        self.children(node.children, env)
        for definition in node.children:
            name = definition.child_by_field_name("name")
            if definition.type == "initialized_variable_definition" and name is not None:
                self.declare(text(name), env)
                self.assign(
                    text(name), definition.children_by_field_name("value"), env
                )
                self._more_variables(definition, env)

    def _more_variables(self, definition, env):
        """``b = c`` in ``final a = 1, b = c;``."""
        for part in definition.children:
            if part.type == "initialized_identifier" and len(part.children) > 2:
                self.declare(text(part.children[0]), env)
                self.assign(text(part.children[0]), part.children[2:], env)

    def assignment(self, node, env):
        self.children(node.children, env)
        target = text(node.child_by_field_name("left")).strip()
        value = node.children_by_field_name("right")
        if not target or not value:
            return True
        operator = text(node.child_by_field_name("operator"))
        before = env.get(target) if operator != "=" else None
        self.assign(target, value, env, before=before)
        return True

    # --- branches -------------------------------------------------------------

    def branch(self, node, env):
        condition = _between(node, "(", ")")
        self.children(condition, env)
        states = []
        for truth, field in ((True, "consequence"), (False, "alternative")):
            state = dict(self._checked(condition, truth, env))
            body = node.child_by_field_name(field)
            if body is None or self.statement(body, state):
                states.append(state)
        if states:
            _update(env, merged(states))
        return bool(states)

    def _checked(self, condition, truth, env):
        words = [child.type for child in condition]
        if "case" not in words:
            return self.levels.narrowed(condition, truth, env)
        if not truth:
            return env
        start = words.index("case")
        subject = condition[:start]
        return self.levels.matched(subject, condition[start + 1 :], env)

    def switch(self, node, env):
        subject = node.child_by_field_name("condition")
        self.children(subject.children, env)
        jumps = _Jumps(len(self.scopes), loop=False)
        self.jumps.append(jumps)
        cases = node.child_by_field_name("body").named_children
        complete = any(case.type == "switch_statement_default" for case in cases)
        pending, states = [], [] if complete else [dict(env)]
        for case in cases:
            colon = next((i for i, c in enumerate(case.children) if c.type == ":"), None)
            if colon is None:
                continue
            pending.append(dict(self._case(subject, case.children[:colon], env)))
            body = case.children[colon + 1 :]
            if not body:
                continue
            state = merged(pending)
            pending = []
            if self._case_body(body, state):
                states.append(state)
        self.jumps.pop()
        states += [*pending, *jumps.leaves]
        if states:
            _update(env, merged(states))
        return bool(states)

    def _case(self, subject, label, env):
        return self.levels.matched(subject, label[1:], env)

    def _case_body(self, body, state):
        self.scopes.append({})
        continuing = True
        for child in body:
            continuing = self.statement(child, state) and continuing
        self.leave([self.scopes.pop()], state)
        return continuing

    def attempt(self, node, env):
        """``try``: a handler can start after any statement of the body."""
        entry, seen = dict(env), {}
        self.attempts.append(seen)
        states = []
        if self.statement(node.child_by_field_name("body"), env):
            states.append(dict(env))
        self.attempts.pop()
        failed = merged([entry, seen, env])
        for handler in self._handlers(node):
            state = dict(failed)
            self.scopes.append({})
            if self.statement(handler, state):
                states.append(state)
            self.leave([self.scopes.pop()], state)
        last = first_child(node, "finally_clause")
        if last is not None:
            self.children(last.children, merged([failed, *states]))
        after = merged(states or [failed])
        continuing = bool(states)
        if last is not None:
            continuing = self.statement(last.children[-1], after) and continuing
        _update(env, after)
        return continuing

    @staticmethod
    def _handlers(node):
        body = node.child_by_field_name("body")
        return [c for c in node.children if c.type == "block" and c != body]

    # --- loops and closures ---------------------------------------------------

    def jump(self, node, env):
        """``break`` and ``continue`` end the current path. One with a label is
        followed as if it did not."""
        if any(child.type == "identifier" for child in node.children):
            return True
        leaves = node.type == "break_statement"
        target = next((j for j in reversed(self.jumps) if leaves or j.loop), None)
        if target is None:
            return True
        state = dict(env)
        self.leave(self.scopes[target.depth :], state)
        (target.leaves if leaves else target.ends).append(state)
        return False

    def loop(self, node, env):
        depth = sum(jumps.loop for jumps in self.jumps)
        passes = _LOOP_PASSES[depth] if depth < len(_LOOP_PASSES) else 1
        for _ in range(passes):
            before, state = dict(env), dict(env)
            jumps = _Jumps(len(self.scopes), loop=True)
            self.jumps.append(jumps)
            self.scopes.append({})
            self._loop_body(node, state, jumps)
            self.leave([self.scopes.pop()], state)
            self.jumps.pop()
            _update(env, merged([before, state, *jumps.ends, *jumps.leaves]))
            if env == before:
                return

    def _loop_body(self, node, state, jumps):
        header = first_child(node, "for_loop_parts") or node
        condition = header.children_by_field_name("condition")
        for field in ("init", "value"):
            self.children(header.children_by_field_name(field), state)
        self.children(condition, state)
        name = header.child_by_field_name("name")
        if name is not None:
            self.rename(text(name), state)
        inside = state
        if node.type != "do_statement":
            inside = dict(self.levels.narrowed(condition, True, state))
        if self.statement(node.child_by_field_name("body"), inside):
            _update(state, inside)
        elif jumps.ends:
            _update(state, merged(jumps.ends))
        self.children(header.children_by_field_name("update"), state)

    def closure(self, node, env):
        """Code that can run later, when a variable this function assigns
        again may hold another value."""
        state = dict(env)
        self.scopes.append({})
        for name in self.names.assigned & state.keys():
            self.set(name, TEXT, state)
        self._parameters(node, env, state)
        jumps, self.jumps = self.jumps, []
        self.children(node.children, state)
        self.jumps = jumps
        body = node.child_by_field_name("body")
        if self.current is not None and body is not None and body.children[0].type == "=>":
            self.report(self.current, body.children[1:], state)
        self.leave([self.scopes.pop()], state)
        changed = {assigned_name(part) for part in descendants(node)}
        for name in changed & state.keys():
            env[name] = max(env.get(name, CLEAN), state[name])

    def _parameters(self, node, env, state):
        """The parameters of a closure can hold the items of the value whose
        method runs it."""
        given = self.levels.chain(receiver_of(node), env)
        for part in descendants(node):
            name = declared_parameter(part)
            if name is None:
                continue
            self.rename(name, state)
            if given and _owner(part) == node:
                self.set(name, TEXT, state)
