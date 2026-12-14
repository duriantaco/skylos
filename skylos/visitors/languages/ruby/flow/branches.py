"""Ruby control flow: branches, loops, rescue and early exits."""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from .checks import matches_case, proof_of
from .state import State
from .values import (
    KNOWN,
    NIL,
    UNKNOWN,
    Proof,
    Value,
    both,
    either,
    element,
    join,
)

_LOOP_ROUNDS = 2
_NEGATED = frozenset({"unless", "unless_modifier"})


@dataclass
class Round:
    """Where ``next`` and ``break`` left one run of a loop or block."""

    states: list[State] = field(default_factory=list)
    values: list[Value] = field(default_factory=list)


def proofs(value: Value) -> tuple[Proof, Proof]:
    """What the truth and the falsehood of ``value`` prove."""
    if value.when_true or value.when_false:
        return value.when_true, value.when_false
    return (), proof_of(value)


class Branches:
    """Mixin of ``Evaluation`` for statements that choose what runs."""

    def _sequence(self, node, state) -> Value:
        result = NIL
        clauses = {"rescue", "else", "ensure"}
        if any(child.type in clauses for child in node.named_children):
            return self._guarded(node, state)
        for child in node.named_children:
            if child.type not in {"comment", "heredoc_body"}:
                result = self.value(child, state)
        return result

    def split(self, condition, state) -> tuple[State, State, Value]:
        """The states in which ``condition`` holds and does not hold."""
        value = self.value(condition, state)
        when_true, when_false = proofs(value)
        yes, no = state.copy(), state.copy()
        yes.prove(when_true)
        no.prove(when_false)
        yes.live = state.live and value.truthy is not False
        no.live = state.live and value.truthy is not True
        return yes, no, value

    def _if(self, node, state) -> Value:
        yes, no, _ = self.split(node.child_by_field_name("condition"), state)
        if node.type in _NEGATED:
            yes, no = no, yes
        body = node.child_by_field_name("consequence")
        if body is None:
            body = node.child_by_field_name("body")
        values = []
        for branch, code in ((yes, body), (no, node.child_by_field_name("alternative"))):
            if branch.live:
                result = self.value(code, branch)
                if branch.live:
                    values.append(result)
        state.become([yes, no])
        return join(values).plain() if len(values) != 1 else values[0]

    def _case(self, node, state) -> Value:
        subject = self.value(node.child_by_field_name("value"), state)
        values, states = [], []
        rest = state.copy()
        for clause in node.named_children:
            if clause.type == "when":
                branch = rest.copy()
                branch.prove(self._when_proof(clause, subject, branch))
                code = clause.child_by_field_name("body")
            elif clause.type == "else":
                branch, code, rest = rest, clause, State(live=False)
            else:
                continue
            value = self.value(code, branch) if code is not None else NIL
            states.append(branch)
            if branch.live:
                values.append(value)
        if rest.live:
            states.append(rest)
            values.append(NIL)
        state.become(states)
        return join(values).plain()

    def _when_proof(self, clause, subject: Value, state) -> Proof:
        proof = None
        for pattern in clause.named_children:
            if pattern.type != "pattern" or not pattern.named_children:
                continue
            found = self.value(pattern.named_children[0], state)
            if subject.place or subject.taints:
                holds = matches_case(found, subject)
            else:
                holds = proofs(found)[0]
            proof = holds if proof is None else either(proof, holds)
        return proof or ()

    def _case_match(self, node, state) -> Value:
        subject = self.value(node.child_by_field_name("value"), state)
        values, states = [], [state.copy()]
        for clause in node.named_children:
            if clause.type not in {"in_clause", "else"}:
                continue
            branch = state.copy()
            pattern = clause.child_by_field_name("pattern")
            if pattern is not None and _fixed_pattern(pattern):
                branch.prove(proof_of(subject))
            code = clause if pattern is None else clause.child_by_field_name("body")
            values.append(self.value(code, branch))
            states.append(branch)
        state.become(states)
        return join(values).plain()

    def _loop(self, node, state) -> Value:
        condition = node.child_by_field_name("condition")
        stops = node.type.startswith("until")

        def round_of(current: State) -> None:
            yes, no, _ = self.split(condition, current)
            current.become([no if stops else yes])
            self.value(node.child_by_field_name("body"), current)

        self.repeat(node, state, round_of)
        return NIL

    def _for(self, node, state) -> Value:
        items = self.value(node.child_by_field_name("value"), state)

        def round_of(current: State) -> None:
            self.assign(node.child_by_field_name("pattern"), element(items, None), current)
            self.value(node.child_by_field_name("body"), current)

        self.repeat(node, state, round_of)
        return items

    def repeat(self, node, state, round_of) -> None:
        """Run a loop body until its effect on later rounds is known."""
        before = state.copy()
        self.rounds.append(Round())
        for _ in range(_LOOP_ROUNDS):
            current = before.copy()
            current.forget_places(node.start_byte, node.end_byte)
            round_of(current)
            before.become([before.copy(), current, *self.rounds[-1].states])
        self.rounds.pop()
        state.values, state.live = before.values, before.live

    def _guarded(self, node, state) -> Value:
        """A body with ``rescue``, ``else`` and ``ensure`` clauses."""
        clauses = _clauses(node)
        failed, result = [state.copy()], NIL
        for child in clauses[""]:
            result = self.value(child, state)
            failed.append(state.copy())
        for child in clauses["else"]:
            result = self.value(child, state)
        ended = [(result, state.copy())]
        ended += [self._rescued(clause, failed) for clause in clauses["rescue"]]
        state.become([end for _, end in ended])
        for clause in clauses["ensure"]:
            self._always(clause, state)
        values = [value for value, end in ended if end.live]
        return join(values).plain() if values else NIL

    def _rescued(self, clause, failed: list[State]) -> tuple[Value, State]:
        branch = State()
        branch.become(failed)
        self._bind_error(clause, branch)
        return self.value(clause.child_by_field_name("body"), branch), branch

    def _always(self, clause, state) -> None:
        live = state.live
        state.live = True
        self._sequence(clause, state)
        state.live = live and state.live

    def _bind_error(self, clause, state) -> None:
        variable = clause.child_by_field_name("variable")
        if variable is not None and variable.named_children:
            self.assign(variable.named_children[0], UNKNOWN, state)

    def _rescue_modifier(self, node, state) -> Value:
        start = state.copy()
        value = self.value(node.child_by_field_name("body"), state)
        failed = start.copy()
        handled = self.value(node.child_by_field_name("handler"), failed)
        values = [value] if state.live else []
        values += [handled] if failed.live else []
        state.become([state.copy(), failed])
        return join(values).plain()

    def _binary(self, node, state) -> Value:
        operator = self.file.text(node.child_by_field_name("operator"))
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if operator in {"&&", "and"}:
            return self._and(left, right, state)
        if operator in {"||", "or"}:
            return self._or(left, right, state)
        return self.operator_call(node, operator, left, right, state)

    def _and(self, left, right, state) -> Value:
        yes, no, first = self.split(left, state)
        if not yes.live:
            state.become([no])
            return first
        second = self.value(right, yes)
        state.become([yes, no])
        left_true, left_false = proofs(first)
        right_true, right_false = proofs(second)
        return replace(
            join([second, NIL]) if first.truthy is not True else second,
            when_true=both(left_true, right_true),
            when_false=either(left_false, right_false),
        )

    def _or(self, left, right, state) -> Value:
        yes, no, first = self.split(left, state)
        if not no.live:
            state.become([yes])
            return first
        second = self.value(right, no)
        values = [first] if yes.live else []
        values += [second] if no.live else []
        state.become([yes, no])
        left_true, left_false = proofs(first)
        right_true, right_false = proofs(second)
        return replace(
            join(values) if values else UNKNOWN,
            when_true=either(left_true, right_true),
            when_false=both(left_false, right_false),
        )

    def _unary(self, node, state) -> Value:
        operator = self.file.text(node.child_by_field_name("operator"))
        operand = node.child_by_field_name("operand")
        if operator == "defined?":
            return KNOWN
        value = self.value(operand, state)
        if operator not in {"!", "not"}:
            return Value(known=value.known)
        when_true, when_false = proofs(value)
        truthy = None if value.truthy is None else not value.truthy
        return Value(
            known=value.known, truthy=truthy, when_true=when_false, when_false=when_true
        )

    def _return(self, node, state) -> Value:
        value = NIL
        for child in node.named_children:
            values = [self.value(item, state) for item in child.named_children]
            value = values[0] if len(values) == 1 else join(values or [NIL])
        if state.live:
            self.leave(value, state)
        state.live = False
        return value

    def _leave_round(self, node, state) -> Value:
        """``next`` and ``break`` end one round of the innermost loop."""
        value = NIL
        for child in node.named_children:
            for item in child.named_children:
                value = self.value(item, state)
        if self.rounds and state.live:
            self.rounds[-1].states.append(state.copy())
            self.rounds[-1].values.append(value)
        state.live = False
        return value


def _fixed_pattern(pattern) -> bool:
    if pattern.type == "alternative_pattern":
        return all(_fixed_pattern(child) for child in pattern.named_children)
    return pattern.type in {"integer", "nil", "simple_symbol", "string"} and not any(
        child.type == "interpolation" for child in pattern.named_children
    )


def _clauses(node) -> dict[str, list]:
    """The parts of a guarded body; plain statements are under ``""``."""
    clauses: dict[str, list] = {"rescue": [], "else": [], "ensure": [], "": []}
    for child in node.named_children:
        if child.type not in {"comment", "heredoc_body"}:
            clauses.get(child.type, clauses[""]).append(child)
    return clauses
