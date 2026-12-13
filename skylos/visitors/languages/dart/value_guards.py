"""What a Dart condition or pattern proves about the variables it names."""

from __future__ import annotations

from .fixed_values import assigned_name, descendants, text
from .value_syntax import flatten, operands

_MEMBERSHIP = frozenset({"contains", "containsKey", "containsValue"})
# Types whose equality compares the whole value.
_PLAIN_TYPES = frozenset({None, "Object", "String", "double", "int", "num"})


_LOGICAL = frozenset({"logical_and_expression", "logical_or_expression"})
_OPERATORS = frozenset({"logical_and_operator", "logical_or_operator"})


def condition_of(node):
    """The children of a conditional expression before its ``?``."""
    mark = next(i for i, child in enumerate(node.children) if child.type == "?")
    return node.children[:mark]


def _alternatives(node):
    """The operands of ``a && b || c`` as ``[[a, b], [c]]``. The parser ignores
    that ``&&`` binds tighter, so the nesting of the nodes says nothing."""
    groups = [[]]
    while node.type in _LOGICAL:
        parts = [child for child in node.children if child.type != "comment"]
        index = next(i for i, part in enumerate(parts) if part.type in _OPERATORS)
        groups[-1].append(parts[:index])
        if parts[index].type == "logical_or_operator":
            groups.append([])
        rest = parts[index + 1 :]
        if rest[0].type not in _LOGICAL | {"conditional_expression"}:
            groups[-1].append(rest)
            return groups
        node = rest[0]
    groups[-1].append(condition_of(node))
    return groups


def ternary(node):
    """The ``? b : c`` part of a conditional expression, or None. The parser
    attaches it to the last operand of a condition such as ``x || a``."""
    while node.type in _LOGICAL | {"if_null_expression"}:
        node = node.children[-1]
    return node if node.type == "conditional_expression" else None


def _is_not(node):
    return node.type == "unary_expression" and text(node).startswith("!")


class Guards:
    """Checks, for an evaluator that supplies ``chain``, ``constant`` and
    ``fixed_collection``."""

    def narrowed(self, condition, truth, env):
        """``env`` where the condition is known to be ``truth``."""
        return self._unchanged(self.proven(condition, truth), condition, env)

    def chosen(self, node, truth, env):
        """``env`` in one of the two results of a conditional expression."""
        names = self.proven_by_ternary(node, truth)
        return self._unchanged(names, [node], env)

    def _unchanged(self, names, condition, env):
        for node in condition:
            names -= {assigned_name(part) for part in descendants(node)}
        return self.settled(names, env)

    def settled(self, names, env):
        safe = {name for name in names if name in env and self._checkable(name)}
        return {**env, **dict.fromkeys(safe, 0)} if safe else env

    def _checkable(self, name):
        """Only this function's own code can change the variable."""
        return (
            name in self.names.declared
            and name not in self.names.captured_writes
            and self.names.types.get(name) in _PLAIN_TYPES
        )

    def matched(self, subject, pattern, env):
        """``env`` where ``subject`` matches the nodes of a ``case``."""
        words = [child.type for child in pattern]
        guard = words.index("when") if "when" in words else len(words)
        alternatives = [child for child in pattern[:guard] if child.is_named]
        alternatives = [c for c in alternatives if c.type != "logical_or_operator"]
        if alternatives and all(map(self._constant_pattern, alternatives)):
            env = self.settled({self.subject(subject)}, env)
        else:
            env = {**env, **self._bound(subject, alternatives, env)}
        return self.narrowed(pattern[guard + 1 :], True, env)

    def _bound(self, subject, alternatives, env):
        """The variables a pattern declares, with the level of the subject."""
        names = {
            text(part.children[-1])
            for pattern in alternatives
            for part in descendants(pattern)
            if part.type == "variable_pattern"
        }
        nodes = subject if isinstance(subject, list) else [subject]
        level = self.chain(nodes, env) if names else 0
        return {name: max(level, env.get(name, 0)) for name in names if level or name in env}

    def _constant_pattern(self, node):
        return node.type == "constant_pattern" and self.constant(node.children)

    def proven(self, nodes, truth):
        """Variables that hold a constant whenever the condition is ``truth``."""
        groups = operands(nodes)
        if len(groups) != 1:
            return set()
        node = groups[0][0]
        if len(groups[0]) > 1 or node.type == "method_invocation":
            return self._member(groups[0]) if truth else set()
        if node.type == "parenthesized_expression":
            return self.proven(node.children, truth)
        if _is_not(node):
            return self.proven(node.children[1:], not truth)
        if node.type == "equality_expression":
            return self._equal(node, truth)
        if node.type in _LOGICAL and ternary(node) is None:
            return self._both(node, truth)
        return set()

    def proven_by_ternary(self, node, truth):
        """The same for the whole condition of a conditional expression."""
        if node.type == "conditional_expression":
            return self.proven(condition_of(node), truth)
        return self._both(node, truth) if node.type in _LOGICAL else set()

    def _both(self, node, truth):
        """``a && b || c``: all of one group hold, or none of them does."""
        groups = [
            [self.proven(part, truth) for part in group] for group in _alternatives(node)
        ]
        if truth:
            return set.intersection(*(set().union(*group) for group in groups))
        return set().union(*(set.intersection(*group) for group in groups))

    def _equal(self, node, truth):
        parts = operands(node.children)
        operators = [c for c in node.children if c.type == "equality_operator"]
        if len(parts) != 2 or len(operators) != 1:
            return set()
        if (text(operators[0]) == "==") != truth:
            return set()
        left, right = parts
        if self.constant(right):
            return {self.subject(left)}
        return {self.subject(right)} if self.constant(left) else set()

    def _member(self, nodes):
        """``x`` in ``allowed.contains(x)``."""
        base, operations = flatten(nodes)
        kind, name, node = operations[-1] if operations else (None, None, None)
        if kind != "call" or name not in _MEMBERSHIP:
            return set()
        if not self.fixed_collection(base, operations[:-1]):
            return set()
        arguments = node.named_children[-1].named_children
        return {self.subject(arguments[0])} if len(arguments) == 1 else set()

    def subject(self, nodes):
        """The variable whose whole text an expression reads, or None."""
        nodes = nodes if isinstance(nodes, list) else [nodes]
        while len(nodes) == 1 and nodes[0].type in {"argument", "parenthesized_expression"}:
            groups = operands(nodes[0].children)
            if len(groups) != 1:
                return None
            nodes = groups[0]
        base, operations = flatten(nodes)
        whole = all(name == "toString" for _kind, name, _node in operations)
        return text(base) if whole and base.type == "identifier" else None
