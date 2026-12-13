"""What the variables of a Dart function hold, and where each one is visible."""

from __future__ import annotations

from .fixed_values import text
from .rule_levels import CHECKED, CLEAN, DIGITS, NUMBER, SETTLED, TEXT, placed
from .value_levels import NUMBER_TYPES


def merged(states):
    """What is known where several paths meet. A checked read of a request stays
    checked only when every path made the check."""
    states, result = list(states), {}
    for state in states:
        for name, level in state.items():
            if not name.startswith(CHECKED) or all(name in other for other in states):
                result[name] = max(result.get(name, CLEAN), level)
    return result


class Variables:
    def __init__(self, names, levels):
        self.names = names
        self.levels = levels
        self.scopes = []
        self.attempts = []

    def set(self, name, level, env):
        """Give a variable a level, or None when it carries no request data."""
        if level is None:
            env.pop(name, None)
            return
        if self.names.types.get(name) in NUMBER_TYPES:
            level = min(level, NUMBER)
        env[name] = level
        for seen in self.attempts:
            seen[name] = max(seen.get(name, CLEAN), level)

    def declare(self, name, env):
        """A new variable hides another one until the end of its scope."""
        self.scopes[-1].setdefault(name, env.get(name))

    def leave(self, scopes, env):
        for scope in reversed(scopes):
            for name, level in scope.items():
                if level is None:
                    env.pop(name, None)
                else:
                    env[name] = level

    def rename(self, name, env):
        """A parameter or loop variable: nothing is proven about its value."""
        self.declare(name, env)
        if name in env:
            self.set(name, TEXT, env)

    def item(self, name, _items, state):
        """The variable of a ``for`` loop."""
        self.rename(name, state)

    def outdated(self, state):
        """Variables that can hold another value when a closure runs later."""
        return self.names.assigned & state.keys()

    def assign(self, name, value, env, *, before=None):
        """``name = value``; ``before`` is the old value that is kept too."""
        written = " ".join(text(node) for node in value).strip()
        if not written:
            return
        level = None
        if self.levels.mentioned(value, env):
            level = self.levels.chain(value, env)
        if before is not None:
            level = self._added(name, before, level or CLEAN)
        self.set(name, level, env)

    def _added(self, name, before, level):
        """``name += value``"""
        if not before:
            joined = level > DIGITS
            return placed(self.levels.rule, [level], SETTLED) if joined else level or None
        highest = max(before, level, NUMBER)
        return TEXT if highest > NUMBER or self._is_text(name) else highest

    def _is_text(self, name):
        return self.names.types.get(name) not in NUMBER_TYPES
