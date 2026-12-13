"""What the variables of a Dart function hold, and where each one is visible."""

from __future__ import annotations

from .fixed_values import text
from .value_levels import CLEAN, NUMBER, NUMBER_TYPES, TEXT, mentions_request_data


def merged(states):
    """What is known where several paths meet."""
    result = {}
    for state in states:
        for name, level in state.items():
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

    def assign(self, name, value, env, *, before=None):
        """``name = value``; ``before`` is the old value that is kept too."""
        written = " ".join(text(node) for node in value).strip()
        if not written:
            return
        level = None
        if mentions_request_data(written, env):
            level = self.levels.chain(value, env)
        if before is not None:
            level = max(before, level or CLEAN, NUMBER)
            level = TEXT if level > NUMBER or self._is_text(name) else level
        self.set(name, level, env)

    def _is_text(self, name):
        return self.names.types.get(name) not in NUMBER_TYPES
