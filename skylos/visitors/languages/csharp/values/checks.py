"""What a condition proves about the values it tests."""

from __future__ import annotations

from collections.abc import Iterator

from . import vocabulary
from .facts import (
    APP_ROOT,
    CONTAINED,
    DISK,
    FIXED,
    FOLDER,
    FULL,
    ITEMS,
    KEYS,
    LISTING,
    LOOKED_UP,
    MAP,
    NAMED,
    OPENED,
    Env,
    Facts,
    is_fixed,
    meet,
    meet_envs,
)
from .nodes import WRAPPERS, Node, access_path, called_member, is_literal

_LOGIC = frozenset({"&&", "||"})
_EQUALITY = frozenset({"==", "!="})
_STRING = "System.String"


class Checks:
    def __init__(self, evaluator) -> None:
        self._evaluator = evaluator
        self._methods = {
            "Any": self._after_any,
            "Contains": self._after_contains,
            "ContainsKey": self._after_key,
            "EndsWith": self._after_ends_with,
            "Equals": self._after_equals,
            "Exists": self._after_any,
            "StartsWith": self._after_starts_with,
            "TryGetValue": self._after_key,
        }

    def any_branch(self, node: Node, env: Env) -> Facts | None:
        found: Facts | None = None
        for branch, known in self.branches(node, env):
            found = meet(found, self._evaluator.facts(branch, known))
        return found

    def branches(self, node: Node, env: Env) -> Iterator[tuple[Node, Env]]:
        """The parts that can become the value, with what holds there."""
        if node.kind == "ternary":
            condition, chosen, other = node.parts
            yield chosen, self.refine(condition, env, truth=True)
            yield other, self.refine(condition, env, truth=False)
        elif node.kind == "switch":
            subject, *arms = node.parts
            for arm in arms:
                pattern, result = arm.parts
                yield result, self.matched(subject, [pattern], env)
        else:
            for part in node.parts:
                yield part, env

    def matched(self, subject: Node, patterns: list[Node], env: Env) -> Env:
        """``case "a": case "b":`` limits the subject to those constants."""
        for pattern in patterns:
            if pattern.text != "is" or not self._is_constant(pattern, env):
                return env
        return self._learn(subject, FIXED, env)

    def _is_constant(self, pattern: Node, env: Env) -> bool:
        return bool(pattern.parts) and all(
            self._evaluator.fixed(part, env) for part in pattern.parts
        )

    def _learn(self, subject: Node, facts: Facts, env: Env) -> Env:
        if facts is FIXED:
            subject = _checked(subject)
        path = access_path(subject)
        if not path or path == "this":
            return env
        return {**env, path: facts | self._evaluator.known(subject, env)}

    def refine(self, node: Node, env: Env, *, truth: bool) -> Env:
        """What holds once ``node`` evaluated to ``truth``."""
        negated = node.kind == "unary" and node.text == "!"
        if negated or node.kind in WRAPPERS:
            return self.refine(node.parts[0], env, truth=truth != negated)
        if node.kind == "binary":
            return self._refine_binary(node, env, truth)
        if node.kind == "is":
            return self._refine_pattern(node, env, truth)
        if called_member(node):
            return self._refine_call(node, env, truth)
        return env

    def _refine_binary(self, node: Node, env: Env, truth: bool) -> Env:
        if node.text in _LOGIC:
            return self._refine_logic(node, env, truth)
        if node.text in _EQUALITY and len(node.parts) == 2:
            return self._refine_equal(node.parts, env, truth == (node.text == "=="))
        return env

    def _refine_logic(self, node: Node, env: Env, truth: bool) -> Env:
        every = truth == (node.text == "&&")
        ended: Env | None = None
        for part in node.parts:
            if not every:
                ended = meet_envs(ended, self.refine(part, env, truth=truth))
            env = self.refine(part, env, truth=every == truth)
        return env if every else ended or {}

    def _refine_equal(self, sides: tuple[Node, ...], env: Env, same: bool) -> Env:
        left, right = sides
        pairs = ((left, right), (right, left))
        for subject, other in pairs:
            if is_literal(other) and other.text in {"true", "false"}:
                return self.refine(subject, env, truth=same == (other.text == "true"))
        learned = env
        for subject, other in pairs:
            if same and self._evaluator.fixed(other, env):
                learned = self._learn(subject, FIXED, learned)
        return learned

    def _refine_pattern(self, node: Node, env: Env, truth: bool) -> Env:
        subject, pattern = node.parts
        if pattern.text not in {"is", "not"} or not pattern.parts:
            return env
        matches = truth == (pattern.text == "is")
        only = pattern.parts[0]
        if len(pattern.parts) == 1 and only.text in {"true", "false"}:
            return self.refine(subject, env, truth=matches == (only.text == "true"))
        if matches and self._is_constant(pattern, env):
            return self._learn(subject, FIXED, env)
        return env

    def _refine_call(self, node: Node, env: Env, truth: bool) -> Env:
        callee, *arguments = node.parts
        target, method = callee.parts[0], callee.text
        if not arguments:
            return env
        owner = self._evaluator.type_of(target)
        if owner:
            return self._refine_static(owner, method, arguments, env) if truth else env
        if method == "TryGetValue":
            env = _looked_up(arguments, self._evaluator.known(target, env), env)
        if not truth or method not in self._methods:
            return env
        return self._methods[method](target, arguments, env)

    def _after_contains(self, target: Node, arguments: list[Node], env: Env) -> Env:
        facts = self._evaluator.known(target, env)
        if MAP in facts or not self._evaluator.created.compare_exactly(arguments[1:]):
            return env
        return self._learn_listed(arguments[0], facts, env)

    def _after_key(self, target: Node, arguments: list[Node], env: Env) -> Env:
        facts = self._evaluator.known(target, env)
        return self._learn_listed(arguments[0], facts, env) if MAP in facts else env

    def _learn_listed(self, value: Node, facts: Facts, env: Env) -> Env:
        if KEYS in facts:
            return self._learn(value, FIXED, env)
        if LISTING in facts and DISK in facts:
            return self._learn(value, CONTAINED, env)
        return env

    def _after_any(self, target: Node, arguments: list[Node], env: Env) -> Env:
        """``Allowed.Any(a => a == v)``: some constant made the test true."""
        facts, test = self._evaluator.known(target, env), arguments[0]
        if ITEMS not in facts or MAP in facts or test.kind != "lambda":
            return env
        if "," in test.text or test.parts[0].kind == "block":
            return env
        learned = self.refine(test.parts[0], {**env, test.text: FIXED}, truth=True)
        return {name: value for name, value in learned.items() if name != test.text}

    def _after_equals(self, target: Node, arguments: list[Node], env: Env) -> Env:
        if not self._evaluator.created.compare_exactly(arguments[1:]):
            return env
        return self._refine_equal((target, arguments[0]), env, same=True)

    def _after_starts_with(self, target: Node, arguments: list[Node], env: Env) -> Env:
        """Only a full path below a folder that ends with a separator: text
        that starts with ``/srv/data`` may also be ``/srv/database``."""
        root = arguments[0]
        if (
            FULL not in self._evaluator.known(target, env)
            or FOLDER not in self._evaluator.known(root, env)
            or not self._evaluator.is_clean(root, env)
        ):
            return env
        env = self._learn(target, CONTAINED, env)
        if (
            self._evaluator.is_path_call(target, "GetFullPath")
            and len(target.parts) == 2
        ):
            # ``Path.GetFullPath(path).StartsWith(root)`` is about ``path``.
            return self._learn(target.parts[1], OPENED, env)
        return env

    def _after_ends_with(self, target: Node, arguments: list[Node], env: Env) -> Env:
        is_separator = self._evaluator.is_separator(arguments[0])
        return self._learn_folder(target, env) if is_separator else env

    def _learn_folder(self, target: Node, env: Env) -> Env:
        facts = self._evaluator.known(target, env)
        if APP_ROOT in facts or (is_fixed(facts) and NAMED not in facts):
            return env
        return self._learn(target, frozenset({FOLDER}), env)

    def _refine_static(
        self, owner: str, method: str, arguments: list[Node], env: Env
    ) -> Env:
        if owner == _STRING and method in {"IsNullOrEmpty", "IsNullOrWhiteSpace"}:
            return self._learn(arguments[0], FIXED, env)
        if owner == _STRING and method == "Equals" and len(arguments) > 1:
            return self._after_equals(arguments[0], arguments[1:], env)
        if owner == "System.Enum" and method == "IsDefined":
            return self._learn(arguments[-1], FIXED, env)
        if owner == "System.IO.Path" and method == "EndsInDirectorySeparator":
            return self._learn_folder(arguments[0], env)
        return env


def _looked_up(arguments: list[Node], facts: Facts, env: Env) -> Env:
    """``TryGetValue(key, out var column)`` sets a constant or null."""
    out = arguments[-1]
    name = out.text if out.kind == "declares" else ""
    if out.kind == "reference" and out.text == "out":
        name = out.parts[0].text if out.parts[0].kind == "name" else ""
    if name and ITEMS in facts and len(arguments) == 2:
        return {**env, name: FIXED | {LOOKED_UP}}
    return env


def _checked(node: Node) -> Node:
    """The value whose text a comparison limits: ``v`` in ``v.ToLower()``."""
    while _keeps_text(node):
        node = node.parts[0] if node.kind != "call" else node.parts[0].parts[0]
    return node


def _keeps_text(node: Node) -> bool:
    if node.kind == "cast":
        return node.text in {"string", "String"}
    if node.kind == "fallback":
        return all(map(is_literal, node.parts[1:]))
    if node.kind == "call":
        return len(node.parts) == 1 and called_member(node) in (
            vocabulary.LETTER_CASE_METHODS | {"ToString"}
        )
    return node.kind in WRAPPERS
