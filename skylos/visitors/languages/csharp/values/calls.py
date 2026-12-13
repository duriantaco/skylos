"""Facts about what framework calls return."""

from __future__ import annotations

import re

from . import vocabulary
from .facts import (
    APP_ROOT,
    COLLECTION,
    CONSTANTS,
    CONTAINED,
    DISK,
    DOTLESS,
    FILE_INFO,
    FIXED,
    FOLDER,
    FULL,
    ITEMS,
    KEYS,
    LEAF,
    LISTING,
    MAP,
    MUTABLE,
    NAMED,
    NONE,
    OPENS_FILE,
    OPENS_INSIDE,
    Env,
    Facts,
    element_of,
    is_fixed,
)
from .joined import joined_path
from .nodes import Node, access_path, is_literal

_ENUM_LISTS = frozenset({"GetNames", "GetValues"})
_ENUM_METHODS = frozenset({"GetName", "IsDefined", "Parse", "ToObject", "TryParse"})
_YES_NO_METHODS = frozenset(
    {"Contains", "ContainsKey", "EndsWith", "Equals", "StartsWith"}
)
_STRING_TESTS = frozenset({"Compare", "Equals", "IsNullOrEmpty", "IsNullOrWhiteSpace"})
_COMPARER_METHODS = frozenset(
    {"ToFrozenDictionary", "ToFrozenSet", "ToHashSet", "ToImmutableHashSet"}
)
_EMPTY_TEXTS = frozenset({"string.Empty", "String.Empty"})
_NO_DOT_RE = re.compile(r"""(["'])[\w -]*\1""")
_TRIM_METHODS = frozenset({"Trim", "TrimEnd", "TrimStart"})
_TEXT_RESULTS = _TRIM_METHODS | {"Replace", "ToString"}
_CHOSEN_PATHS = {
    "GetPathRoot": frozenset({APP_ROOT}),
    "GetRandomFileName": FIXED | {NAMED},
    "GetTempPath": FIXED | {FOLDER, NAMED},
}
# The folder around the application's folder holds its configuration as well.
_AROUND_METHODS = frozenset({"GetDirectoryName", "TrimEndingDirectorySeparator"})


class CallFacts:
    def __init__(self, evaluator) -> None:
        self._evaluator = evaluator
        self._owners = {
            "System.Convert": self._convert,
            "System.Enum": self._enum,
            "System.String": self._string,
            "System.IO.Path": self._path,
            "System.IO.Directory": self._directory,
        }

    def facts(self, node: Node, env: Env) -> Facts:
        callee, *arguments = node.parts
        if callee.kind != "member":
            return NONE
        target, method = callee.parts[0], callee.text
        owner = self._evaluator.type_of(target)
        if owner:
            return self._static(owner, method, arguments, env)
        if method in _YES_NO_METHODS:
            return FIXED
        known = self._evaluator.known(target, env)
        if is_fixed(known):
            return self._on_fixed(method, arguments, known, env)
        if method in vocabulary.DIRECTORY_LISTING_METHODS:
            return self._listing(target, arguments, known, env)
        return self._on_object(method, arguments, known, env)

    def _all_fixed(self, arguments: list[Node], env: Env) -> bool:
        return all(self._evaluator.fixed(argument, env) for argument in arguments)

    def _static(
        self, owner: str, method: str, arguments: list[Node], env: Env
    ) -> Facts:
        if owner in vocabulary.PLAIN_VALUE_TYPES:
            return FIXED
        if owner in self._owners:
            return self._owners[owner](method, arguments, env)
        if method in {"Create", "CreateRange"} and "Immutable" in owner:
            return CONSTANTS if self._all_fixed(arguments, env) else NONE
        return NONE

    def _convert(self, method: str, arguments: list[Node], env: Env) -> Facts:
        return FIXED if method in vocabulary.NUMBER_CONVERSIONS else NONE

    def _enum(self, method: str, arguments: list[Node], env: Env) -> Facts:
        if method in _ENUM_LISTS:
            return CONSTANTS
        return FIXED if method in _ENUM_METHODS else NONE

    def _string(self, method: str, arguments: list[Node], env: Env) -> Facts:
        if method in _STRING_TESTS:
            return FIXED
        if method not in {"Concat", "Format", "Join"}:
            return NONE
        for argument in arguments:
            facts = self._evaluator.known(argument, env)
            if not is_fixed(facts) and (ITEMS not in facts or MAP in facts):
                return NONE
        return FIXED

    def _path(self, method: str, arguments: list[Node], env: Env) -> Facts:
        if method in _CHOSEN_PATHS or not arguments:
            return _CHOSEN_PATHS.get(method, NONE)
        if method in {"Combine", "Join"}:
            return joined_path([self._evaluator.piece(item, env) for item in arguments])
        first = self._evaluator.known(arguments[0], env)
        facts = FIXED if self._all_fixed(arguments, env) else NONE
        if method == "GetFullPath":
            return facts | _full_path(first, len(arguments) == 1)
        if method == "GetFileName":
            return facts | {LEAF}
        return facts | (first & {APP_ROOT} if method in _AROUND_METHODS else NONE)

    def _directory(self, method: str, arguments: list[Node], env: Env) -> Facts:
        if method == "GetCurrentDirectory":
            return frozenset({APP_ROOT})
        if method == "GetParent" and arguments:
            first = self._evaluator.known(arguments[0], env)
            return frozenset({FILE_INFO}) | (first & {APP_ROOT})
        if method in vocabulary.DIRECTORY_LISTING_METHODS and all(
            self._evaluator.is_clean(argument, env) for argument in arguments
        ):
            return frozenset({LISTING, DISK})
        return NONE

    def _on_fixed(
        self, method: str, arguments: list[Node], target: Facts, env: Env
    ) -> Facts:
        if method not in vocabulary.TEXT_METHODS or not self._all_fixed(arguments, env):
            return NONE
        keeps_name = not arguments or (
            method in _TRIM_METHODS
            and all(map(self._evaluator.is_separator, arguments))
        )
        return FIXED | (target & {NAMED} if keeps_name else NONE)

    def _on_object(
        self, method: str, arguments: list[Node], target: Facts, env: Env
    ) -> Facts:
        if method in _TEXT_RESULTS:
            return _changed_text(method, arguments, target)
        if method == "GetValueOrDefault" and ITEMS in target:
            return FIXED if self._all_fixed(arguments[1:], env) else NONE
        if method in vocabulary.ELEMENT_METHODS | {"ElementAt"}:
            return self._picked(method, arguments, target, env)
        if method in vocabulary.SAME_ELEMENTS_METHODS:
            return self._same_elements(method, arguments, target)
        return NONE

    def _listing(
        self, receiver: Node, arguments: list[Node], target: Facts, env: Env
    ) -> Facts:
        if not all(
            self._evaluator.is_clean(item, env) for item in (receiver, *arguments)
        ):
            return NONE
        return frozenset({LISTING}) | (
            {DISK, FILE_INFO} if FILE_INFO in target else NONE
        )

    def _picked(
        self, method: str, arguments: list[Node], target: Facts, env: Env
    ) -> Facts:
        """One element. A second value is the default, so it has to be safe."""
        if method != "ElementAt" and not all(
            argument.kind == "lambda" or self._evaluator.fixed(argument, env)
            for argument in arguments
        ):
            return NONE
        if ITEMS in target and (MAP not in target or KEYS in target):
            return FIXED
        return element_of(target) if LISTING in target else NONE

    def _same_elements(
        self, method: str, arguments: list[Node], target: Facts
    ) -> Facts:
        kept = target & (COLLECTION | {FILE_INFO})
        exactly = self._evaluator.created.compare_exactly(arguments)
        if method in _COMPARER_METHODS and not exactly:
            kept = kept - {KEYS}
        return kept


def _changed_text(method: str, arguments: list[Node], target: Facts) -> Facts:
    if method == "Replace":
        return frozenset({DOTLESS}) if _takes_dots_out(arguments) else NONE
    if method in _TRIM_METHODS:
        return target & {APP_ROOT}
    return NONE if arguments else target - MUTABLE


def _takes_dots_out(arguments: list[Node]) -> bool:
    if len(arguments) != 2 or not is_literal(arguments[0]):
        return False
    found, put_in = arguments
    return found.text in {'"."', "'.'"} and (
        access_path(put_in) in _EMPTY_TEXTS
        or (is_literal(put_in) and _NO_DOT_RE.fullmatch(put_in.text) is not None)
    )


def _full_path(given: Facts, is_whole: bool) -> Facts:
    """``is_whole`` is False for a path relative to a second argument."""
    kept = given & {APP_ROOT, FOLDER, NAMED, OPENS_FILE}
    inside = CONTAINED if is_whole and OPENS_INSIDE in given else NONE
    return kept | inside | {FULL}
