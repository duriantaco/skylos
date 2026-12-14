"""Parameters that only ever receive text the program chose.

A private method or a local function can be called from this file alone. When
every mention of its name is a call that was read, and each of them passes
fixed text for a parameter that the method never changes, that parameter cannot
hold request data.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict

_WORD_RE = re.compile(r"[A-Za-z_]\w*")
_NAMED_ARGUMENT_RE = re.compile(r"\s*@?(?P<name>[A-Za-z_]\w*)\s*:(?!:)")
_FIXED_WORDS = frozenset({"true", "false", "null", "default"})
# The values between the braces of ``$"""..."""`` are not part of the code.
_RAW_INTERPOLATED_RE = re.compile(r'\$"""')
_CHANGE = (
    r"\b(?:ref|out)\s+@?{name}\b"
    r"|(?<![\w.])@?{name}\s*(?:=(?![=>])|(?:[-+*/%&|^]|<<|>>|\?\?)=|\+\+|--)"
    r"|\([^();=]*\b{name}\b[^();=]*\)\s*=(?![=>])"
)


def argument_name(argument: str, code_of) -> str:
    """``path`` for ``path: x``, else an empty string."""
    named = _NAMED_ARGUMENT_RE.match(code_of(argument))
    return named.group("name") if named else ""


def given_arguments(params, args: list[str], code_of) -> dict[str, str]:
    """Argument text by parameter name; ``code_of`` blanks literal text."""
    given = {}
    for index, argument in enumerate(args):
        named = _NAMED_ARGUMENT_RE.match(code_of(argument))
        if named:
            given[named.group("name")] = argument[named.end() :]
        elif params:
            name = params[min(index, len(params) - 1)].name
            given[name] = f"{given[name]}, {argument}" if name in given else argument
    return given


class PrivateCalls:
    def __init__(self, scopes, masked: str) -> None:
        self._masked = masked
        self._declared = Counter(scope.name for scope in scopes)
        self._private = {
            index: scope
            for index, scope in enumerate(scopes)
            if scope.params and _only_called_here(scope)
        }
        self._sites: dict[int, set[int]] = defaultdict(set)
        self._varying: dict[int, set[str]] = defaultdict(set)

    def record(self, callee: int, site: int, given: dict[str, str], code_of) -> None:
        if callee not in self._private:
            return
        self._sites[callee].add(site)
        for name, argument in given.items():
            words = set(_WORD_RE.findall(code_of(argument))) - _FIXED_WORDS
            if words or _RAW_INTERPOLATED_RE.search(argument):
                self._varying[callee].add(name)

    def fixed_params(self) -> dict[int, frozenset[str]]:
        fixed = {}
        for callee, sites in self._sites.items():
            scope = self._private[callee]
            mentions = re.findall(rf"\b{re.escape(scope.name)}\b", self._masked)
            if self._declared[scope.name] == 1 and len(mentions) == len(sites) + 1:
                names = {param.name for param in scope.params} - self._varying[callee]
                fixed[callee] = frozenset(
                    name for name in names if not self._changes(scope, name)
                )
        return fixed

    def _changes(self, scope, name: str) -> bool:
        body = self._masked[scope.body_offset : scope.body_offset + len(scope.body)]
        return re.search(_CHANGE.format(name=re.escape(name)), body) is not None


def _only_called_here(scope) -> bool:
    if scope.kind == "local":
        return True
    return (
        scope.kind == "method"
        and "private" in scope.mods
        and "protected" not in scope.mods
        and scope.owner is not None
        and "partial" not in scope.owner.mods
    )
