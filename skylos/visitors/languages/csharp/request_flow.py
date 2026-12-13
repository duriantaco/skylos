"""Follow request text from controllers into methods of other C# files.

The scan of one file knows what its own methods pass to each other. Here the
same scan runs on the files that take requests, its calls to other files are
resolved through the types of the project, and the parameters that receive
request text are handed to the scan of the file that declares them.

Only clear cases are followed: text is passed on as text, the receiver has one
type in the project, one overload fits, and the parameter holds text.
"""

from __future__ import annotations

import logging
import re
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import replace
from pathlib import Path

from skylos.constants import get_non_library_dir_kind
from skylos.core.safe_cache_io import read_project_text_no_symlink

from .danger import (
    MethodReach,
    _file_context,
    _FileContext,
    _Param,
    _Scope,
    request_reach,
)
from .project_types import DeclaredType, ProjectTypes
from .request_text import OutsideCall
from .route_project import _MAX_BYTES, RouteFileFacts, _digest, local_route_facts
from .test_code import is_test_code

_TAKES_REQUESTS_RE = re.compile(
    r"\[\s*(?:Http(?:Get|Post|Put|Delete|Patch|Trigger)|Route|(?:Api)?Controller"
    r"|From\w+)\b|\bclass\s+\w*Controller\b|:\s*[\w.]*Controller(?:Base)?\b"
    r"|\bPageModel\b|\bHub\b|\bRequest\s*\??[.\[]"
    r"|\bMap(?:Get|Post|Put|Delete|Patch|Methods)\b|\bHttpRequest(?:Data|Base)?\b"
)
_TEXT = r"(?:[Ss]tring|System\.String)\??"
_TEXT_PARAMETER_RE = re.compile(
    rf"(?:{_TEXT}|Uri\??|StringValues|IFormFile\??|IFormFileCollection|ReadOnlySpan<char>"
    rf"|{_TEXT}\[\]\??|(?:I?Enumerable|I?List|I?Collection|IReadOnlyList|"
    rf"IReadOnlyCollection|IAsyncEnumerable)<(?:{_TEXT}|IFormFile)>\??)"
)
# Files that a request can pass through after the controller.
_MAX_HOPS = 3
_MAX_BASES = 4
# Larger files are generated; reading them twice would hold up the whole scan.
_MAX_FOLLOWED = 500_000

Handed = set[tuple[int, str, str]]
Given = list[tuple[str, Handed]]
# Offsets of methods, per file.
Useful = dict[str, set[int]]
logger = logging.getLogger(__name__)


def follow_requests(
    files: Iterable, root: Path, facts: dict[str, RouteFileFacts]
) -> dict[str, RouteFileFacts]:
    """``facts`` with the parameters that receive request text from others."""
    return _RequestFlow(root, facts).follow([str(file) for file in files])


class _RequestFlow:
    def __init__(self, root: Path, facts: dict[str, RouteFileFacts]) -> None:
        self._root = root
        self._facts = facts
        self._types = ProjectTypes()
        self._contexts: dict[str, _FileContext | None] = {}
        self._sources: dict[str, str] = {}
        self._handed: dict[str, Handed] = defaultdict(set)

    def follow(self, files: list[str]) -> dict[str, RouteFileFacts]:
        reached = []
        for file in files:
            source = self._read(file)
            if source is None or self._is_outside_program(file):
                continue
            self._types.add(file, source)
            if file in self._facts or _TAKES_REQUESTS_RE.search(source):
                reached.append(file)
                self._sources[file] = source
        useful = self._on_the_way(reached)
        self._handed.clear()
        for _ in self._visits(useful.keys() & set(reached), _MAX_HOPS, useful):
            pass
        return self._facts | {
            file: self._with_handed(file)
            for file, handed in self._handed.items()
            if handed
        }

    def _is_outside_program(self, file: str) -> bool:
        return bool(get_non_library_dir_kind(file, self._root)) or is_test_code(
            file, self._root
        )

    def _read(self, file: str) -> str | None:
        return read_project_text_no_symlink(
            self._root, file, max_bytes=_MAX_BYTES, errors="ignore"
        )

    def _context(self, file: str) -> _FileContext | None:
        if file not in self._contexts:
            source = self._sources.pop(file, None) or self._read(file)
            followed = source is not None and len(source) <= _MAX_FOLLOWED
            self._contexts[file] = (
                _file_context(source, self._facts.get(file)) if followed else None
            )
        return self._contexts[file]

    def _with_handed(self, file: str) -> RouteFileFacts:
        context = self._contexts[file]
        known = self._facts.get(file)
        if known is None or not known.matches(context.source):
            known = local_route_facts(context.masked)
        handed = tuple(sorted(self._handed[file]))
        return replace(known, digest=_digest(context.source), handed=handed)

    def _on_the_way(self, entries: Iterable[str]) -> Useful:
        """Methods through which request text may come to a dangerous call in
        another file. Most actions are not among them."""
        came_from: dict[tuple[str, int], set[tuple[str, int]]] = defaultdict(set)
        pending = []
        for file, reach, given in self._visits(entries, _MAX_HOPS + 1):
            here = (file, reach.offset)
            if reach.is_dangerous and self._handed[file]:
                pending.append(here)
            for callee in reach.callees:
                came_from[file, callee].add(here)
            for target, handed in given:
                for offset, _, _ in handed:
                    came_from[target, offset].add(here)
        useful: Useful = defaultdict(set)
        while pending:
            file, offset = pending.pop()
            if offset not in useful[file]:
                useful[file].add(offset)
                pending.extend(came_from[file, offset])
        return useful

    def _visits(
        self, files: Iterable[str], hops: int, useful: Useful | None = None
    ) -> Iterator[tuple[str, MethodReach, Given]]:
        """The methods that request text comes to, with what each hands on.
        The checks in the code count when only ``useful`` methods are read."""
        reached = set(files)
        for _ in range(hops):
            following: set[str] = set()
            for file in sorted(reached):
                for reach, given in self._reach(file, useful):
                    yield file, reach, given
                    following.update(
                        target
                        for target, handed in given
                        if self._hand_over(target, handed, useful)
                    )
            reached = following

    def _hand_over(self, target: str, handed: Handed, useful: Useful | None) -> bool:
        """Whether ``target`` did not receive all of it before."""
        if useful is not None:
            handed = {item for item in handed if item[0] in useful.get(target, ())}
        is_new = not handed <= self._handed[target]
        self._handed[target] |= handed
        return is_new

    def _reach(
        self, file: str, useful: Useful | None
    ) -> list[tuple[MethodReach, Given]]:
        context = self._context(file)
        if context is None:
            return []
        only = None if useful is None else frozenset(useful[file])
        try:
            return [
                (
                    reach,
                    [
                        item
                        for call in reach.outside
                        for item in self._received(call, file)
                    ],
                )
                for reach in request_reach(context, self._handed[file], only=only)
            ]
        except Exception:
            # This runs before the workers that isolate a file they cannot scan.
            logger.warning("could not follow requests from %s", file, exc_info=True)
            return []

    def _received(self, call: OutsideCall, file: str) -> Iterator[tuple[str, Handed]]:
        for name in call.types:
            for owner in self._types.with_code(name, file):
                yield from self._received_by(call, owner, _MAX_BASES)

    def _received_by(
        self, call: OutsideCall, owner: DeclaredType, bases_left: int
    ) -> Iterator[tuple[str, Handed]]:
        context = self._context(owner.file)
        if context is None:
            return
        methods = context.methods_by_class.get(owner.name, {}).get(call.method, [])
        if not call.method:
            methods = context.constructors_by_class.get(owner.name, [])
        elif not methods and bases_left:
            for base in self._base_classes(owner):
                yield from self._received_by(call, base, bases_left - 1)
        scope = _best_overload([context.scopes[index] for index in methods], call)
        if scope is not None:
            yield owner.file, _handed_to(scope, call)

    def _base_classes(self, owner: DeclaredType) -> Iterator[DeclaredType]:
        for base in owner.bases:
            found = self._types.find(base, owner.file)
            yield from (item for item in found if not item.is_interface)


def _handed_to(scope: _Scope, call: OutsideCall) -> Handed:
    return {
        (scope.body_offset, key, param.name)
        for key, index in call.carried
        for param in _given_to(scope.params, call.arguments, index)
        if _TEXT_PARAMETER_RE.fullmatch(param.raw_type.replace(" ", ""))
    }


def _best_overload(overloads: list[_Scope], call: OutsideCall) -> _Scope | None:
    """The one overload that fits; an exact number of parameters wins over
    optional ones, as in the compiler."""
    count = len(call.arguments)
    fitting = [scope for scope in overloads if _fits(scope.params, call.arguments)]
    exact = [scope for scope in fitting if len(scope.params) == count]
    best = exact or fitting
    return best[0] if len(best) == 1 else None


def _fits(params: tuple[_Param, ...], arguments: tuple[str, ...]) -> bool:
    names = {param.name for param in params}
    if any(name and name not in names for name in arguments):
        return False
    required = sum(not param.optional and not param.variadic for param in params)
    variadic = bool(params) and params[-1].variadic
    return required <= len(arguments) and (variadic or len(arguments) <= len(params))


def _given_to(
    params: tuple[_Param, ...], arguments: tuple[str, ...], index: int
) -> list[_Param]:
    name = arguments[index]
    if name:
        return [param for param in params if param.name == name]
    return [params[min(index, len(params) - 1)]] if params else []
