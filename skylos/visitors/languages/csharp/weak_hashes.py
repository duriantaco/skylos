"""MD5 and SHA-1 over a password or another secret.

Both are common and harmless for cache keys and ETags, so a hash is reported
only when the code names what it protects: a secret goes in, the result is
stored as a password, or the method says that it hashes passwords.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from . import models
from ._statements import _masked_code
from .secret_flow import argument_codes, assignments, value_names
from .secret_names import (
    hashes_passwords,
    is_hashed_secret_name,
    is_password_store,
    stored_as,
)

_ALGORITHMS = {
    "MD5": models.WEAK_MD5,
    "MD5Cng": models.WEAK_MD5,
    "MD5CryptoServiceProvider": models.WEAK_MD5,
    "SHA1": models.WEAK_SHA1,
    "SHA1Cng": models.WEAK_SHA1,
    "SHA1CryptoServiceProvider": models.WEAK_SHA1,
    "SHA1Managed": models.WEAK_SHA1,
}
_TYPE = r"(?:System\s*\.\s*Security\s*\.\s*Cryptography\s*\.\s*)?(?P<type>" + (
    "|".join(sorted(_ALGORITHMS, key=len, reverse=True)) + ")"
)
_MADE_RE = re.compile(
    rf"(?<![\w.])(?:new\s+{_TYPE}\s*\(\s*\)|{_TYPE.replace('<type>', '<created>')}"
    r"\s*\.\s*Create\s*\([^()]*\))"
)
_STATIC_RE = re.compile(rf"(?<![\w.]){_TYPE}\s*\.\s*(?:Try)?HashData(?:Async)?\s*\(")
_COMPUTE_RE = re.compile(
    r"(?:(?P<owner>@?[A-Za-z_]\w*)|(?P<made>\)))\s*\.\s*(?:Try)?ComputeHash(?:Async)?\s*\("
)
# A key for finding something again protects nothing.
_LOOKUP_RE = re.compile(r"cache|etag|fingerprint|pwned", re.IGNORECASE)
_MAX_STEPS = 4


def weak_hash_rules(
    statements: list[tuple[int, str]],
    method: str,
    field_types: dict[str, set[str]],
    is_native: Callable[[str], bool],
) -> Iterator[tuple[models.Rule, int]]:
    """``statements`` are (offset, text) pairs of one method."""
    if _LOOKUP_RE.search(method):
        return
    known = _Known(field_types)
    for offset, statement in statements:
        code = _masked_code(statement)
        for algorithm, position, hashed in known.hashed(code):
            target = stored_as(code, position) or ""
            protects = (
                is_password_store(target)
                or hashes_passwords(method)
                or known.holds_secret(hashed)
            )
            if protects and is_native(algorithm) and not _LOOKUP_RE.search(target):
                yield _ALGORITHMS[algorithm], offset + position
        known.learn(code)


class _Known:
    """The hash objects and the values that the variables of a method hold."""

    def __init__(self, field_types: dict[str, set[str]]) -> None:
        self._fields = field_types
        self._hashers: dict[str, str] = {}
        self._values: dict[str, list[str]] = {}

    def learn(self, code: str) -> None:
        for assigned in assignments(code):
            made = _MADE_RE.match(assigned.value.lstrip())
            self._hashers.pop(assigned.name, None)
            if made:
                self._hashers[assigned.name] = _algorithm(made)
            kept = self._values.get(assigned.name, []) if assigned.adds else []
            self._values[assigned.name] = [*kept, assigned.value]

    def hashed(self, code: str) -> Iterator[tuple[str, int, str]]:
        """(algorithm, position, hashed expression) of every weak hash."""
        for match in _STATIC_RE.finditer(code):
            yield match.group("type"), match.start(), _first(code, match.end() - 1)
        for match in _COMPUTE_RE.finditer(code):
            algorithm = self._hasher(code, match)
            if algorithm:
                yield algorithm, match.start(), _first(code, match.end() - 1)

    def _hasher(self, code: str, compute: re.Match[str]) -> str:
        if compute.group("made"):
            end = compute.end("made")
            made = [m for m in _MADE_RE.finditer(code) if m.end() == end]
            return _algorithm(made[0]) if made else ""
        owner = compute.group("owner").lstrip("@")
        fields = self._fields.get(owner, set()) & _ALGORITHMS.keys()
        return self._hashers.get(owner) or min(fields, default="")

    def holds_secret(self, code: str) -> bool:
        pending, seen = [(code, 0)], set()
        while pending:
            current, step = pending.pop()
            for root, name in value_names(current):
                if is_hashed_secret_name(name):
                    return True
                if root == name and name not in seen and step < _MAX_STEPS:
                    seen.add(name)
                    values = self._values.get(name, ())
                    pending.extend((value, step + 1) for value in values)
        return False


def _algorithm(made: re.Match[str]) -> str:
    return made.group("type") or made.group("created")


def _first(code: str, open_paren: int) -> str:
    return next(iter(argument_codes(code, open_paren)), "")
