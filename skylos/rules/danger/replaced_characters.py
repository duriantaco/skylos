"""Which characters a global regular expression replacement takes out.

``re.sub(r"[^\\w-]", "_", name)`` and ``name.replace(/[^\\w-]/g, "_")`` replace
every character outside the class. That can be told only for a pattern in
which each character is matched on its own (a class, an escape, one literal,
or a choice of those). Any other pattern takes out nothing here."""

from __future__ import annotations

import re
import warnings
from functools import lru_cache

ASCII = frozenset(map(chr, range(128)))
_UNIT = r"(?:\[\^?(?:\\.|[^\]\\])+\]|\\[^A-Za-z0-9]|\\[dDwWsS]|[^\\\[\](){}.^$*+?|])\+?"
_UNITS = re.compile(rf"{_UNIT}(?:\|{_UNIT})*", re.DOTALL)


@lru_cache(maxsize=512)
def removed_by_pattern(pattern: str, *, ignore_case: bool = False) -> frozenset[str]:
    """The ASCII characters that replacing every match of ``pattern`` removes."""
    if len(pattern) > 200 or _UNITS.fullmatch(pattern) is None:
        return frozenset()
    flags = re.ASCII | (re.IGNORECASE if ignore_case else 0)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            unit = re.compile(pattern, flags)
        except re.error:
            return frozenset()
    return frozenset(char for char in ASCII if unit.fullmatch(char))
