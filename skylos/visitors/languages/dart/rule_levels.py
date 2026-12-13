"""Levels of request data, and what inserting a value into text makes of it."""

from __future__ import annotations

import re

COMMAND, URL, PATH = "SKY-D212", "SKY-D216", "SKY-D215"
# A constant of the program, a whole number, text in which only the digits are
# chosen, any text behind a fixed host, a path without ``..`` steps, the path of
# a request line (``/`` first, but a raw client can send ``../`` instead), a path
# in normal form, any text.
CLEAN, NUMBER, DIGITS, HOSTED, ROUTED, ROOTED, NORMAL, TEXT = range(8)
# Marks a request read that the code has checked, such as "#request.url.path".
CHECKED = "#"
# Stands for a value the request does not choose, such as a configured address.
SETTLED = "\0"
FIXED_HOST = re.compile(
    rf"[a-z][a-z0-9+.-]*://[^/?#\\]+[/?#]"
    rf"|{SETTLED}[{SETTLED}\w.-]*(?::[{SETTLED}\d]+)?(?:[?#]|/(?!/))"
    r"|/(?![/\\])",
    re.I,
)
# What a condition shows about a value.
FIXED, INSIDE, NO_PARENTS, RELATIVE, HOST = range(5)


def placed(rule, levels, leading):
    """The level of text that starts with ``leading`` and then holds values."""
    chosen = [level for level in levels if level]
    if not chosen:
        return CLEAN
    only_digits = max(chosen) <= DIGITS
    if rule == PATH and not only_digits:
        return _path(chosen, leading)
    if rule == URL and chosen[0] == ROOTED:
        leading += "/"
    behind_host, elsewhere = (CLEAN, DIGITS) if only_digits else (HOSTED, TEXT)
    return behind_host if FIXED_HOST.match(leading) else elsewhere


def _path(chosen, leading):
    highest = max(chosen)
    if sum(level > DIGITS for level in chosen) > 1:
        return TEXT
    if not leading:
        return highest
    below = highest == ROUTED or highest == ROOTED and leading[-1] not in "/\\"
    return DIGITS if below else TEXT


def after(level, proofs):
    """The level of a value once a condition has shown ``proofs`` about it."""
    if {FIXED, HOST} & proofs or INSIDE in proofs and level in {ROUTED, ROOTED, NORMAL}:
        return CLEAN
    if NO_PARENTS in proofs and level > DIGITS:
        return DIGITS if RELATIVE in proofs else ROUTED
    return DIGITS if RELATIVE in proofs and level == ROUTED else level
