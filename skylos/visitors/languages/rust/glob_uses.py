"""Imports that a module below reads through ``use super::*``.

The import is private, yet every module inside its own module can glob it. The
methods of a trait are then called there without the name of the trait.
"""

from __future__ import annotations

import re

_INSIDE_CRATE = frozenset({"crate", "self", "super"})


def may_reach_children(item, members, project) -> bool:
    """Whether a module below ``item`` can use one of ``members``, or anything
    at all when they are not known."""
    if project is None:
        return False
    files = {
        glob.file
        for glob in project.uses
        if glob.kind == "glob"
        and _INSIDE_CRATE.intersection(glob.path[:1])
        and _is_below(glob.module, item.module)
    }
    if members is None:
        return bool(files)
    return any(_spells(project.source_bytes(path) or b"", members) for path in files)


def _is_below(module, above) -> bool:
    parent = module.parent
    while parent is not None and parent is not above:
        parent = parent.parent
    return parent is not None


def _spells(source: bytes, members) -> bool:
    words = set(re.findall(rb"[A-Za-z_]\w*", source))
    return any(member.encode("utf-8") in words for member in members)
