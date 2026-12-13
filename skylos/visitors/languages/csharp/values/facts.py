"""What is known about a value, as a set of facts.

No fact means "unknown", which keeps every finding as it is; a fact may only
be added when it holds for every input.

* ``FIXED``: the program chose the text. Constants, numbers, dates, GUIDs and
  enum names, and anything put together from them.
* ``PATH``: a path (or a name taken from a directory listing) that stays in its
  folder. It still holds request text, so it is only safe as a path.
* ``OPENS_INSIDE``: opening this exact text stays in the folder, because
  ``Path.GetFullPath`` of it was checked. It may hold ``..``, so it is not safe
  to build another path from. Every ``PATH`` has this fact too.
* ``OPENS_FILE``: the same for calls that need a file. The last name may be
  ``..``, and that is a folder. Every ``OPENS_INSIDE`` has this fact too.
* ``LEAF``: a single name, from ``Path.GetFileName``; it may be ``..``.
* ``DOTLESS``: request text from which the program took every dot. It cannot
  step up, but it may begin with ``/``.
* ``FULL``: a path without ``..`` steps, from ``Path.GetFullPath``.
* ``NAMED``: fixed text that names a folder or file, unlike ``""``, ``"/"``,
  ``"C:"`` and ``"."``.
* ``FOLDER``: text that names a folder and ends with a separator, so a full
  path starting with it is inside that folder and not in ``/srv-other``.
* ``APP_ROOT``: the application folder, which also holds its configuration, or
  a folder around it.
* ``KEYS`` / ``ITEMS``: a collection whose ``Contains`` proves the argument is
  one of the program's constants / whose elements are all such constants.
* ``MAP``: the collection is a dictionary.
* ``LISTING`` / ``ENTRY``: files found in a folder / one of them. ``DISK`` marks
  those from the framework, whose names are real file names; with ``FILE_INFO``
  they are objects, otherwise full paths.
* ``FILE_INFO``: a ``FileInfo`` or ``DirectoryInfo``; its ``FullName`` is full.
* ``LOOKED_UP``: set by the test itself, as in ``TryGetValue(key, out column)``.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from .changes import INDEXED, Changes

Facts = frozenset
Env = dict[str, Facts]

PATH = "path"
OPENS_INSIDE = "opens inside"
OPENS_FILE = "opens file"
LEAF = "leaf"
DOTLESS = "dotless"
FULL = "full"
NAMED = "named"
FOLDER = "folder"
APP_ROOT = "app root"
KEYS = "keys"
ITEMS = "items"
MAP = "map"
LISTING = "listing"
ENTRY = "entry"
DISK = "disk"
FILE_INFO = "file info"
LOOKED_UP = "looked up"
NONE: Facts = frozenset()
OPENED: Facts = frozenset({OPENS_INSIDE, OPENS_FILE})
CONTAINED: Facts = OPENED | {PATH}
FIXED: Facts = CONTAINED | {"fixed"}
CONSTANTS: Facts = frozenset({KEYS, ITEMS})
COLLECTION = frozenset({KEYS, ITEMS, MAP, LISTING, DISK})
# Facts about an object rather than about immutable text.
MUTABLE = COLLECTION | {ENTRY}


def is_fixed(facts: Facts | None) -> bool:
    return facts is None or "fixed" in facts


def meet(left: Facts | None, right: Facts | None) -> Facts | None:
    """What holds for both; ``None`` is a branch that yields no value."""
    if left is None or right is None:
        return right if left is None else left
    return left & right


def meet_envs(left: Env | None, right: Env | None) -> Env | None:
    if left is None or right is None:
        return right if left is None else left
    merged = {
        name: facts & right[name] for name, facts in left.items() if name in right
    }
    return {name: facts for name, facts in merged.items() if facts}


def element_of(listing: Facts) -> Facts:
    if DISK in listing and FILE_INFO not in listing:
        return CONTAINED
    return frozenset({ENTRY}) | (listing & {DISK})


def root_of(path: str) -> str:
    return re.split(r"[.\[]", path, maxsplit=1)[0]


def surviving(
    env: Env,
    changes: Changes,
    is_local: Callable[[str], bool],
    shared: frozenset[str] = frozenset(),
) -> Env:
    """The facts that still hold after code that made these changes. ``shared``
    names objects that something else may hold and change too."""
    return {
        path: facts - MUTABLE if path in changes.touched else facts
        for path, facts in env.items()
        if not _is_lost(path, changes, is_local, shared)
    }


def _is_lost(
    path: str, changes: Changes, is_local: Callable[[str], bool], shared: frozenset[str]
) -> bool:
    root, *steps = re.split(r"[.\[]", path)
    if "[" in path:
        steps.append(INDEXED)
    if changes.written[root] or not changes.members.isdisjoint(steps):
        return True
    if changes.calls_self and not is_local(root):
        return True
    if steps and root in shared and (changes.calls_self or changes.calls_other):
        return True
    return _is_below(path, changes.touched)


def _is_below(path: str, touched: set[str]) -> bool:
    ends = (index for index, char in enumerate(path) if char in ".[")
    return any(path[:end] in touched for end in ends)
