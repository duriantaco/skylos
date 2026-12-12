"""The declaration behind a name imported from the project's own files.

``import { ICON } from './icons'`` is as constant as a ``const`` in the same
file, and ``import { clean } from './html'`` is as good a sanitizer as the
DOMPurify call it wraps. Reads are bounded like ``project_helpers``: project
files only, a few barrels deep, and anything unresolved is not a proof.
"""

from __future__ import annotations

from collections import OrderedDict

from .project_helpers import _load_facts, _resolve, nearest_project_root

_MAX_BARRELS = 4
_CACHE_LIMIT = 8
_bindings_cache: OrderedDict[int, tuple] = OrderedDict()


def imported_declaration(bindings, module: str | None, imported: str | None):
    """``(name, bindings of the file that declares it)``, or None."""
    importer = bindings.file_path
    if importer is None or not module or imported in {None, "*", "default"}:
        return None
    root = nearest_project_root(importer)
    if root is None:
        return None
    for _ in range(_MAX_BARRELS):
        target = _resolve(root, importer, module)
        facts = _load_facts(root, target) if target is not None else None
        if facts is None:
            return None
        local = facts.exports.get(imported)
        step = (
            facts.reexports.get(imported)
            if local is None
            else facts.imports.get(local)
        )
        if step is None:
            return (local, _bindings_of(facts)) if local is not None else None
        importer = facts.path
        module, imported = step
    return None


def _bindings_of(facts):
    from .danger import _JsBindings

    cached = _bindings_cache.get(id(facts))
    if cached is None or cached[0] is not facts:
        cached = (facts, _JsBindings(facts.root, facts.source, facts.path))
        _bindings_cache[id(facts)] = cached
    _bindings_cache.move_to_end(id(facts))
    while len(_bindings_cache) > _CACHE_LIMIT:
        _bindings_cache.popitem(last=False)
    return cached[1]
