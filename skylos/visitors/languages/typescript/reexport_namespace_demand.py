"""Exported TypeScript namespace members reached through import paths or escapes."""

from collections import defaultdict, deque

from .reexport_names import (
    ALL_EXPORTS as _ALL,
    MAX_EXPORT_DEMAND_ITEMS as _MAX_EXPORT_DEMAND_ITEMS,
    STAR_EXPORTS as _STAR,
    consume_namespace_members as _consume_namespace_members,
    consume_namespace_path as _consume_namespace_path,
    definition_exported_names as _definition_exported_names,
    is_namespace_member_def as _is_namespace_member_def,
    known_export_name as _known_name,
)


def _index_namespace_member_targets(definitions):
    ns_members = defaultdict(list)
    local_exports = defaultdict(set)
    defaults_by_file = defaultdict(list)
    seen = set()
    for definition in definitions.values():
        identity = id(definition)
        if identity in seen or definition.type in {"import", "method"}:
            continue
        seen.add(identity)
        file = str(definition.filename)
        if _is_namespace_member_def(definition):
            ns_members[file].append(definition)
        elif definition.is_exported:
            exported = _definition_exported_names(definition)
            local_exports[file].update(name for name in exported if name != "default")
            if "default" in exported:
                defaults_by_file[file].append(definition)
    return ns_members, local_exports, defaults_by_file


def _record_ns_reexport(importer, target, names, graph):
    named, namespaces, stars = graph
    for value in names:
        if not _known_name(value):
            continue
        if value == "*":
            stars[importer].add(target)
        elif value.startswith("* as "):
            namespaces[importer][value.split(" as ", 1)[1]].add(target)
        else:
            original, _, alias = value.partition(" as ")
            named[importer][alias or original].append((target, original))


def _record_ns_import_seeds(target, item, seeds):
    if item.get("consume_all_exports"):
        seeds.add((target, (_ALL,)))
    for escaped in item.get("escaped_exports", ()):
        if _known_name(escaped):
            seeds.add((target, (escaped, _ALL)))
    for path in item.get("export_paths", ()):
        if len(path) >= 2 and all(_known_name(part) for part in path):
            seeds.add((target, tuple(path)))


def _collect_namespace_demand_graph(raw_imports, resolve, roots):
    named = defaultdict(lambda: defaultdict(list))
    namespaces = defaultdict(lambda: defaultdict(set))
    stars = defaultdict(set)
    graph = (named, namespaces, stars)
    seeds = {(str(root), (_ALL,)) for root in (roots or ())}
    for importer, imports in raw_imports.items():
        importer = str(importer)
        for item in imports:
            target = item.get("resolved_file") or resolve(item["source"], importer)
            if not target:
                continue
            if item.get("is_reexport"):
                _record_ns_reexport(importer, target, item.get("names", ()), graph)
            else:
                _record_ns_import_seeds(target, item, seeds)
    return named, namespaces, stars, seeds


def _consume_ns_wildcard_locals(file, name, state):
    for exp_name in state["local_exports"].get(file, ()):
        _consume_namespace_members(file, exp_name, state["ns_members"], state["matched"])
    if name == _ALL:
        for defn in state["defaults"].get(file, ()):
            _consume_namespace_members(
                file, defn.simple_name, state["ns_members"], state["matched"]
            )


def _expand_ns_wildcard_step(file, name, state, pending):
    _consume_ns_wildcard_locals(file, name, state)
    for alias, pairs in state["named"][file].items():
        if name == _ALL or alias != "default":
            pending.extend((target, (original, _ALL)) for target, original in pairs)
    for targets in state["namespaces"][file].values():
        pending.extend((target, (_ALL,)) for target in targets)
    pending.extend((target, (_STAR,)) for target in state["stars"][file])


def _expand_ns_named_step(file, path, state, pending):
    name, *tail = path
    if name in state["named"][file]:
        pending.extend(
            (target, (original, *tail)) for target, original in state["named"][file][name]
        )
    elif name in state["namespaces"][file]:
        pending.extend(
            (target, tuple(tail) or (_ALL,)) for target in state["namespaces"][file][name]
        )
    elif name == "default":
        for defn in state["defaults"].get(file, ()):
            _consume_namespace_path(
                file, defn.simple_name, tail, state["ns_members"], state["matched"]
            )
    elif name in state["local_exports"].get(file, ()):
        _consume_namespace_path(file, name, tail, state["ns_members"], state["matched"])
    else:
        pending.extend((target, path) for target in state["stars"][file])


def _apply_ns_member_credits(ns_members, matched, consumed):
    for file, names in matched.items():
        for member in ns_members.get(file, ()):
            if member.name in names:
                member.references = max(member.references, 1)
                consumed[file].add(member.name)


def credit_namespace_member_demand(raw_imports, definitions, resolve, roots, consumed):
    """Credit exported TypeScript namespace members reached by paths or escapes."""
    ns_members, local_exports, defaults = _index_namespace_member_targets(definitions)
    if not ns_members:
        return
    named, namespaces, stars, seeds = _collect_namespace_demand_graph(
        raw_imports, resolve, roots
    )
    if not seeds:
        return
    state = {
        "ns_members": ns_members,
        "local_exports": local_exports,
        "defaults": defaults,
        "named": named,
        "namespaces": namespaces,
        "stars": stars,
        "matched": defaultdict(set),
    }
    pending = deque(seeds)
    visited = set()
    while pending:
        file, path = pending.popleft()
        if (file, path) in visited:
            continue
        visited.add((file, path))
        if len(visited) > _MAX_EXPORT_DEMAND_ITEMS:
            return
        if path[0] in {_ALL, _STAR}:
            _expand_ns_wildcard_step(file, path[0], state, pending)
        else:
            _expand_ns_named_step(file, path, state, pending)
    _apply_ns_member_credits(ns_members, state["matched"], consumed)
