"""Exported TypeScript namespace members reached through import paths or escapes."""

from collections import defaultdict, deque

from .reexport_names import (
    ALL_EXPORTS as _ALL,
    MAX_EXPORT_DEMAND_ITEMS as _MAX_EXPORT_DEMAND_ITEMS,
    STAR_EXPORTS as _STAR,
    build_namespace_member_index as _build_namespace_member_index,
    consume_namespace_members as _consume_namespace_members,
    consume_namespace_path as _consume_namespace_path,
    definition_exported_names as _definition_exported_names,
    is_namespace_member_def as _is_namespace_member_def,
    known_export_name as _known_name,
)


def _record_exported_namespace_root(file, definition, local_exports, defaults_by_file):
    exported = _definition_exported_names(definition)
    for name in exported:
        if name != "default":
            local_exports[file][name].add(definition.simple_name)
    if "default" in exported:
        defaults_by_file[file].append(definition)


def _index_namespace_member_targets(definitions):
    ns_members = defaultdict(list)
    local_exports = defaultdict(lambda: defaultdict(set))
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
            _record_exported_namespace_root(
                file, definition, local_exports, defaults_by_file
            )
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


def _record_ns_export_paths(target, paths, seeds, tracked):
    for path in paths:
        if not path or not all(_known_name(part) for part in path):
            continue
        tracked.add((target, path[0]))
        if len(path) >= 2:
            seeds.add((target, tuple(path)))


def _record_ns_import_names(target, item, seeds):
    default_import = item.get("default_import")
    for value in item.get("names", ()):
        if not _known_name(value):
            continue
        original = "default" if value == default_import else value.partition(" as ")[0]
        seeds.add((target, (_ALL,) if original == "*" else (original, _ALL)))


def _record_ns_import_seeds(target, item, seeds, tracked):
    if item.get("consume_all_exports"):
        seeds.add((target, (_ALL,)))
    for escaped in item.get("escaped_exports", ()):
        if _known_name(escaped):
            seeds.add((target, (escaped, _ALL)))
    paths = item.get("export_paths")
    if paths:
        _record_ns_export_paths(target, paths, seeds, tracked)
        return
    _record_ns_import_names(target, item, seeds)


def _collect_namespace_demand_graph(raw_imports, resolve, roots):
    named = defaultdict(lambda: defaultdict(list))
    namespaces = defaultdict(lambda: defaultdict(set))
    stars = defaultdict(set)
    graph = (named, namespaces, stars)
    seeds = {(str(root), (_ALL,)) for root in (roots or ())}
    tracked = set()
    for importer, imports in raw_imports.items():
        importer = str(importer)
        for item in imports:
            target = item.get("resolved_file") or resolve(item["source"], importer)
            if not target:
                continue
            if item.get("is_reexport"):
                _record_ns_reexport(importer, target, item.get("names", ()), graph)
            else:
                _record_ns_import_seeds(target, item, seeds, tracked)
    return named, namespaces, stars, seeds, tracked


def _consume_ns_wildcard_locals(file, name, state):
    for roots in state["local_exports"].get(file, {}).values():
        for root_name in roots:
            _consume_namespace_members(
                file,
                root_name,
                state["ns_members"],
                state["matched"],
                ns_index=state["ns_index"],
                expanded_prefixes=state["expanded_prefixes"],
            )
    if name == _ALL:
        for defn in state["defaults"].get(file, ()):
            _consume_namespace_members(
                file,
                defn.simple_name,
                state["ns_members"],
                state["matched"],
                ns_index=state["ns_index"],
                expanded_prefixes=state["expanded_prefixes"],
            )


def _expand_ns_wildcard_step(file, name, state, pending):
    _consume_ns_wildcard_locals(file, name, state)
    for alias, pairs in state["named"][file].items():
        if name == _ALL or alias != "default":
            pending.extend((target, (original, _ALL)) for target, original in pairs)
    for targets in state["namespaces"][file].values():
        pending.extend((target, (_ALL,)) for target in targets)
    pending.extend((target, (_STAR,)) for target in state["stars"][file])


def _consume_local_ns_step(file, name, tail, state):
    if name == "default":
        state["reached"].add((file, "default"))
        roots = [defn.simple_name for defn in state["defaults"].get(file, ())]
    elif name in state["local_exports"].get(file, ()):
        state["reached"].add((file, name))
        roots = state["local_exports"][file][name]
    else:
        return False
    for root_name in roots:
        _consume_namespace_path(
            file,
            root_name,
            tail,
            state["ns_members"],
            state["matched"],
            ns_index=state["ns_index"],
            expanded_prefixes=state["expanded_prefixes"],
        )
    return True


def _expand_ns_named_step(file, path, state, pending):
    name, *tail = path
    if name in state["named"][file]:
        pending.extend(
            (target, (original, *tail)) for target, original in state["named"][file][name]
        )
        return
    if name in state["namespaces"][file]:
        pending.extend(
            (target, tuple(tail) or (_ALL,)) for target in state["namespaces"][file][name]
        )
        return
    if _consume_local_ns_step(file, name, tail, state):
        return
    pending.extend((target, path) for target in state["stars"][file])


def _propagate_tracked_exports(tracked, state):
    resolved = set()
    pending = deque(tracked)
    while pending:
        file, name = pending.popleft()
        if (file, name) in resolved:
            continue
        resolved.add((file, name))
        if len(resolved) > _MAX_EXPORT_DEMAND_ITEMS:
            return resolved
        if name in state["named"][file]:
            pending.extend(
                (target, original) for target, original in state["named"][file][name]
            )
        elif name not in state["local_exports"].get(file, ()):
            pending.extend((target, name) for target in state["stars"][file])
    return resolved


def _opaque_namespace_roots(file, name, local_map, default_names, tracked_all):
    if (file, name) in tracked_all:
        return ()
    if name in local_map:
        return local_map[name]
    if name == "default":
        return default_names
    if name in default_names and (file, "default") not in tracked_all:
        return (name,)
    return ()


def _consume_file_opaque_namespaces(file, names, state, tracked_all):
    local_map = state["local_exports"].get(file, {})
    default_names = {defn.simple_name for defn in state["defaults"].get(file, ())}
    for name in list(names):
        roots = _opaque_namespace_roots(
            file, name, local_map, default_names, tracked_all
        )
        for root_name in roots:
            _consume_namespace_members(
                file,
                root_name,
                state["ns_members"],
                state["matched"],
                ns_index=state["ns_index"],
                expanded_prefixes=state["expanded_prefixes"],
            )


def _consume_opaque_consumed_namespaces(consumed, state, tracked):
    if not consumed:
        return
    tracked_all = _propagate_tracked_exports(tracked, state) | state["reached"]
    for file, names in consumed.items():
        if file in state["ns_members"]:
            _consume_file_opaque_namespaces(file, names, state, tracked_all)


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
    named, namespaces, stars, seeds, tracked = _collect_namespace_demand_graph(
        raw_imports, resolve, roots
    )
    state = {
        "ns_members": ns_members,
        "ns_index": _build_namespace_member_index(ns_members),
        "expanded_prefixes": set(),
        "local_exports": local_exports,
        "defaults": defaults,
        "named": named,
        "namespaces": namespaces,
        "stars": stars,
        "matched": defaultdict(set),
        "reached": set(),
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
    _consume_opaque_consumed_namespaces(consumed, state, tracked)
    _apply_ns_member_credits(ns_members, state["matched"], consumed)
