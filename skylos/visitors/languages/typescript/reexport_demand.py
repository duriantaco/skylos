"""Bounded export demand through statically resolved ECMAScript re-exports."""

from collections import Counter, defaultdict, deque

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
from .reexport_namespace_demand import (
    credit_namespace_member_demand as _credit_namespace_member_demand,
)
from .reexport_star_origins import (
    StarGraph as _StarGraph,
    compute_star_surfaces as _compute_star_surfaces,
    multi_star_expansion_targets as _multi_star_expansion_targets,
)

_SOURCE_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs")
_DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")


def _collect_file_export_surface(values):
    names = set()
    roots = defaultdict(set)
    has_default = False
    members = []
    for definition in values:
        if definition.type == "method":
            continue
        if not definition.is_exported:
            if _is_namespace_member_def(definition):
                members.append(definition)
            continue
        exported = _definition_exported_names(definition)
        has_default = has_default or "default" in exported
        for name in exported:
            if name != "default":
                names.add(name)
                roots[name].add(definition.simple_name)
    return names, roots, has_default, members


def _collect_local_export_surfaces(by_file):
    local_names = {}
    local_roots = {}
    local_defaults = set()
    ns_members = defaultdict(list)
    for file, values in by_file.items():
        names, roots, has_default, members = _collect_file_export_surface(values)
        local_names[file] = names
        local_roots[file] = roots
        if has_default:
            local_defaults.add(file)
        if members:
            ns_members[file] = members
    return local_names, local_roots, local_defaults, ns_members


def _credit_consumed_definitions(by_file, consumed):
    for file, names in consumed.items():
        names.discard(_ALL)
        names.discard(_STAR)
        credited_names = set()
        for definition in by_file[file]:
            if definition.type == "method":
                continue
            if definition.is_exported:
                matched = bool(_definition_exported_names(definition) & names)
            elif _is_namespace_member_def(definition):
                matched = definition.name in names
            else:
                matched = False
            if matched:
                definition.references += 1
                credited_names.add(definition.simple_name)
                credited_names.add(definition.name)
        names.update(credited_names)


def build_reexport_demand(
    raw_imports, definitions, resolve, context, *, framework_reexport_reads=None,
):
    """Return precise demand or None before mutating any definition.

    Local source references and the syntactic file graph are independent of
    this graph. Unknown providers/identities decline this negative proof.
    """
    if context is None:
        return None
    files = context["files"]
    consumed = defaultdict(set)
    requests = defaultdict(set)
    for file, names in (framework_reexport_reads or {}).items():
        requests[file].update((name, _ALL) for name in names)
    importers = defaultdict(set)
    wildcard = defaultdict(set)
    named = defaultdict(lambda: defaultdict(list))
    stars = defaultdict(set)
    namespaces = defaultdict(lambda: defaultdict(set))
    reexports = defaultdict(list)
    by_file = defaultdict(list)
    for definition in definitions.values():
        if definition.type != "import":
            by_file[str(definition.filename)].append(definition)
    total = 0
    for importer, imports in raw_imports.items():
        importer = str(importer)
        for item in imports:
            if item.get("opaque_local_exports"):
                return None
            total += 1
            if total > _MAX_EXPORT_DEMAND_ITEMS:
                return None
            target = item.get("resolved_file") or resolve(item["source"], importer)
            if target:
                importers[target].add(importer)
            if item.get("is_reexport"):
                if not target or target not in files or item.get("opaque_reexport"):
                    return None
                reexports[importer].append(item)
                for value in item["names"]:
                    if not _known_name(value):
                        return None
                    if value == "*":
                        wildcard[importer].add(target)
                        stars[importer].add(target)
                    elif value.startswith("* as "):
                        name = value.split(" as ", 1)[1]
                        namespaces[importer][name].add(target)
                        wildcard[importer].add(target)
                    else:
                        original, _, alias = value.partition(" as ")
                        named[importer][alias or original].append((target, original))
                        if len(named[importer][alias or original]) > 1:
                            return None
            elif target:
                if item.get("consume_all_exports"):
                    requests[target].add((_ALL,))
                for escaped in item.get("escaped_exports", ()):
                    if not _known_name(escaped):
                        return None
                    requests[target].add((escaped, _ALL))
                paths = item.get("export_paths")
                if paths:
                    total += len(paths)
                    if total > _MAX_EXPORT_DEMAND_ITEMS:
                        return None
                    for path in paths:
                        if not path or not all(_known_name(part) for part in path):
                            return None
                        requests[target].add(tuple(path))
                    continue
                for value in item["names"]:
                    if not _known_name(value):
                        return None
                    original = value.partition(" as ")[0]
                    if value == item.get("default_import"):
                        original = "default"
                    if original == "*":
                        requests[target].add((_ALL,))
                    else:
                        requests[target].add((original, _ALL))
    # A source-only export with no source consumer may itself be public. Known
    # package, framework, script and browser entry points are also roots.
    has_multi_star = False
    for exporter in reexports:
        if exporter in context["roots"] or not importers.get(exporter):
            requests[exporter].add((_ALL,))
        if len(stars[exporter]) > 1:
            has_multi_star = True
    local_names, local_roots, local_defaults, ns_members = (
        _collect_local_export_surfaces(by_file)
    )
    ns_index = _build_namespace_member_index(ns_members)
    expanded_ns_prefixes = set()
    star_graph = _StarGraph(local_names, local_defaults, named, namespaces, stars)
    star_surfaces = (
        _compute_star_surfaces(local_names, named, namespaces, stars)
        if has_multi_star
        else None
    )
    if has_multi_star and star_surfaces is None:
        return None
    origin_budget = [0]
    pending = deque((file, path) for file, paths in requests.items() for path in paths)
    visited = set()
    while pending:
        file, path = pending.popleft()
        if (file, path) in visited:
            continue
        visited.add((file, path))
        if len(visited) > _MAX_EXPORT_DEMAND_ITEMS:
            return None
        name, *tail = path
        consumed[file].add(name)
        targets = []
        if name in {_ALL, _STAR}:
            targets.extend(
                (target, (original, _ALL))
                for alias, pairs in named[file].items()
                if name == _ALL or alias != "default"
                for target, original in pairs
            )
            targets.extend(
                (target, (_ALL,))
                for values in namespaces[file].values()
                for target in values
            )
            if len(stars[file]) > 1 and star_surfaces is not None:
                star_targets = _multi_star_expansion_targets(
                    star_graph, file, star_surfaces, origin_budget
                )
                if star_targets is None:
                    return None
                targets.extend(star_targets)
            else:
                targets.extend((target, (_STAR,)) for target in stars[file])
            exported_local = local_names.get(file, ())
            consumed[file].update(exported_local)
            for exp_name in exported_local:
                for root_name in local_roots.get(file, {}).get(exp_name, (exp_name,)):
                    _consume_namespace_members(
                        file,
                        root_name,
                        ns_members,
                        consumed,
                        ns_index=ns_index,
                        expanded_prefixes=expanded_ns_prefixes,
                    )
            if name == _ALL:
                if file in local_defaults:
                    consumed[file].add("default")
                    for definition in by_file[file]:
                        if (
                            definition.is_exported
                            and definition.type != "method"
                            and "default" in _definition_exported_names(definition)
                        ):
                            _consume_namespace_members(
                                file,
                                definition.simple_name,
                                ns_members,
                                consumed,
                                ns_index=ns_index,
                                expanded_prefixes=expanded_ns_prefixes,
                            )
                consumed[file].update(named[file])
                consumed[file].update(namespaces[file])
        elif name in named[file]:
            targets.extend(
                (target, (original, *tail)) for target, original in named[file][name]
            )
        elif name in namespaces[file]:
            targets.extend(
                (target, tuple(tail) or (_ALL,)) for target in namespaces[file][name]
            )
        elif name == "default":
            if tail and file in local_defaults:
                for definition in by_file[file]:
                    if (
                        definition.is_exported
                        and definition.type != "method"
                        and "default" in _definition_exported_names(definition)
                    ):
                        _consume_namespace_path(
                            file,
                            definition.simple_name,
                            tail,
                            ns_members,
                            consumed,
                            ns_index=ns_index,
                            expanded_prefixes=expanded_ns_prefixes,
                        )
        elif name in local_names.get(file, ()):
            for root_name in local_roots.get(file, {}).get(name, (name,)):
                _consume_namespace_path(
                    file,
                    root_name,
                    tail,
                    ns_members,
                    consumed,
                    ns_index=ns_index,
                    expanded_prefixes=expanded_ns_prefixes,
                )
        else:
            if len(stars[file]) > 1 and star_surfaces is not None:
                targets.extend(
                    (target, path)
                    for target in stars[file]
                    if name in star_surfaces.get(target, ())
                )
            else:
                targets.extend((target, path) for target in stars[file])
        for target, selected in targets:
            if selected not in requests[target]:
                requests[target].add(selected)
                pending.append((target, selected))
    discarded_refs = Counter()
    for file, items in reexports.items():
        if _ALL not in consumed[file]:
            for item in items:
                discarded_refs.update(
                    (value, file) for value in item.get("reexport_reference_names", ())
                )
    # All input/iteration guards have finished before reference counters change.
    _credit_consumed_definitions(by_file, consumed)
    return consumed, wildcard, importers, discarded_refs


def remove_reexport_only_refs(references, discarded):
    """Subtract exact parser-recorded occurrences, preserving independent reads."""
    remaining = Counter(discarded)
    result = []
    for name, file in references:
        key = (name, str(file))
        if remaining[key]:
            remaining[key] -= 1
        else:
            result.append((name, file))
    return result


def add_enumerated_reexport_reads(raw_imports, definitions, resolve, roots, consumed):
    """Credit source bindings read through a complete module namespace.

    This adds positive evidence even when a closed-program proof is unavailable.
    Every credited binding has an unambiguous resolved export path. Missing or
    competing bindings, namespace-export syntax and exhausted budgets add no
    new evidence. Star exports exclude default and respect explicit overrides.
    """
    _credit_namespace_member_demand(raw_imports, definitions, resolve, roots, consumed)
    if not roots:
        return
    local = defaultdict(lambda: defaultdict(list))
    objects = {}
    for definition in definitions.values():
        if (
            not definition.is_exported
            or definition.type in {"import", "method"}
            or not str(definition.filename).lower().endswith(_SOURCE_SUFFIXES)
            or str(definition.filename).lower().endswith(_DECLARATION_SUFFIXES)
            or {"type-only declaration", "ambient declaration"}.intersection(
                definition.framework_signals
            )
        ):
            continue
        identity = id(definition)
        if identity in objects:
            continue
        objects[identity] = definition
        for export in _definition_exported_names(definition):
            local[str(definition.filename)][export].append(identity)
    named = defaultdict(lambda: defaultdict(list))
    stars = defaultdict(list)
    unknown = set()
    count = 0
    for file, imports in raw_imports.items():
        file = str(file)
        for item in imports:
            if item.get("opaque_local_exports"):
                unknown.add(file)
            if not item.get("is_reexport"):
                continue
            count += 1
            if count > _MAX_EXPORT_DEMAND_ITEMS:
                return
            if item.get("opaque_reexport"):
                unknown.add(file)
                continue
            target = resolve(item["source"], file)
            for spelling in item["names"]:
                if not _known_name(spelling) or spelling.startswith("* as "):
                    unknown.add(file)
                elif spelling == "*":
                    stars[file].append(target)
                else:
                    original, _, alias = spelling.partition(" as ")
                    named[file][alias or original].append((target, original))
    surfaces = defaultdict(set)
    for file, bindings in local.items():
        surfaces[file].update(bindings)
    for file, bindings in named.items():
        surfaces[file].update(bindings)
    changed = True
    while changed:
        changed = False
        for file, sources in stars.items():
            for source in sources:
                additions = surfaces.get(source, set()) - {"default"} - surfaces[file]
                if additions:
                    count += len(additions)
                    if count > _MAX_EXPORT_DEMAND_ITEMS:
                        return
                    surfaces[file].update(additions)
                    changed = True
    unavailable = object()
    ambiguous = object()

    def binding(file, export, seen, depth=0):
        nonlocal count
        count += 1
        if count > _MAX_EXPORT_DEMAND_ITEMS or depth > 64:
            return unavailable
        if not file:
            return unavailable
        identity = (file, export)
        if identity in seen:
            return frozenset()
        seen = seen | {identity}
        locals_here = local.get(file, {}).get(export, ())
        if locals_here:
            return frozenset(locals_here) if len(locals_here) == 1 else ambiguous
        indirect = named.get(file, {}).get(export, ())
        if indirect:
            if len(indirect) != 1:
                return ambiguous
            target, original = indirect[0]
            return binding(target, original, seen, depth + 1)
        if export == "default":
            return frozenset()
        if file in unknown:
            return unavailable
        matches = set()
        for target in stars.get(file, ()):
            found = binding(target, export, seen, depth + 1)
            if found is unavailable or found is ambiguous:
                return found
            matches.update(found)
            if len(matches) > 1:
                return ambiguous
        return frozenset(matches)

    evidence = set()
    for file in sorted(roots):
        for export in sorted(surfaces.get(file, ())):
            found = binding(file, export, frozenset())
            if count > _MAX_EXPORT_DEMAND_ITEMS:
                return
            if found is unavailable or found is ambiguous or len(found) != 1:
                continue
            evidence.update(found)
    for identity in evidence:
        definition = objects[identity]
        definition.references = max(definition.references, 1)
        consumed[str(definition.filename)].add(definition.simple_name)
