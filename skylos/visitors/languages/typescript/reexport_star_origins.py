"""Unique-origin resolution for names forwarded by several ``export *`` sources."""

from collections import defaultdict
from dataclasses import dataclass

from .reexport_names import ALL_EXPORTS as _ALL, MAX_EXPORT_DEMAND_ITEMS as _MAX_EXPORT_DEMAND_ITEMS


@dataclass(frozen=True, slots=True)
class StarGraph:
    local_names: dict
    local_defaults: set
    named: dict
    namespaces: dict
    stars: dict


def _initial_star_surfaces(local_names, named, namespaces):
    surfaces = defaultdict(set)
    for mapping in (local_names, named, namespaces):
        for file, names in mapping.items():
            surfaces[file].update(names)
    for names in surfaces.values():
        names.discard("default")
    return surfaces


def compute_star_surfaces(local_names, named, namespaces, stars):
    """Fixed-point exported name set per file (excluding ``default``)."""
    surfaces = _initial_star_surfaces(local_names, named, namespaces)
    total = sum(len(names) for names in surfaces.values())
    if total > _MAX_EXPORT_DEMAND_ITEMS:
        return None
    changed = True
    while changed:
        changed = False
        for file, targets in stars.items():
            for target in targets:
                additions = surfaces.get(target, set()) - surfaces[file]
                if not additions:
                    continue
                total += len(additions)
                if total > _MAX_EXPORT_DEMAND_ITEMS:
                    return None
                surfaces[file].update(additions)
                changed = True
    return surfaces


def _resolve_default_origin(graph, file, key, seen, budget, *, depth):
    if file in graph.local_defaults:
        return frozenset({key})
    indirect = graph.named.get(file, {}).get("default", ())
    if not indirect:
        return frozenset()
    return _resolve_indirect_origins(graph, indirect, seen | {key}, budget, depth=depth)


def _resolve_star_origin(
    graph, file, name, seen, budget, *, depth=0, allow_default=False
):
    budget[0] += 1
    if budget[0] > _MAX_EXPORT_DEMAND_ITEMS or depth > 64:
        return None
    key = (file, name)
    if key in seen:
        return frozenset()
    if name == "default":
        if not allow_default:
            return frozenset()
        return _resolve_default_origin(graph, file, key, seen, budget, depth=depth + 1)
    if name in graph.local_names.get(file, ()) or name in graph.namespaces.get(
        file, ()
    ):
        return frozenset({key})
    next_seen = seen | {key}
    indirect = graph.named.get(file, {}).get(name, ())
    if indirect:
        return _resolve_indirect_origins(
            graph, indirect, next_seen, budget, depth=depth + 1
        )
    return _collect_star_target_origins(
        graph, graph.stars.get(file, ()), name, next_seen, budget, depth=depth + 1
    )


def _resolve_indirect_origins(graph, indirect, seen, budget, *, depth):
    origins = set()
    for target, original in indirect:
        found = _resolve_star_origin(
            graph, target, original, seen, budget, depth=depth, allow_default=True
        )
        if found is None:
            return None
        origins.update(found)
        if len(origins) > 1:
            break
    return frozenset(origins)


def _collect_star_target_origins(graph, targets, name, seen, budget, *, depth):
    origins = set()
    for target in targets:
        found = _resolve_star_origin(
            graph, target, name, seen, budget, depth=depth, allow_default=False
        )
        if found is None:
            return None
        origins.update(found)
        if len(origins) > 1:
            break
    return frozenset(origins)


def _has_unique_star_origin(graph, providers, candidate, budget):
    origins = set()
    for provider in providers:
        found = _resolve_star_origin(
            graph,
            provider,
            candidate,
            frozenset(),
            budget,
            allow_default=False,
        )
        if found is None:
            return None
        origins.update(found)
        if len(origins) > 1:
            return False
    return len(origins) == 1


def multi_star_expansion_targets(graph, file, surfaces, budget):
    """Expand ``*`` across multiple star sources without forwarding collisions."""
    shadowed = (
        graph.local_names.get(file, set())
        | set(graph.named[file])
        | set(graph.namespaces[file])
        | {"default"}
    )
    candidates = set()
    for target in graph.stars[file]:
        candidates.update(surfaces.get(target, set()))
    candidates -= shadowed
    targets = []
    for candidate in candidates:
        providers = [t for t in graph.stars[file] if candidate in surfaces.get(t, ())]
        if len(providers) == 1:
            targets.append((providers[0], (candidate, _ALL)))
            continue
        unique = _has_unique_star_origin(graph, providers, candidate, budget)
        if unique is None:
            return None
        if unique:
            targets.extend((provider, (candidate, _ALL)) for provider in providers)
    return targets
