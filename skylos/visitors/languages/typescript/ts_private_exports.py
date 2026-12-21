"""Cross-module export resolution, reachability, and encoding for TS private identity."""

from __future__ import annotations

import os
from collections import defaultdict, deque
from dataclasses import dataclass, field

from .ts_private_graph import parse_anon_class_span


def _encode_lp(text: str) -> str:
    return f"{len(text)}:{text}"


def _decode_lp(data: str, pos: int) -> tuple[str, int] | None:
    colon = data.find(":", pos)
    if colon < 0:
        return None
    try:
        length = int(data[pos:colon])
    except ValueError:
        return None
    start = colon + 1
    end = start + length
    if length < 0 or end > len(data):
        return None
    return data[start:end], end


def encode_imp_obs(prefix: str, specifier: str, imported: str, prop: str = "") -> str:
    """Encode an imported-symbol observation using length-prefixed fields."""
    head = f"{prefix}{_encode_lp(specifier)}:{_encode_lp(imported)}"
    return f"{head}:{prop}" if prop else head


def decode_imp_obs(value: str, *, has_prop: bool) -> tuple[str, str, str] | None:
    """Decode ``(specifier, imported, prop)`` from a length-prefixed payload."""
    first = _decode_lp(value, 0)
    if first is None or first[1] >= len(value) or value[first[1]] != ":":
        return None
    specifier, pos = first
    second = _decode_lp(value, pos + 1)
    if second is None:
        return None
    imported, end = second
    if not has_prop:
        return (specifier, imported, "") if end == len(value) else None
    if end >= len(value) or value[end] != ":":
        return None
    prop = value[end + 1 :]
    return (specifier, imported, prop) if prop else None


def encode_extends_obs(prefix: str, cls_name: str, base_ref: tuple) -> str:
    """Encode a direct ``extends`` edge for a class that reaches an external base."""
    if base_ref[0] == "imp":
        _, spec, imported = base_ref
        return f"{prefix}imp:{_encode_lp(cls_name)}:{_encode_lp(spec)}:{_encode_lp(imported)}"
    if base_ref[0] == "local":
        return f"{prefix}local:{_encode_lp(cls_name)}:{_encode_lp(base_ref[3])}"
    _, base_name = base_ref
    return f"{prefix}ext:{_encode_lp(cls_name)}:{_encode_lp(base_name)}"


def decode_extends_obs(value: str) -> tuple[str, tuple] | None:
    """Decode ``(local_cls_name, base_ref)`` from an ``@ts-private-extends:`` payload."""
    kind, sep, rest = value.partition(":")
    if not sep:
        return None
    first = _decode_lp(rest, 0)
    if first is None or first[1] >= len(rest) or rest[first[1]] != ":":
        return None
    cls_name, pos = first
    if kind == "imp":
        decoded = decode_imp_obs(rest[pos + 1 :], has_prop=False)
        return (cls_name, ("imp", decoded[0], decoded[1])) if decoded is not None else None
    if kind in {"ext", "local"}:
        second = _decode_lp(rest, pos + 1)
        if second is not None and second[1] == len(rest):
            return cls_name, (kind, second[0])
    return None


def _definition_export_names(defn) -> set[str]:
    names: set[str] = set()
    exported = getattr(defn, "exported_names", None)
    if exported:
        names.update(exported)
    elif getattr(defn, "is_exported", False):
        names.add(defn.simple_name)
    if not exported and "default_export" in getattr(defn, "confidence_factors", ()):
        names.add("default")
    return names


def _parse_reexport_entry(entry: str) -> tuple[str, str] | None:
    if entry == "*" or entry.startswith("* as "):
        return None
    orig, sep, alias = entry.partition(" as ")
    orig = orig.strip()
    alias = alias.strip() if sep else orig
    return (orig, alias) if orig and alias else None


@dataclass
class _ExportIndex:
    local_class_exports: dict[tuple[str, str], set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )
    local_value_exports: dict[tuple[str, str], set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )
    all_local_classes: dict[str, set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )
    all_local_values: dict[str, set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )
    local_exported_names: dict[str, set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )
    named_reexports: dict[tuple[str, str], set[tuple[str, str]]] = field(
        default_factory=lambda: defaultdict(set)
    )
    wildcard_reexports: dict[str, set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )
    pure_forwarded_exports: set[tuple[str, str]] = field(default_factory=set)
    opaque_export_names: set[tuple[str, str]] = field(default_factory=set)
    opaque_export_files: set[str] = field(default_factory=set)
    pre_resolved: dict[tuple[str, str], str] = field(default_factory=dict)


class TsPrivateExportResolver:
    """Resolve TS/JS imported symbols across export aliases and re-export chains."""

    def __init__(self, definitions, canon, ts_raw_imports=None, ts_resolver=None) -> None:
        self._canon = canon
        self._ts_resolver = ts_resolver
        self._index = _ExportIndex()
        self._spec_cache: dict[tuple[str, str], str | None] = {}
        self._class_cache: dict[tuple[str, str], tuple[frozenset[tuple[str, str]], frozenset[str]]] = {}
        self._value_cache: dict[tuple[str, str], frozenset[tuple[str, str]]] = {}
        self._index_definitions(definitions)
        if ts_raw_imports:
            self._index_raw_imports(ts_raw_imports)

    def _index_definitions(self, definitions) -> None:
        for defn in definitions:
            if defn.type in {"import", "method"} or getattr(defn, "is_private_member", False):
                continue
            f_real = self._canon(defn.filename)
            if not f_real:
                continue
            if defn.type == "class":
                self._index.all_local_classes[f_real].add(defn.simple_name)
            else:
                self._index.all_local_values[f_real].add(defn.simple_name)
            exports = _definition_export_names(defn)
            if not exports:
                continue
            self._index.local_exported_names[f_real].update(exports)
            target_map = (
                self._index.local_class_exports
                if defn.type == "class"
                else self._index.local_value_exports
            )
            for ename in exports:
                target_map[(f_real, ename)].add(defn.simple_name)

    def _index_single_raw_import(
        self, imp_real: str, item: dict, pending_forwards: list[tuple[str, dict]]
    ) -> None:
        if item.get("opaque_local_exports"):
            self._index.opaque_export_files.add(imp_real)
        if forwards := item.get("export_forwards"):
            pending_forwards.append((imp_real, forwards))
        if item.get("type_only"):
            return
        spec = item.get("source") or ""
        if not spec:
            return
        if resolved := item.get("resolved_file"):
            self._index.pre_resolved[(imp_real, spec)] = self._canon(resolved)
        if item.get("is_reexport"):
            self._record_reexport(imp_real, spec, item)

    def _apply_forward_target(self, mod_real: str, ename: str, entry: tuple) -> bool:
        if entry[0] == "imp":
            target = self.resolve_specifier(mod_real, entry[1])
            if target:
                self._index.named_reexports[(mod_real, ename)].add((target, entry[2]))
                return True
            self._index.opaque_export_names.add((mod_real, ename))
            return False
        if entry[0] == "local_class":
            local_name = entry[1]
            self._index.all_local_classes[mod_real].add(local_name)
            self._index.local_class_exports[(mod_real, ename)].add(local_name)
            return True
        if entry[0] == "local":
            local_name = entry[1]
            if local_name in self._index.all_local_classes.get(mod_real, ()):
                self._index.local_class_exports[(mod_real, ename)].add(local_name)
                return True
            if local_name in self._index.all_local_values.get(mod_real, ()):
                self._index.local_value_exports[(mod_real, ename)].add(local_name)
                return True
        return False

    def _apply_named_forward(
        self, mod_real: str, ename: str, entries: list, opaque_set: set[str]
    ) -> None:
        results = [self._apply_forward_target(mod_real, ename, entry) for entry in entries]
        if any(results) and all(results) and ename not in opaque_set:
            if (mod_real, ename) in self._index.named_reexports:
                self._index.pure_forwarded_exports.add((mod_real, ename))

    def _apply_export_forwards(self, mod_real: str, forwards: dict) -> None:
        self._index.local_exported_names[mod_real].update(forwards.get("declared", ()))
        opaque_set = set(forwards.get("opaque", ()))
        self._index.opaque_export_names.update((mod_real, e) for e in opaque_set)
        for spec in forwards.get("wildcards", ()):
            if target := self.resolve_specifier(mod_real, spec):
                self._index.wildcard_reexports[mod_real].add(target)
        for ename, entries in forwards.get("named", {}).items():
            self._apply_named_forward(mod_real, ename, entries, opaque_set)

    def _index_raw_imports(self, ts_raw_imports) -> None:
        pending_forwards: list[tuple[str, dict]] = []
        for importer, entries in ts_raw_imports.items():
            imp_real = self._canon(importer)
            if not imp_real:
                continue
            for item in entries:
                self._index_single_raw_import(imp_real, item, pending_forwards)
        for mod_real, forwards in pending_forwards:
            self._apply_export_forwards(mod_real, forwards)

    def _record_reexport(self, mod_real: str, spec: str, item: dict) -> None:
        target = self.resolve_specifier(mod_real, spec, import_kind=item.get("import_kind"))
        if not target:
            return
        for entry in item.get("names", ()):
            if entry == "*":
                self._index.wildcard_reexports[mod_real].add(target)
                continue
            if (parsed := _parse_reexport_entry(entry)) is not None:
                self._index.named_reexports[(mod_real, parsed[1])].add((target, parsed[0]))

    def resolve_specifier(
        self, from_real: str, specifier: str, *, import_kind: str | None = None
    ) -> str | None:
        if not from_real or not specifier:
            return None
        key = (from_real, specifier)
        if key in self._spec_cache:
            return self._spec_cache[key]
        if (preset := self._index.pre_resolved.get(key)) is not None:
            self._spec_cache[key] = preset
            return preset
        from .analysis import resolve_ts_module

        resolved = resolve_ts_module(
            specifier, from_real, self._ts_resolver, import_kind=import_kind
        )
        canon_target = self._canon(resolved) if resolved else None
        self._spec_cache[key] = canon_target
        return canon_target

    def _push_wildcard_targets(self, mod: str, name: str, stack: list) -> None:
        if name == "default" or name in self._index.local_exported_names.get(mod, ()):
            return
        for nxt in self._index.wildcard_reexports.get(mod, ()):
            stack.append((nxt, name))

    def _step_class_export(
        self, mod: str, name: str, classes: set, opaque_mods: set, stack: list
    ) -> None:
        local_cls = self._index.local_class_exports.get((mod, name))
        if local_cls:
            classes.update((mod, cname) for cname in local_cls)
        named = self._index.named_reexports.get((mod, name))
        if named:
            stack.extend(named)
        self._push_wildcard_targets(mod, name, stack)
        if (mod, name) in self._index.opaque_export_names:
            opaque_mods.add(mod)
            return
        if not local_cls and not named:
            is_opaque = (
                (mod, name) in self._index.local_value_exports
                or mod in self._index.opaque_export_files
            )
            if is_opaque:
                opaque_mods.add(mod)

    def _walk_class_export(
        self, start_mod: str, start_name: str
    ) -> tuple[frozenset[tuple[str, str]], frozenset[str]]:
        cached = self._class_cache.get((start_mod, start_name))
        if cached is not None:
            return cached
        classes: set[tuple[str, str]] = set()
        opaque_mods: set[str] = set()
        seen: set[tuple[str, str]] = set()
        stack = [(start_mod, start_name)]
        while stack:
            mod, name = stack.pop()
            if (mod, name) in seen:
                continue
            seen.add((mod, name))
            self._step_class_export(mod, name, classes, opaque_mods, stack)
        result = (frozenset(classes), frozenset(opaque_mods))
        self._class_cache[(start_mod, start_name)] = result
        return result

    def resolve_class_export(
        self, from_real: str, specifier: str, imported: str
    ) -> tuple[frozenset[tuple[str, str]], str | None, frozenset[str]]:
        """Resolve an imported class to canonical ``(file_real, local_name)`` targets."""
        target_real = self.resolve_specifier(from_real, specifier)
        if not target_real:
            return frozenset(), None, frozenset()
        classes, opaque_mods = self._walk_class_export(target_real, imported)
        return classes, target_real, opaque_mods

    def _step_value_export(self, mod: str, name: str, found: set, stack: list) -> None:
        if (mod, name) not in self._index.pure_forwarded_exports:
            for local_name in self._index.local_value_exports.get((mod, name), ()):
                found.add((mod, local_name))
        for local_name in self._index.local_class_exports.get((mod, name), ()):
            found.add((mod, local_name))
        stack.extend(self._index.named_reexports.get((mod, name), ()))
        self._push_wildcard_targets(mod, name, stack)

    def _walk_value_export(self, start_mod: str, start_name: str) -> frozenset[tuple[str, str]]:
        cached = self._value_cache.get((start_mod, start_name))
        if cached is not None:
            return cached
        found: set[tuple[str, str]] = set()
        seen: set[tuple[str, str]] = set()
        stack = [(start_mod, start_name)]
        while stack:
            mod, name = stack.pop()
            if (mod, name) in seen:
                continue
            seen.add((mod, name))
            self._step_value_export(mod, name, found, stack)
        result = frozenset(found)
        self._value_cache[(start_mod, start_name)] = result
        return result

    def resolve_value_export(
        self, from_real: str, specifier: str, imported: str
    ) -> tuple[frozenset[tuple[str, str]], str | None]:
        """Resolve any imported symbol to canonical ``(file_real, local_name)`` pairs."""
        target_real = self.resolve_specifier(from_real, specifier)
        if not target_real:
            return frozenset(), None
        return self._walk_value_export(target_real, imported), target_real


class ImportReachability:
    """Transitive importer reachability cache for TS/JS module isolation."""

    def __init__(self, importers_of) -> None:
        self.canon_importers: dict[str, set[str]] | None = None
        if importers_of is not None:
            canon: dict[str, set[str]] = defaultdict(set)
            for target, importers in importers_of.items():
                target_real = os.path.realpath(str(target))
                for importer in importers:
                    canon[target_real].add(os.path.realpath(str(importer)))
            self.canon_importers = canon
        self._reachable_cache: dict[str, frozenset[str]] = {}
        self._module_cache: dict[str, bool] = {}

    def _is_module(self, real_file: str) -> bool:
        cached = self._module_cache.get(real_file)
        if cached is not None:
            return cached
        from .module_scope import is_ts_js_module_file

        result = is_ts_js_module_file(real_file)
        self._module_cache[real_file] = result
        return result

    def _transitive_importers(self, def_real: str) -> frozenset[str]:
        cached = self._reachable_cache.get(def_real)
        if cached is not None:
            return cached
        seen: set[str] = set()
        queue: deque[str] = deque(self.canon_importers.get(def_real, ()))
        while queue:
            curr = queue.popleft()
            if curr in seen:
                continue
            seen.add(curr)
            queue.extend(self.canon_importers.get(curr, ()))
        result = frozenset(seen)
        self._reachable_cache[def_real] = result
        return result

    def any_reaches(self, obs_files: set[str], def_real: str) -> bool:
        if not obs_files:
            return False
        if self.canon_importers is None:
            return True
        if "" in obs_files or def_real in obs_files:
            return True
        if not self._is_module(def_real):
            return True
        return bool(obs_files & self._transitive_importers(def_real))


def _build_cross_extends(
    extends_edges: list[tuple[str, str, tuple]], resolver: TsPrivateExportResolver
) -> dict[tuple[str, str], set[tuple[str, str]]]:
    cross: dict[tuple[str, str], set[tuple[str, str]]] = defaultdict(set)
    for obs_real, cls_name, base_ref in extends_edges:
        if base_ref[0] == "local":
            cross[(obs_real, cls_name)].add((obs_real, base_ref[1]))
            continue
        if base_ref[0] != "imp":
            continue
        targets, _mod, _opaque = resolver.resolve_class_export(
            obs_real, base_ref[1], base_ref[2]
        )
        if targets:
            cross[(obs_real, cls_name)].update(targets)
    return cross


def _expand_cross_targets(
    seeds: frozenset[tuple[str, str]],
    cross_extends: dict[tuple[str, str], set[tuple[str, str]]],
) -> set[tuple[str, str]]:
    if not cross_extends:
        return set(seeds)
    visited: set[tuple[str, str]] = set()
    stack = list(seeds)
    while stack:
        curr = stack.pop()
        if curr not in visited:
            visited.add(curr)
            stack.extend(cross_extends.get(curr, ()))
    return visited


def _resolve_imp_prop_entry(table, entry, resolver: TsPrivateExportResolver, cross_extends) -> None:
    obs_real, spec, imported, prop = entry
    classes, target_mod, opaque_mods = resolver.resolve_class_export(obs_real, spec, imported)
    if target_mod is None:
        if imported != "default":
            table.ext_owner_props[(imported, prop)].add(obs_real)
        else:
            table.module_owner_props[prop].add(obs_real)
        return
    for decl_real, cname in _expand_cross_targets(classes, cross_extends):
        table.resolved_owner_props.add((decl_real, cname, prop))
        if (span := parse_anon_class_span(cname)) is not None:
            table.local_owner_props[(decl_real, prop)].add((span[0], span[1], cname))
    table.module_owner_props[prop].update(opaque_mods)


def _resolve_imp_flag_entry(
    entry, resolver: TsPrivateExportResolver, cross_extends, targets
) -> None:
    resolved_set, ext_map, mod_set, local_map = targets
    obs_real, spec, imported = entry
    classes, target_mod, opaque_mods = resolver.resolve_class_export(obs_real, spec, imported)
    if target_mod is None:
        if imported != "default":
            ext_map[imported].add(obs_real)
        else:
            mod_set.add(obs_real)
        return
    expanded = _expand_cross_targets(classes, cross_extends)
    resolved_set.update(expanded)
    for decl_real, cname in expanded:
        if (span := parse_anon_class_span(cname)) is not None:
            local_map[decl_real].add((span[0], span[1], cname))
    mod_set.update(opaque_mods)


def resolve_imported_observations(table, resolver: TsPrivateExportResolver) -> None:
    """Resolve imported-class private-member observations into canonical targets."""
    if not (table.imp_owner_props or table.imp_reflected or table.imp_enumerated):
        return
    cross_extends = _build_cross_extends(table.extends_edges, resolver)
    for entry in table.imp_owner_props:
        _resolve_imp_prop_entry(table, entry, resolver, cross_extends)
    for entries, targets in (
        (
            table.imp_reflected,
            (table.resolved_reflected, table.ext_reflected, table.module_reflected, table.local_reflected),
        ),
        (
            table.imp_enumerated,
            (table.resolved_enumerated, table.ext_enumerated, table.module_enumerated, table.local_enumerated),
        ),
    ):
        for entry in entries:
            _resolve_imp_flag_entry(entry, resolver, cross_extends, targets)
