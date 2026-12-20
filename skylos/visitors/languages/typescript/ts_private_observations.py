"""Runtime reflection and property observations for TypeScript `private` members."""

from __future__ import annotations

import os
from collections import defaultdict
from dataclasses import dataclass, field

from skylos.core.js_ast import call_arguments

from ._pattern_imports import node_text as _text
from .build_configs import _js_unescape
from .core import _member_write_target, dead_branch_node
from .ts_private_context import (
    _CLASS_NODES,
    ClassRef,
    TsFileClassContext,
    _literal_key,
    _unwrap_expr,
    build_ts_file_class_context,
)
from .ts_private_exports import (
    ImportReachability,
    TsPrivateExportResolver,
    decode_extends_obs,
    decode_imp_obs,
    encode_extends_obs,
    encode_imp_obs,
    resolve_imported_observations,
)

_TS_JS_SUFFIXES = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
_PROPERTY_READ = "@ts-private-read:"
_OWNER_PROPERTY_READ = "@ts-private-owner-prop:"
_REFLECTED_CLASS = "@ts-private-reflect:"
_REFLECTED_FIELDS = "@ts-private-enumerate:"
_LOCAL_OWNER_PROPERTY_READ = "@ts-private-local-owner-prop:"
_LOCAL_REFLECTED_CLASS = "@ts-private-local-reflect:"
_LOCAL_REFLECTED_FIELDS = "@ts-private-local-enumerate:"
_IMP_OWNER_PROPERTY_READ = "@ts-private-imp-owner-prop:"
_IMP_REFLECTED_CLASS = "@ts-private-imp-reflect:"
_IMP_REFLECTED_FIELDS = "@ts-private-imp-enumerate:"
_EXTENDS_EDGE = "@ts-private-extends:"
_ENUMERABLE_READS = frozenset(
    {"JSON.stringify", "Object.assign", "Object.entries", "Object.keys", "Object.values"}
)
_REFLECTIVE_COLLECTIONS = frozenset(
    {
        "Object.getOwnPropertyDescriptors",
        "Object.getOwnPropertyNames",
        "Reflect.ownKeys",
    }
)
_REFLECTIVE_KEYS = frozenset(
    {"Object.getOwnPropertyDescriptor", "Object.hasOwn", "Reflect.get", "Reflect.has"}
)
_DIRECT_VALUES = frozenset(
    {"array", "false", "null", "number", "object", "string", "true", "undefined"}
)
_REFLECTIVE_CALLS = _ENUMERABLE_READS | _REFLECTIVE_COLLECTIONS | _REFLECTIVE_KEYS
_METHOD_BOUNDARIES = _CLASS_NODES | {
    "function_declaration",
    "generator_function_declaration",
    "function_expression",
    "generator_function",
}
_FAST_MARKERS = (b"[", b"new", b"Object", b"Reflect", b"JSON", b"...", b"extends")


def _encode_class_obs(
    cls_ref: ClassRef,
    *,
    local_prefix: str,
    imp_prefix: str,
    ext_prefix: str,
    prop: str = "",
) -> str:
    if cls_ref[0] == "local":
        _, start, end, name = cls_ref
        base = f"{local_prefix}{start}:{end}:{name}"
        return f"{base}.{prop}" if prop else base
    if cls_ref[0] == "imp":
        return encode_imp_obs(imp_prefix, cls_ref[1], cls_ref[2], prop)
    _, name = cls_ref
    return f"{ext_prefix}{name}.{prop}" if prop else f"{ext_prefix}{name}"


def _iter_live_nodes(root, source: bytes):
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "ambient_declaration":
            continue
        yield node
        dead = dead_branch_node(node, source)
        dead_id = dead.id if dead is not None else None
        stack.extend(child for child in node.named_children if child.id != dead_id)


def _is_self_method_read(node, receiver, prop_name: str, source: bytes) -> bool:
    if receiver is None or receiver.type != "this":
        return False
    current = node.parent
    while current is not None:
        if current.type == "method_definition":
            name_node = current.child_by_field_name("name")
            return (
                name_node is not None
                and _js_unescape(_text(name_node, source)) == prop_name
            )
        if current.type in _METHOD_BOUNDARIES:
            return False
        current = current.parent
    return False


def _reflection_receivers(call, source: bytes):
    callee = call.child_by_field_name("function")
    if callee is None or callee.type != "member_expression":
        return "", ()
    base = callee.child_by_field_name("object")
    prop = callee.child_by_field_name("property")
    if base is None or prop is None:
        return "", ()
    name = f"{_text(base, source)}.{_text(prop, source)}"
    if name not in _REFLECTIVE_CALLS:
        return "", ()
    return name, call_arguments(call.child_by_field_name("arguments"))


@dataclass
class _DirectCollector:
    wildcard_obs: set[str] = field(default_factory=set)
    owner_props: dict[str, set[ClassRef]] = field(default_factory=lambda: defaultdict(set))
    reflected: set[ClassRef] = field(default_factory=set)
    enumerated: set[ClassRef] = field(default_factory=set)

    def add_property_classes(
        self, classes: frozenset[ClassRef], is_unknown: bool, prop_name: str
    ) -> None:
        if is_unknown or not classes:
            self.wildcard_obs.add(_PROPERTY_READ + prop_name)
        else:
            self.owner_props[prop_name].update(classes)

    def mark_receivers(
        self, receivers, owner: ClassRef | None, index: TsFileClassContext, *, enumerable: bool
    ) -> None:
        ext_prefix = _REFLECTED_FIELDS if enumerable else _REFLECTED_CLASS
        bucket = self.enumerated if enumerable else self.reflected
        for value in receivers:
            receiver = _unwrap_expr(value)
            if receiver is None or receiver.type in _DIRECT_VALUES:
                continue
            classes, is_unknown = index.resolve_expr(receiver, owner)
            if is_unknown or not classes:
                self.wildcard_obs.add(ext_prefix + "*")
            else:
                bucket.update(classes)

    def _record_subscript(self, node, receiver, owner: ClassRef | None, index: TsFileClassContext) -> None:
        classes, is_unknown = index.resolve_expr(receiver, owner)
        key = _literal_key(node.child_by_field_name("index"), index.source)
        if key is None:
            if not is_unknown and classes:
                self.reflected.update(classes)
        elif not _is_self_method_read(node, receiver, key, index.source):
            self.add_property_classes(classes, is_unknown, key)

    def _record_member(self, node, receiver, owner: ClassRef | None, index: TsFileClassContext) -> None:
        if receiver is None:
            return
        classes = (
            index.class_bases.get(owner, frozenset())
            if receiver.type == "this" and owner is not None
            else index.resolve_expr(receiver, owner)[0]
        )
        prop = node.child_by_field_name("property")
        if classes and prop is not None and prop.type == "property_identifier":
            self.owner_props[_js_unescape(_text(prop, index.source))].update(classes)

    def record_property(self, node, owner: ClassRef | None, index: TsFileClassContext) -> None:
        if _member_write_target(node):
            return
        receiver = _unwrap_expr(node.child_by_field_name("object"))
        if node.type == "subscript_expression":
            self._record_subscript(node, receiver, owner, index)
        else:
            self._record_member(node, receiver, owner, index)

    def record_reflection(self, node, owner: ClassRef | None, index: TsFileClassContext) -> None:
        if node.type == "spread_element":
            if node.parent is not None and node.parent.type == "object":
                self.mark_receivers(node.named_children, owner, index, enumerable=True)
            return
        name, arguments = _reflection_receivers(node, index.source)
        if not name:
            return
        if name in _REFLECTIVE_KEYS and len(arguments) >= 2:
            key = _literal_key(arguments[1], index.source)
            if key is not None:
                classes, is_unknown = index.resolve_expr(arguments[0], owner)
                self.add_property_classes(classes, is_unknown, key)
                return
        if name == "JSON.stringify":
            self.wildcard_obs.add(_PROPERTY_READ + "toJSON")
        receivers = arguments[1:] if name == "Object.assign" else arguments[:1]
        self.mark_receivers(receivers, owner, index, enumerable=name in _ENUMERABLE_READS)


def _reverse_reach(
    class_bases: dict[ClassRef, frozenset[ClassRef]], targets: set[ClassRef]
) -> set[ClassRef]:
    if not targets:
        return set()
    rev: dict[ClassRef, list[ClassRef]] = defaultdict(list)
    for child, bases in class_bases.items():
        for base in bases:
            rev[base].append(child)
    seen = set(targets)
    stack = list(targets)
    while stack:
        curr = stack.pop()
        for child in rev.get(curr, ()):
            if child not in seen:
                seen.add(child)
                stack.append(child)
    return seen


def _ref_allowed(ref: ClassRef, allowed_local: set[ClassRef]) -> bool:
    return ref[0] != "local" or ref in allowed_local


def _expand_observed_classes(
    seeds: set[ClassRef], allowed_local: set[ClassRef], index: TsFileClassContext
) -> set[ClassRef]:
    stack = [ref for ref in seeds if _ref_allowed(ref, allowed_local)]
    visited: set[ClassRef] = set()
    emitted: set[ClassRef] = set()
    while stack:
        curr = stack.pop()
        if curr in visited:
            continue
        visited.add(curr)
        if curr[0] != "local" or curr in index.private_local_classes:
            emitted.add(curr)
        stack.extend(
            base
            for base in index.class_bases.get(curr, ())
            if base not in visited and _ref_allowed(base, allowed_local)
        )
    return emitted


def _emit_cross_file_extends(
    index: TsFileClassContext, ext_reach: set[ClassRef], observations: set[str]
) -> None:
    for cls_ref in ext_reach:
        if cls_ref[0] != "local" or not cls_ref[3]:
            continue
        for base in index.class_bases.get(cls_ref, ()):
            if base[0] != "local" or (base in ext_reach and base[3]):
                observations.add(encode_extends_obs(_EXTENDS_EDGE, cls_ref[3], base))


def _finalize_observations(
    index: TsFileClassContext, collector: _DirectCollector
) -> set[str]:
    observations = set(collector.wildcard_obs)
    ext_bases = {
        base
        for bases in index.class_bases.values()
        for base in bases
        if base[0] != "local"
    }
    ext_reach = _reverse_reach(index.class_bases, ext_bases)
    _emit_cross_file_extends(index, ext_reach, observations)
    any_reach = ext_reach | _reverse_reach(index.class_bases, set(index.private_local_classes))
    for seeds, l_pref, i_pref, e_pref in (
        (collector.reflected, _LOCAL_REFLECTED_CLASS, _IMP_REFLECTED_CLASS, _REFLECTED_CLASS),
        (collector.enumerated, _LOCAL_REFLECTED_FIELDS, _IMP_REFLECTED_FIELDS, _REFLECTED_FIELDS),
    ):
        for cls_ref in _expand_observed_classes(seeds, any_reach, index):
            observations.add(
                _encode_class_obs(cls_ref, local_prefix=l_pref, imp_prefix=i_pref, ext_prefix=e_pref)
            )
    for prop, seeds in collector.owner_props.items():
        allowed = any_reach if prop in index.local_private_member_names else ext_reach
        for cls_ref in _expand_observed_classes(seeds, allowed, index):
            observations.add(
                _encode_class_obs(
                    cls_ref,
                    local_prefix=_LOCAL_OWNER_PROPERTY_READ,
                    imp_prefix=_IMP_OWNER_PROPERTY_READ,
                    ext_prefix=_OWNER_PROPERTY_READ,
                    prop=prop,
                )
            )
    return observations


def private_member_observations(root_node, source: bytes) -> set[str]:
    """Collect property evidence because TS `private` is accessible at runtime."""
    if root_node is None or not any(marker in source for marker in _FAST_MARKERS):
        return set()
    index = build_ts_file_class_context(root_node, source)
    collector = _DirectCollector()
    for node in _iter_live_nodes(root_node, source):
        owner = index.node_owners.get(node.id)
        if node.type in {"member_expression", "subscript_expression"}:
            collector.record_property(node, owner, index)
        elif node.type in {"call_expression", "spread_element"}:
            collector.record_reflection(node, owner, index)
    return _finalize_observations(index, collector)


def _parse_local_span(value: str) -> tuple[int, int, str] | None:
    parts = value.split(":", 2)
    if len(parts) != 3:
        return None
    try:
        return int(parts[0]), int(parts[1]), parts[2]
    except ValueError:
        return None


def _local_class_matches(
    decl_span: tuple[int, int] | None, owner: str, c_start: int, c_end: int, c_name: str
) -> bool:
    if owner and c_name and owner != c_name:
        return False
    if decl_span is not None:
        return c_start <= decl_span[0] and decl_span[1] <= c_end
    return bool(owner and owner == c_name)


@dataclass
class _ObservationTable:
    wildcard_props: set[str] = field(default_factory=set)
    wildcard_reflected: bool = False
    wildcard_enumerated: bool = False
    local_owner_props: dict[tuple[str, str], set[tuple[int, int, str]]] = field(
        default_factory=lambda: defaultdict(set)
    )
    local_reflected: dict[str, set[tuple[int, int, str]]] = field(
        default_factory=lambda: defaultdict(set)
    )
    local_enumerated: dict[str, set[tuple[int, int, str]]] = field(
        default_factory=lambda: defaultdict(set)
    )
    ext_owner_props: dict[tuple[str, str], set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )
    ext_reflected: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    ext_enumerated: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    imp_owner_props: list[tuple[str, str, str, str]] = field(default_factory=list)
    imp_reflected: list[tuple[str, str, str]] = field(default_factory=list)
    imp_enumerated: list[tuple[str, str, str]] = field(default_factory=list)
    extends_edges: list[tuple[str, str, tuple]] = field(default_factory=list)
    resolved_owner_props: set[tuple[str, str, str]] = field(default_factory=set)
    resolved_reflected: set[tuple[str, str]] = field(default_factory=set)
    resolved_enumerated: set[tuple[str, str]] = field(default_factory=set)
    module_owner_props: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    module_reflected: set[str] = field(default_factory=set)
    module_enumerated: set[str] = field(default_factory=set)

    def _add_local(self, prefix: str, value: str, obs_real: str) -> None:
        parsed = _parse_local_span(value)
        if parsed is None:
            return
        if prefix == _LOCAL_OWNER_PROPERTY_READ:
            c_start, c_end, rest = parsed
            c_name, sep, prop = rest.partition(".")
            if sep and prop:
                self.local_owner_props[(obs_real, prop)].add((c_start, c_end, c_name))
        elif prefix == _LOCAL_REFLECTED_CLASS:
            self.local_reflected[obs_real].add(parsed)
        elif prefix == _LOCAL_REFLECTED_FIELDS:
            self.local_enumerated[obs_real].add(parsed)

    def _add_imported(self, prefix: str, value: str, obs_real: str) -> None:
        has_prop = prefix == _IMP_OWNER_PROPERTY_READ
        decoded = decode_imp_obs(value, has_prop=has_prop)
        if decoded is None:
            return
        spec, imported, prop = decoded
        if has_prop:
            self.imp_owner_props.append((obs_real, spec, imported, prop))
        elif prefix == _IMP_REFLECTED_CLASS:
            self.imp_reflected.append((obs_real, spec, imported))
        elif prefix == _IMP_REFLECTED_FIELDS:
            self.imp_enumerated.append((obs_real, spec, imported))

    @staticmethod
    def _record_external_flag(target: dict[str, set[str]], value: str, obs_real: str) -> bool:
        if value == "*":
            return True
        if value:
            target[value].add(obs_real)
        return False

    def _add_external(self, prefix: str, value: str, obs_real: str) -> None:
        if prefix == _OWNER_PROPERTY_READ:
            c_name, sep, prop = value.partition(".")
            if sep and c_name and prop:
                self.ext_owner_props[(c_name, prop)].add(obs_real)
        elif prefix == _REFLECTED_CLASS:
            if self._record_external_flag(self.ext_reflected, value, obs_real):
                self.wildcard_reflected = True
        elif prefix == _REFLECTED_FIELDS:
            if self._record_external_flag(self.ext_enumerated, value, obs_real):
                self.wildcard_enumerated = True

    def add(self, prefix: str, value: str, obs_real: str) -> None:
        if prefix == _PROPERTY_READ:
            self.wildcard_props.add(value)
        elif prefix == _EXTENDS_EDGE:
            if (parsed := decode_extends_obs(value)) is not None:
                self.extends_edges.append((obs_real, parsed[0], parsed[1]))
        elif prefix.startswith("@ts-private-local-"):
            self._add_local(prefix, value, obs_real)
        elif prefix.startswith("@ts-private-imp-"):
            self._add_imported(prefix, value, obs_real)
        else:
            self._add_external(prefix, value, obs_real)

    def matches_resolved(self, def_real: str, owner: str, prop: str, is_field: bool) -> bool:
        return (
            (def_real, owner) in self.resolved_reflected
            or (def_real, owner, prop) in self.resolved_owner_props
            or (is_field and (def_real, owner) in self.resolved_enumerated)
        )

    def matches_local(self, definition, owner: str, def_real: str) -> bool:
        decl_span = getattr(definition, "decl_span", None)
        buckets = [
            self.local_reflected.get(def_real, ()),
            self.local_owner_props.get((def_real, definition.simple_name), ()),
        ]
        if definition.type == "variable":
            buckets.append(self.local_enumerated.get(def_real, ()))
        return any(
            _local_class_matches(decl_span, owner, *entry)
            for bucket in buckets
            for entry in bucket
        )

    def matches_external(
        self, definition, owner: str, def_real: str, reachability: ImportReachability
    ) -> bool:
        is_field = definition.type == "variable"
        prop = definition.simple_name
        if self.matches_resolved(def_real, owner, prop, is_field):
            return True
        mod_sets = [self.module_reflected, self.module_owner_props.get(prop, set())]
        if is_field:
            mod_sets.append(self.module_enumerated)
        if any(reachability.any_reaches(files, def_real) for files in mod_sets):
            return True
        if not owner:
            return False
        obs_sets = [self.ext_reflected.get(owner, set()), self.ext_owner_props.get((owner, prop), set())]
        if is_field:
            obs_sets.append(self.ext_enumerated.get(owner, set()))
        return any(reachability.any_reaches(files, def_real) for files in obs_sets)


def _private_member_may_be_read(
    definition, def_real: str, table: _ObservationTable, reachability: ImportReachability
) -> bool:
    is_field = definition.type == "variable"
    if table.wildcard_reflected or (is_field and table.wildcard_enumerated):
        return True
    if definition.simple_name in table.wildcard_props:
        return True
    owner = definition.name.rpartition(".")[0].rsplit(".", 1)[-1]
    return table.matches_local(definition, owner, def_real) or table.matches_external(
        definition, owner, def_real, reachability
    )


def _partition_private_references(references, canon) -> tuple[_ObservationTable, list]:
    table = _ObservationTable()
    ordinary = []
    for name, filename in references:
        if name.startswith("@ts-private-"):
            kind, sep, value = name.partition(":")
            table.add(kind + sep, value, canon(filename))
        else:
            ordinary.append((name, filename))
    return table, ordinary


def apply_private_member_observations(
    definitions,
    references,
    *,
    complete_scope,
    importers_of=None,
    ts_raw_imports=None,
    ts_resolver=None,
):
    """Credit soft-private candidates before resolving ordinary references."""
    realpath_cache: dict[str, str] = {}

    def canon(path) -> str:
        raw = str(path or "")
        if not raw:
            return ""
        if (cached := realpath_cache.get(raw)) is None:
            cached = realpath_cache[raw] = os.path.realpath(raw)
        return cached

    def_list = list(definitions)
    table, ordinary = _partition_private_references(references, canon)
    if table.imp_owner_props or table.imp_reflected or table.imp_enumerated:
        resolver = TsPrivateExportResolver(def_list, canon, ts_raw_imports, ts_resolver)
        resolve_imported_observations(table, resolver)
    reachability = ImportReachability(importers_of)
    for definition in def_list:
        if not getattr(definition, "is_private_member", False):
            continue
        if not str(definition.filename).lower().endswith(_TS_JS_SUFFIXES):
            continue
        def_real = canon(definition.filename)
        if not complete_scope or _private_member_may_be_read(
            definition, def_real, table, reachability
        ):
            definition.references = max(definition.references, 1)
    return ordinary
