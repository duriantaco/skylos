"""Runtime reflection and property observations for TypeScript `private` members."""

from __future__ import annotations

import os
from collections import defaultdict, deque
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

_TS_JS_SUFFIXES = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
_PROPERTY_READ = "@ts-private-read:"
_OWNER_PROPERTY_READ = "@ts-private-owner-prop:"
_REFLECTED_CLASS = "@ts-private-reflect:"
_REFLECTED_FIELDS = "@ts-private-enumerate:"
_LOCAL_OWNER_PROPERTY_READ = "@ts-private-local-owner-prop:"
_LOCAL_REFLECTED_CLASS = "@ts-private-local-reflect:"
_LOCAL_REFLECTED_FIELDS = "@ts-private-local-enumerate:"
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
    cls_ref: ClassRef, *, local_prefix: str, ext_prefix: str, prop: str = ""
) -> str:
    if cls_ref[0] == "local":
        _, start, end, name = cls_ref
        if prop:
            return f"{local_prefix}{start}:{end}:{name}.{prop}"
        return f"{local_prefix}{start}:{end}:{name}"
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
        stack.extend(
            child for child in node.named_children if child.id != dead_id
        )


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


def _record_property_classes(
    observations: set[str],
    classes: frozenset[ClassRef],
    is_unknown: bool,
    prop_name: str,
) -> None:
    if is_unknown or not classes:
        observations.add(_PROPERTY_READ + prop_name)
        return
    for cls_ref in classes:
        observations.add(
            _encode_class_obs(
                cls_ref,
                local_prefix=_LOCAL_OWNER_PROPERTY_READ,
                ext_prefix=_OWNER_PROPERTY_READ,
                prop=prop_name,
            )
        )


def _mark_observed_receivers(
    receivers,
    owner: ClassRef | None,
    index: TsFileClassContext,
    observations: set[str],
    *,
    enumerable: bool,
) -> None:
    local_prefix = _LOCAL_REFLECTED_FIELDS if enumerable else _LOCAL_REFLECTED_CLASS
    ext_prefix = _REFLECTED_FIELDS if enumerable else _REFLECTED_CLASS
    for value in receivers:
        receiver = _unwrap_expr(value)
        if receiver is None or receiver.type in _DIRECT_VALUES:
            continue
        classes, is_unknown = index.resolve_expr(receiver, owner)
        if is_unknown or not classes:
            observations.add(ext_prefix + "*")
            continue
        for cls_ref in classes:
            observations.add(
                _encode_class_obs(
                    cls_ref, local_prefix=local_prefix, ext_prefix=ext_prefix
                )
            )


def _record_subscript_observation(
    node,
    owner: ClassRef | None,
    index: TsFileClassContext,
    observations: set[str],
) -> None:
    receiver = _unwrap_expr(node.child_by_field_name("object"))
    classes, is_unknown = index.resolve_expr(receiver, owner)
    key = _literal_key(node.child_by_field_name("index"), index.source)
    if key is None:
        if not is_unknown and classes:
            for cls_ref in classes:
                observations.add(
                    _encode_class_obs(
                        cls_ref,
                        local_prefix=_LOCAL_REFLECTED_CLASS,
                        ext_prefix=_REFLECTED_CLASS,
                    )
                )
        return
    if not _is_self_method_read(node, receiver, key, index.source):
        _record_property_classes(observations, classes, is_unknown, key)


def _record_member_observation(
    node,
    owner: ClassRef | None,
    index: TsFileClassContext,
    observations: set[str],
) -> None:
    receiver = _unwrap_expr(node.child_by_field_name("object"))
    if receiver is None:
        return
    classes, _is_unknown = index.resolve_expr(receiver, owner)
    if not classes:
        return
    if receiver.type == "this" and owner is not None:
        classes = classes - {owner}
        if not classes:
            return
    prop = node.child_by_field_name("property")
    if prop is not None and prop.type == "property_identifier":
        prop_name = _js_unescape(_text(prop, index.source))
        for cls_ref in classes:
            observations.add(
                _encode_class_obs(
                    cls_ref,
                    local_prefix=_LOCAL_OWNER_PROPERTY_READ,
                    ext_prefix=_OWNER_PROPERTY_READ,
                    prop=prop_name,
                )
            )


def _record_property_observation(
    node,
    owner: ClassRef | None,
    index: TsFileClassContext,
    observations: set[str],
) -> None:
    if _member_write_target(node):
        return
    if node.type == "subscript_expression":
        _record_subscript_observation(node, owner, index, observations)
    else:
        _record_member_observation(node, owner, index, observations)


def _record_reflection_observation(
    node,
    owner: ClassRef | None,
    index: TsFileClassContext,
    observations: set[str],
) -> None:
    if node.type == "spread_element":
        if node.parent is not None and node.parent.type == "object":
            _mark_observed_receivers(
                node.named_children, owner, index, observations, enumerable=True
            )
        return
    name, arguments = _reflection_receivers(node, index.source)
    if not name:
        return
    if name in _REFLECTIVE_KEYS and len(arguments) >= 2:
        key = _literal_key(arguments[1], index.source)
        if key is not None:
            classes, is_unknown = index.resolve_expr(arguments[0], owner)
            _record_property_classes(observations, classes, is_unknown, key)
            return
    if name == "JSON.stringify":
        observations.add(_PROPERTY_READ + "toJSON")
    receivers = arguments[1:] if name == "Object.assign" else arguments[:1]
    _mark_observed_receivers(
        receivers,
        owner,
        index,
        observations,
        enumerable=name in _ENUMERABLE_READS,
    )


def private_member_observations(root_node, source: bytes) -> set[str]:
    """Collect property evidence because TS `private` is accessible at runtime."""
    if root_node is None or not any(marker in source for marker in _FAST_MARKERS):
        return set()
    index = build_ts_file_class_context(root_node, source)
    observations: set[str] = set()
    for node in _iter_live_nodes(root_node, source):
        owner = index.node_owners.get(node.id)
        if node.type in {"member_expression", "subscript_expression"}:
            _record_property_observation(node, owner, index, observations)
        elif node.type in {"call_expression", "spread_element"}:
            _record_reflection_observation(node, owner, index, observations)
    return observations


def _parse_local_span(value: str) -> tuple[int, int, str] | None:
    parts = value.split(":", 2)
    if len(parts) != 3:
        return None
    try:
        return int(parts[0]), int(parts[1]), parts[2]
    except ValueError:
        return None


def _local_class_matches(
    decl_span: tuple[int, int] | None,
    owner: str,
    c_start: int,
    c_end: int,
    c_name: str,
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
    ext_reflected: dict[str, set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )
    ext_enumerated: dict[str, set[str]] = field(
        default_factory=lambda: defaultdict(set)
    )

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
        elif prefix.startswith("@ts-private-local-"):
            self._add_local(prefix, value, obs_real)
        else:
            self._add_external(prefix, value, obs_real)


class _ImportReachability:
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


def _matches_local_observation(
    definition, owner: str, def_real: str, table: _ObservationTable
) -> bool:
    decl_span = getattr(definition, "decl_span", None)
    buckets = [
        table.local_reflected.get(def_real, ()),
        table.local_owner_props.get((def_real, definition.simple_name), ()),
    ]
    if definition.type == "variable":
        buckets.append(table.local_enumerated.get(def_real, ()))
    return any(
        _local_class_matches(decl_span, owner, *entry)
        for bucket in buckets
        for entry in bucket
    )


def _matches_external_observation(
    definition,
    owner: str,
    def_real: str,
    table: _ObservationTable,
    reachability: _ImportReachability,
) -> bool:
    if not owner:
        return False
    obs_sets = [
        table.ext_reflected.get(owner, set()),
        table.ext_owner_props.get((owner, definition.simple_name), set()),
    ]
    if definition.type == "variable":
        obs_sets.append(table.ext_enumerated.get(owner, set()))
    return any(reachability.any_reaches(files, def_real) for files in obs_sets)


def _private_member_may_be_read(
    definition,
    def_real: str,
    table: _ObservationTable,
    reachability: _ImportReachability,
) -> bool:
    is_field = definition.type == "variable"
    if table.wildcard_reflected or (is_field and table.wildcard_enumerated):
        return True
    if definition.simple_name in table.wildcard_props:
        return True
    owner = definition.name.rpartition(".")[0].rsplit(".", 1)[-1]
    if _matches_local_observation(definition, owner, def_real, table):
        return True
    return _matches_external_observation(definition, owner, def_real, table, reachability)


def _partition_private_references(
    references, canon
) -> tuple[_ObservationTable, list]:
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
    definitions, references, *, complete_scope, importers_of=None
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

    table, ordinary = _partition_private_references(references, canon)
    reachability = _ImportReachability(importers_of)
    for definition in definitions:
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
