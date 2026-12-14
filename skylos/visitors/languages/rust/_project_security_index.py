"""Crate, module, free-function, and inherent `impl` indexing for Rust cross-file security."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field

from .danger import _INERT_ATTRIBUTES, _ScopeAttributes

_SINK_FILE_HINTS = (
    b"reqwest",
    b"sqlx",
    b"diesel",
    b"rusqlite",
    b"postgres",
    b"mysql",
    b"Command",
    b"fs::",
    b"File::",
    b"OpenOptions",
    b".unpack",
    b"Redirect",
    b"Html",
    b"HttpResponse",
)
_SQL_HINTS = (b"sqlx", b"diesel", b"rusqlite", b"postgres", b"mysql")
_SAME_CRATE_VIS = frozenset({b"pub", b"pub(crate)", b"pub(super)"})


@dataclass(frozen=True)
class ExportEntry:
    item: object
    node: object
    api_path: str
    display_name: str
    public: bool
    crate: object
    file: object
    owner_api: str | None = None


@dataclass
class ProjectIndex:
    project: object
    crate_ids: dict
    roots: dict
    fn_exports: dict
    type_methods: dict
    sink_hint_files: set
    reexport_aliases: dict
    reexport_names: set
    # Structs by path, and the other paths of re-exported ones.
    structs: dict = field(default_factory=dict)
    struct_items: dict = field(default_factory=dict)
    struct_names: set = field(default_factory=set)
    type_aliases: dict = field(default_factory=dict)


def _crate_prefix(crate, crate_ids: dict) -> str:
    cid = crate_ids.setdefault(crate, len(crate_ids))
    return f"@crate#{cid}"


def module_api(module, crate_ids: dict) -> str:
    return "::".join((_crate_prefix(module.crate, crate_ids), *module.path))


def _has_non_inert_attr(node, reader: _ScopeAttributes) -> bool:
    prev = node.prev_named_sibling
    while prev and prev.type in {"attribute_item", "line_comment", "block_comment"}:
        if prev.type == "attribute_item":
            attr = next(iter(prev.named_children), None)
            name = next(iter(attr.named_children), None) if attr is not None else None
            if reader.text(name) not in _INERT_ATTRIBUTES:
                return True
        prev = prev.prev_named_sibling
    return False


def _ordinary_items(root, source):
    reader = _ScopeAttributes(source)
    for node, conditional, _, _ in reader.scope_entries(root):
        if not conditional and not _has_non_inert_attr(node, reader):
            yield node


def _conditional_root(root) -> bool:
    for child in root.named_children:
        if child.type == "inner_attribute_item" and child.named_children:
            attr = child.named_children[0]
            if attr.named_children and attr.named_children[0].text in {b"cfg_attr", b"cfg"}:
                return True
    return False


def _visibility_bytes(node) -> bytes:
    vis = next((c for c in node.named_children if c.type == "visibility_modifier"), None)
    return b"".join(vis.text.split()) if vis is not None else b""


def _display_path(module, *tail: str) -> str:
    parts = (*module.path, *tail)
    if module.crate.kind == "lib" and module.crate.name and not module.path:
        parts = (module.crate.name, *tail)
    return "::".join(parts)


def _record_mod_decl(node, module, bases: dict, pending: list, idx: ProjectIndex) -> None:
    if node.child_by_field_name("body") is not None:
        return
    name_node = node.child_by_field_name("name")
    if name_node is None:
        return
    name = name_node.text.decode("utf-8", "replace")
    items = module.items.get(name, ())
    if len(items) != 1:
        return
    target = items[0].target
    possible = {module.directory / f"{name}.rs", module.directory / name / "mod.rs"}
    if target is not None and {p for p in possible if p in idx.project.files} == {target.file}:
        bases[name] = module_api(target, idx.crate_ids)
        pending.append(target)


def _record_exported_fn(node, module, idx: ProjectIndex) -> None:
    vis = _visibility_bytes(node)
    if vis not in _SAME_CRATE_VIS:
        return
    name_node = node.child_by_field_name("name")
    if name_node is None:
        return
    name = name_node.text.decode("utf-8", "replace")
    items = module.items.get(name, ())
    if len(items) != 1:
        return
    item = items[0]
    api = f"{module_api(module, idx.crate_ids)}::{name}"
    idx.fn_exports[item] = ExportEntry(
        item=item,
        node=node,
        api_path=api,
        display_name=_display_path(module, name),
        public=vis == b"pub",
        crate=module.crate,
        file=module.file,
    )


def _impl_type_segments(node) -> tuple[str, ...]:
    type_node = node.child_by_field_name("type")
    # Receiver facts do not distinguish generic instantiations.
    if type_node is None or type_node.type not in {"type_identifier", "scoped_type_identifier"}:
        return ()
    return tuple(
        p.strip() for p in type_node.text.decode("utf-8", "replace").split("::") if p.strip()
    )


def _resolve_impl_owner(node, module, idx: ProjectIndex):
    if node.child_by_field_name("trait") is not None:
        return None
    segs = _impl_type_segments(node)
    if not segs:
        return None
    resolved = idx.project.resolve(module, segs)
    if len(resolved) != 1 or resolved[0][0] != "item":
        return None
    owner_item = resolved[0][1]
    if owner_item.module.crate is module.crate and owner_item.kind in {"struct", "enum", "union"}:
        return owner_item
    return None


def _build_method_entry(child, owner_item, owner_api: str, module, idx: ProjectIndex) -> ExportEntry | None:
    vis = _visibility_bytes(child)
    if vis not in _SAME_CRATE_VIS:
        return None
    mname_node = child.child_by_field_name("name")
    if mname_node is None:
        return None
    mname = mname_node.text.decode("utf-8", "replace")
    mitems = idx.project.items_at(module.file, mname_node.start_point[0] + 1, mname)
    if len(mitems) != 1:
        return None
    return ExportEntry(
        item=mitems[0],
        node=child,
        api_path=f"{owner_api}::{mname}",
        display_name=_display_path(owner_item.module, owner_item.name, mname),
        public=(vis == b"pub" and owner_item.public),
        crate=module.crate,
        file=module.file,
        owner_api=owner_api,
    )


def _record_impl_methods(node, module, idx: ProjectIndex) -> None:
    body = node.child_by_field_name("body")
    owner_item = _resolve_impl_owner(node, module, idx) if body is not None else None
    if owner_item is None or body is None:
        return
    owner_api = f"{module_api(owner_item.module, idx.crate_ids)}::{owner_item.name}"
    for child in _ordinary_items(body, idx.project.source_bytes(module.file)):
        if child.type != "function_item":
            continue
        entry = _build_method_entry(child, owner_item, owner_api, module, idx)
        if entry is not None:
            idx.type_methods.setdefault(owner_item, []).append(entry)


def _record_struct(node, module, idx: ProjectIndex) -> None:
    name = node.child_by_field_name("name").text.decode("utf-8", "replace")
    items = module.items.get(name, ())
    if len(items) == 1:
        api = f"{module_api(module, idx.crate_ids)}::{name}"
        idx.structs[api] = (node, module)
        idx.struct_items[items[0]] = api
        idx.struct_names.add(name)


def _load_clean_module_root(project, module, selected, roots):
    if module is None or project.files[module.file] not in selected or module in roots:
        return None
    root = project.source_tree(module.file)
    if (
        root is None
        or root.has_error
        or module.opaque
        or _conditional_root(root)
        or len(project.modules_by_file[module.file]) != 1
    ):
        return None
    return root


def _base_scope_for_module(project, module, crate_ids: dict) -> dict[str, str]:
    bases: dict[str, str] = {}
    for lib_name, lib_root in getattr(project, "_lib_roots", {}).items():
        if lib_root is not None and lib_root.crate is not module.crate:
            bases[lib_name] = _crate_prefix(lib_root.crate, crate_ids)
    bases["crate"] = _crate_prefix(module.crate, crate_ids)
    bases["self"] = module_api(module, crate_ids)
    if module.parent:
        bases["super"] = module_api(module.parent, crate_ids)
    return bases


def _index_module_items(root, module, bases: dict, pending: list, idx: ProjectIndex) -> None:
    for node in _ordinary_items(root, idx.project.source_bytes(module.file)):
        if node.type == "mod_item":
            _record_mod_decl(node, module, bases, pending, idx)
        elif node.type == "function_item":
            _record_exported_fn(node, module, idx)
        elif node.type == "impl_item":
            _record_impl_methods(node, module, idx)


def _index_structs(root, module, idx: ProjectIndex) -> None:
    reader = _ScopeAttributes(idx.project.source_bytes(module.file))
    for node, conditional, _, _ in reader.scope_entries(root):
        if node.type == "struct_item" and not conditional:
            _record_struct(node, module, idx)


def _record_reexport_target(idx: ProjectIndex, module, alias: str, item) -> None:
    alias_api = f"{module_api(module, idx.crate_ids)}::{alias}"
    if item in idx.fn_exports:
        idx.reexport_aliases.setdefault(item, set()).add(alias_api)
    for entry in idx.type_methods.get(item, ()):
        idx.reexport_aliases.setdefault(entry.item, set()).add(
            f"{alias_api}::{entry.item.name}"
        )
    if item in idx.struct_items:
        idx.type_aliases[alias_api] = idx.struct_items[item]
        idx.struct_names.add(alias)
    if item in idx.fn_exports or item in idx.type_methods:
        idx.reexport_names.add(alias)


def _public_uses(idx: ProjectIndex):
    for item in idx.project.uses:
        if item.public and not item.cfg and item.module in idx.roots:
            resolved = idx.project.resolve_use(item)
            if len(resolved) == 1 and len(resolved[0]) == 2:
                yield item, resolved[0]


def _public_use_edges(idx: ProjectIndex, exports: set, pending: deque) -> dict:
    glob_importers = defaultdict(set)
    for use_item, (kind, target) in _public_uses(idx):
        if use_item.kind == "glob" and kind == "module" and target in idx.roots:
            glob_importers[target].add(use_item.module)
        elif use_item.kind == "use" and kind == "item" and target in exports:
            pending.append((use_item.module, use_item.name, target))
    return glob_importers


def _proven_public_binding(project, module, name, item) -> bool:
    direct = module.items.get(name, ())
    if direct and (len(direct) != 1 or not direct[0].public or direct[0].cfg):
        return False
    return project.resolve(module, ("self", name)) == [("item", item)]


def _index_reexports(idx: ProjectIndex) -> None:
    named = idx.fn_exports.keys() | idx.type_methods.keys() | idx.struct_items.keys()
    exports = {item for item in named if item.public}
    pending = deque()
    glob_importers = _public_use_edges(idx, exports, pending)
    pending.extend(
        (item.module, item.name, item) for item in exports if item.module in glob_importers
    )
    seen = set()
    while pending:
        binding = pending.popleft()
        if binding in seen:
            continue
        seen.add(binding)
        module, name, item = binding
        if not _proven_public_binding(idx.project, module, name, item):
            continue
        if (module, name) != (item.module, item.name):
            _record_reexport_target(idx, module, name, item)
        pending.extend((consumer, name, item) for consumer in glob_importers[module])


def index_project(project, selected) -> ProjectIndex:
    idx = ProjectIndex(project, {}, {}, {}, {}, set(), {}, set())
    pending = [crate.root for crate in project.crates if crate.kind in {"lib", "bin"}]
    while pending:
        module = pending.pop()
        root = _load_clean_module_root(project, module, selected, idx.roots)
        if root is None:
            continue
        bases = _base_scope_for_module(project, module, idx.crate_ids)
        idx.roots[module] = bases
        if any(hint in root.text for hint in _SINK_FILE_HINTS):
            idx.sink_hint_files.add(module.file)
        _index_module_items(root, module, bases, pending, idx)
        _index_structs(root, module, idx)
    _index_reexports(idx)
    return idx


def _iter_caller_refs(project):
    for item in project.uses:
        if item.kind == "use" and not item.cfg:
            yield item.module, item.path, None
    for ref in project.path_refs:
        yield ref.module, ref.segments, ref.local


def _accessible_entries(caller, target, idx: ProjectIndex) -> list[ExportEntry]:
    same_crate = caller.crate is target.module.crate
    if target in idx.fn_exports:
        entry = idx.fn_exports[target]
        if caller.file != entry.file and (same_crate or entry.public):
            return [entry]
    if target in idx.type_methods:
        return [
            entry
            for entry in idx.type_methods[target]
            if caller.file != entry.file and (same_crate or entry.public)
        ]
    return []


def resolve_caller_targets(idx: ProjectIndex) -> dict[object, set[ExportEntry]]:
    names = (
        {item.name for item in idx.fn_exports}
        | {item.name for item in idx.type_methods}
        | idx.reexport_names
    )
    targets: dict[object, set[ExportEntry]] = defaultdict(set)
    for caller, segments, local in _iter_caller_refs(idx.project):
        if caller not in idx.roots or not segments or segments[-1] not in names:
            continue
        resolved = idx.project.resolve(caller, segments, local=local)
        if len(resolved) != 1 or resolved[0][0] != "item":
            continue
        for entry in _accessible_entries(caller, resolved[0][1], idx):
            targets[caller].add(entry)
    return targets


def struct_users(idx: ProjectIndex) -> set:
    """Modules that build SQL text and use a struct of another file."""
    callers = {
        module
        for module in idx.roots
        if _builds_sql(idx.project.source_bytes(module.file))
    }
    users = set()
    for caller, segments, local in _iter_caller_refs(idx.project):
        named = segments and segments[-1] in idx.struct_names
        if named and caller in callers - users:
            resolved = idx.project.resolve(caller, segments, local=local)
            if any(_foreign_struct(found, caller, idx) for found in resolved):
                users.add(caller)
    return users


def _foreign_struct(found, caller, idx: ProjectIndex) -> bool:
    return (
        found[0] == "item"
        and found[1] in idx.struct_items
        and found[1].file != caller.file
    )


def _builds_sql(source) -> bool:
    return b"format!" in source and any(hint in source for hint in _SQL_HINTS)
