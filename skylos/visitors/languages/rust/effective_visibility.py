"""Conservative external visibility of Rust items in Cargo modules."""

from __future__ import annotations

import re
from itertools import chain

from skylos.constants import DEFAULT_EXCLUDE_FOLDERS

from ._visibility_items import VisibilityCache, is_visibility_candidate, should_narrow_definition
from .program_visibility import is_program_private, program_packages
from .project_model import walk_crate_modules
from .test_regions import _attribute_marks_test

_INERT_ATTRS = frozenset(
    {
        b"allow",
        b"expect",
        b"warn",
        b"deny",
        b"forbid",
        b"inline",
        b"cold",
        b"must_use",
        b"deprecated",
    }
)
_INCLUDE_MACROS = frozenset({b"include", b"include_str", b"include_bytes"})
_ATTR_ITEM = "attribute_item"
_MOD_ITEM = "mod_item"
_USE_DECL = "use_declaration"
_MACRO_INVOC = "macro_invocation"
_ATTR_NODES = frozenset({"inner_attribute_item", _ATTR_ITEM})
_VIS_CONTAINERS = frozenset({"source_file", "declaration_list"})
_BUILTIN_DERIVES = frozenset(
    {b"Clone", b"Copy", b"Debug", b"Default", b"Eq", b"Hash", b"Ord", b"PartialEq", b"PartialOrd"}
)
_DERIVE_RE = re.compile(rb"#\[\s*derive\s*\(([^()]*)\)\s*\]")
_USE_IDENT_RE = re.compile(rb"\b[A-Za-z_][A-Za-z_0-9]*\b|\*")
_PUBLIC_SURFACE_KINDS = frozenset(
    {"fn", "struct", "enum", "union", "trait", "type", "const", "static"}
)


def _attribute_name(node):
    for attribute in node.named_children:
        if attribute.type == "attribute" and attribute.named_children:
            return attribute.named_children[0].text
    return b""


def _literal_module_path(node):
    following = node.next_named_sibling
    while following is not None and following.type.endswith("comment"):
        following = following.next_named_sibling
    return (
        node.type == _ATTR_ITEM
        and node.parent.type == "source_file"
        and following is not None
        and following.type == _MOD_ITEM
        and following.child_by_field_name("body") is None
        and re.fullmatch(rb'#\[\s*path\s*=\s*"[^"\\]+"\s*\]', node.text) is not None
    )


def _is_inert_attribute(node) -> bool:
    attribute = next((n for n in node.named_children if n.type == "attribute"), None)
    if attribute is None or not attribute.named_children:
        return False
    name = attribute.named_children[0].text
    value = attribute.child_by_field_name("value")
    if name == b"doc" and value is not None and value.type in {"string_literal", "raw_string_literal"}:
        return True
    if name == b"path" and _literal_module_path(node):
        return True
    return name in _INERT_ATTRS


def _closed_source(root, _source=None):
    if root.has_error:
        return False
    pending = [root]
    while pending:
        node = pending.pop()
        kind = node.type
        if kind in {_MACRO_INVOC, "macro_definition"}:
            return False
        if kind in _ATTR_NODES and not _is_inert_attribute(node):
            return False
        if kind == _MOD_ITEM and node.parent.type not in _VIS_CONTAINERS:
            return False
        pending.extend(node.named_children)
    return True


def _is_include_macro(node) -> bool:
    if node.type != _MACRO_INVOC:
        return False
    macro = node.child_by_field_name("macro")
    return macro is not None and macro.text.rsplit(b"::", 1)[-1] in _INCLUDE_MACROS


def _is_item_level_macro(node) -> bool:
    if node.type != _MACRO_INVOC:
        return False
    parent = node.parent
    if parent is None:
        return False
    if parent.type in _VIS_CONTAINERS:
        return True
    return (
        parent.type == "expression_statement"
        and parent.parent is not None
        and parent.parent.type in _VIS_CONTAINERS
    )


def _attached_attributes(node):
    prev = node.prev_named_sibling
    while prev is not None and prev.type in {_ATTR_ITEM, "line_comment", "block_comment"}:
        if prev.type == _ATTR_ITEM:
            yield prev
        prev = prev.prev_named_sibling


def _is_test_only_item(node, source: bytes) -> bool:
    return any(
        _attribute_name(attr) == b"cfg" and _attribute_marks_test(attr, source)
        for attr in _attached_attributes(node)
    )


def _test_item_attribute(node, source: bytes) -> bool:
    if node.type != _ATTR_ITEM:
        return False
    owner = node.next_named_sibling
    while owner is not None and (
        owner.type == _ATTR_ITEM or owner.type.endswith("comment")
    ):
        owner = owner.next_named_sibling
    return owner is not None and _is_test_only_item(owner, source)


def _visibility_attribute_safe(node, source: bytes, derives: set[bytes]) -> bool:
    if _is_inert_attribute(node) or _test_item_attribute(node, source):
        return True
    name = _attribute_name(node)
    if name in {b"cfg", b"repr"}:
        return True
    match = _DERIVE_RE.fullmatch(node.text) if name == b"derive" else None
    if not match:
        return False
    active = {part.strip() for part in match.group(1).split(b",") if part.strip()}
    if not active or not active <= _BUILTIN_DERIVES:
        return False
    derives.update(active)
    return True


def _visibility_node_safe(node) -> bool:
    if _is_include_macro(node) or _is_item_level_macro(node):
        return False
    kind = node.type
    if kind == _MOD_ITEM and node.parent.type not in _VIS_CONTAINERS:
        return False
    if kind in {_MOD_ITEM, _USE_DECL} and node.parent.type in _VIS_CONTAINERS:
        return all(_is_inert_attribute(attr) for attr in _attached_attributes(node))
    return True


def _closed_visibility_source(root, source: bytes) -> bool:
    """Whether module-level exports and `mod` declarations in `root` are fully observable."""
    if root.has_error:
        return False
    pending = [root]
    derives: set[bytes] = set()
    imported: set[bytes] = set()
    while pending:
        node = pending.pop()
        kind = node.type
        if kind in _ATTR_NODES:
            if not _visibility_attribute_safe(node, source, derives):
                return False
            continue
        if kind in {_MOD_ITEM, "function_item", _USE_DECL} and _is_test_only_item(node, source):
            continue
        if not _visibility_node_safe(node):
            return False
        if kind == _USE_DECL:
            imported.update(_USE_IDENT_RE.findall(node.text))
        pending.extend(node.named_children)
    if b"*" in imported:
        imported.update(_BUILTIN_DERIVES)
    return derives.isdisjoint(imported)


def _walk_crate_tree(project, crate, source_check) -> bool:
    if not project.complete or crate.package is None:
        return False
    checked_files: set = set()
    for module in walk_crate_modules(crate):
        if module is None or (source_check is _closed_visibility_source and module.opaque):
            return False
        if module.file in checked_files:
            continue
        checked_files.add(module.file)
        parsed = project.source_tree(module.file)
        if parsed is None or not source_check(parsed, project.source_bytes(module.file)):
            return False
    return True


def complete_module_tree(project, crate):
    """Whether this Cargo target's declared modules and source are all known."""
    return _walk_crate_tree(project, crate, _closed_source)


def complete_target_set(project):
    """Cache whether all known Cargo targets have fully observed source."""
    if project.complete_target_set is None:
        project.complete_target_set = (
            project.complete
            and project.all_targets_scanned
            and bool(project.crates)
            and all(complete_module_tree(project, crate) for crate in project.crates)
        )
    return project.complete_target_set


def complete_visibility_tree(project) -> bool:
    """Whether all known Cargo targets have fully observable module export trees."""
    return (
        project.complete
        and project.all_targets_scanned
        and bool(project.crates)
        and all(_walk_crate_tree(project, crate, _closed_visibility_source) for crate in project.crates)
    )


def _expand_public_use(project, crate, item, pending: list, visible: set) -> bool:
    for target in project.resolve_use(item):
        if target[0] == "module" and target[1].crate is crate:
            pending.append(target[1])
        elif target[0] in {"item", "member"}:
            visible.add(target[1])
        else:
            return False
    return True


def _collect_module_exports(project, crate, module, pending: list, visible: set) -> bool:
    for items in chain(module.items.values(), (module.globs,)):
        for item in items:
            if not item.public:
                continue
            if item.kind == "mod":
                pending.append(item.target)
            elif item.kind in _PUBLIC_SURFACE_KINDS:
                visible.add(item)
            elif item.kind in {"use", "glob"} and not _expand_public_use(
                project, crate, item, pending, visible
            ):
                return False
    return True


def _external_items(project, crate):
    """Follow outward-visible modules and re-exports, including public globs."""
    visible = set()
    visited = set()
    pending = [crate.root]
    while pending:
        module = pending.pop()
        if module in visited:
            continue
        visited.add(module)
        if not _collect_module_exports(project, crate, module, pending, visible):
            return None
    return visible


def _is_externally_reachable(items, project, surfaces) -> bool:
    for item in items:
        crate = item.module.crate
        if item.module.parent is None:
            if crate.kind == "bin" and len(items) == 1:
                continue
            return True
        if crate not in surfaces:
            surfaces[crate] = _external_items(project, crate)
        if surfaces[crate] is None or item in surfaces[crate]:
            return True
    return False


def _scope_is_whole_repository(project, scope, errors) -> bool:
    if errors or project is None or not project.complete:
        return False
    if scope.get("kind") not in ("repository_root", "repository_root_with_exclusions"):
        return False
    if scope.get("changed_files_only") or scope.get("scan_path") != str(project.root):
        return False
    excluded = set(scope.get("excluded_folders", ()))
    return excluded.issubset(DEFAULT_EXCLUDE_FOLDERS)


def _never_reachable(_items, _project, _surfaces) -> bool:
    return False


class _VisibilityPass:
    """Which definitions may lose `pub`, decided once for the whole project."""

    def __init__(self, project):
        self.project = project
        self.cache = VisibilityCache()
        self.closed = complete_visibility_tree(project)
        self.packages = set() if self.closed else program_packages(project)
        self.reachable_fn = _is_externally_reachable if self.closed else _never_reachable

    def _in_scope(self, definition, items) -> bool:
        return self.closed or is_program_private(
            definition, items, self.project, self.packages, self.cache
        )

    def hides(self, definition) -> bool:
        if not is_visibility_candidate(definition):
            return False
        items = self.project.items_at(
            definition.filename, definition.line, definition.simple_name
        )
        return self._in_scope(definition, items) and should_narrow_definition(
            definition,
            items,
            self.project,
            self.cache,
            reachable_fn=self.reachable_fn,
            surface_fn=_external_items,
        )


def apply_effective_visibility(definitions, project, scope, errors):
    if not _scope_is_whole_repository(project, scope, errors):
        return
    visibility = _VisibilityPass(project)
    if not visibility.closed and not visibility.packages:
        return
    for definition in definitions.values():
        if visibility.hides(definition):
            definition.is_exported = False
