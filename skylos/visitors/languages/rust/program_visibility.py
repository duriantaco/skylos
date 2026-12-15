"""Public items of a package that only builds programs.

Nothing outside a binary can name its items, so `pub` there means the same as
`pub(crate)`. Unlike a library's, this holds whatever its macros expand to, as
long as every module is known and no other target shares the file.
"""

from __future__ import annotations

import re
from collections import defaultdict

from ._visibility_items import _BUILTIN_DERIVES, _file_nodes, _resolve_inherent_owner
from .project_model import Impl, walk_crate_modules

_INCLUDE_RE = re.compile(rb"\binclude\s*!")
_ATTRIBUTE_NAME_RE = re.compile(rb"#!?\[\s*(?:\w+\s*::\s*)*(\w+)")
_DERIVE_BODY_RE = re.compile(rb"#\[\s*derive\s*\(([^()]*)\)\s*\]")
_LITERAL_PATH_RE = re.compile(rb'#\[\s*path\s*=\s*"[^"\\]+"\s*\]')
_INERT_NAMES = frozenset(
    {b"allow", b"expect", b"warn", b"deny", b"forbid", b"doc", b"cfg", b"deprecated"}
)
_DATA_NAMES = _INERT_NAMES | {
    b"repr",
    b"must_use",
    b"non_exhaustive",
    b"serde",
    b"error",
    b"command",
    b"clap",
    b"arg",
    b"group",
}
# These derives read fields and attributes; they never call an inherent method.
_DATA_DERIVES = _BUILTIN_DERIVES | {
    b"Serialize",
    b"Deserialize",
    b"Error",
    b"Parser",
    b"Args",
    b"Subcommand",
    b"ValueEnum",
}


def _attributes(node):
    previous = node.prev_named_sibling
    while previous is not None and (
        previous.type == "attribute_item" or previous.type.endswith("comment")
    ):
        if previous.type == "attribute_item":
            yield previous.text
        previous = previous.prev_named_sibling


def _attribute_name(text: bytes) -> bytes:
    match = _ATTRIBUTE_NAME_RE.match(text)
    return match.group(1) if match else b""


def _only(node, names) -> bool:
    return all(_attribute_name(text) in names for text in _attributes(node))


def _module_declaration_is_plain(node) -> bool:
    return node.parent.type in {"source_file", "declaration_list"} and all(
        _attribute_name(text) in _INERT_NAMES or _LITERAL_PATH_RE.fullmatch(text)
        for text in _attributes(node)
    )


def _known_source(root, source: bytes) -> bool:
    if root.has_error or _INCLUDE_RE.search(source):
        return False
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type == "mod_item" and not _module_declaration_is_plain(node):
            return False
        pending.extend(node.named_children)
    return True


def _known_crate(project, crate) -> bool:
    checked = set()
    for module in walk_crate_modules(crate):
        if module is None:
            return False
        if module.file in checked:
            continue
        checked.add(module.file)
        root = project.source_tree(module.file)
        if root is None or not _known_source(root, project.source_bytes(module.file)):
            return False
    return True


def _builds_only_known_programs(project, crates) -> bool:
    kinds = {crate.kind for crate in crates}
    return (
        "bin" in kinds
        and "lib" not in kinds
        and all(_known_crate(project, crate) for crate in crates)
    )


def program_packages(project) -> set:
    """Packages with a binary, no library, and a fully known module tree."""
    if not project.all_targets_scanned:
        return set()
    crates_by_package = defaultdict(list)
    for crate in project.crates:
        crates_by_package[crate.package].append(crate)
    crates_by_package.pop(None, None)
    return {
        package
        for package, crates in crates_by_package.items()
        if _builds_only_known_programs(project, crates)
    }


def _data_attributes(node) -> bool:
    for text in _attributes(node):
        derive = _DERIVE_BODY_RE.fullmatch(text)
        if derive is None:
            if _attribute_name(text) not in _DATA_NAMES:
                return False
            continue
        names = {part.strip().rsplit(b"::", 1)[-1] for part in derive.group(1).split(b",")}
        if not names - {b""} <= _DATA_DERIVES:
            return False
    return True


def _method_has_no_generated_caller(item, project, cache) -> bool:
    owner = _resolve_inherent_owner(item, project)
    if owner is None or not isinstance(item.owner, Impl):
        return False
    _, impls = _file_nodes(project, item.owner.module.file, cache)
    items, _ = _file_nodes(project, owner.file, cache)
    impl_node = impls.get(item.owner.start_byte)
    owner_node = items.get((owner.line, owner.name))
    return (
        impl_node is not None
        and owner_node is not None
        and _only(impl_node, _INERT_NAMES)
        and _data_attributes(owner_node)
    )


def is_program_private(definition, items, project, packages, cache) -> bool:
    """Whether every Cargo target that holds this item is a known program."""
    if not items or any(
        item.module.crate.kind != "bin" or item.module.crate.package not in packages
        for item in items
    ):
        return False
    return definition.type != "method" or all(
        _method_has_no_generated_caller(item, project, cache) for item in items
    )
