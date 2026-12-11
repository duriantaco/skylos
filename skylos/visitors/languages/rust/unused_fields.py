"""Unread / write-only private Rust struct fields (SKY-U003)."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from skylos.constants import DEFAULT_EXCLUDE_FOLDERS
from skylos.deadcode.confidence import CONFIDENCE_CAPS

from .orphan_files import _crate_module_tree_closed
from .project_model import allows_dead_code
from .test_regions import _walk as mark_test_lines

RULE_ID = "SKY-U003"
_COMMENTS = frozenset({"line_comment", "block_comment"})
_INERT_STRUCT_ATTRS = frozenset(
    {
        "doc",
        "allow",
        "expect",
        "warn",
        "deny",
        "forbid",
        "must_use",
        "deprecated",
        "derive",
    }
)
_SAFE_DERIVES = frozenset(
    {
        "Debug",
        "Clone",
        "Copy",
        "Default",
    }
)
_SKIP_FIELD_ATTRS = frozenset({"cfg", "cfg_attr", "serde", "clap", "sqlx"})
_RAII_TYPE_RE = re.compile(
    r"\b(?:PhantomData|PhantomPinned|TempDir|NamedTempFile|DropGuard|AbortHandle|JoinHandle|"
    r"MutexGuard|RwLockReadGuard|RwLockWriteGuard|OwnedMutexGuard|SemaphorePermit|"
    r"OwnedSemaphorePermit|Entered|EnteredSpan|WorkerGuard|FileLock|Guard)\b"
)
_IDENT_RE = re.compile(r"\b(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\b")
# Token trees are not parsed into expressions, so a field read inside a macro
# definition or an attribute such as ``#[instrument(fields(id = %self.id))]``
# is only visible as an identifier token.
_TOKEN_NODES = frozenset({"macro_invocation", "macro_definition", "token_tree"})
_DERIVE_INNER_RE = re.compile(r"derive\s*\(([^)]*)\)")


def _text(node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _leading_attrs(node, source: bytes) -> list[str]:
    attrs: list[str] = []
    prev = node.prev_named_sibling
    while prev is not None and prev.type in {"attribute_item", *_COMMENTS}:
        if prev.type == "attribute_item":
            attrs.append(_text(prev, source))
        prev = prev.prev_named_sibling
    return attrs


def _attr_name(attr_text: str) -> str:
    inner = attr_text.strip().removeprefix("#[").removesuffix("]").strip()
    head = re.split(r"[\s(=]", inner, maxsplit=1)[0]
    return head.rsplit("::", 1)[-1].removeprefix("r#")


def _derive_traits_safe(raw_attr: str) -> bool:
    match = _DERIVE_INNER_RE.search(raw_attr)
    if match is None:
        return False
    traits = [t.strip().rsplit("::", 1)[-1] for t in match.group(1).split(",") if t.strip()]
    return bool(traits) and all(t in _SAFE_DERIVES for t in traits)


def _attr_allows_struct_scan(raw: str) -> bool:
    name = _attr_name(raw)
    if name not in _INERT_STRUCT_ATTRS:
        return False
    if "dead_code" in raw and name in {"allow", "expect"}:
        return False
    return name != "derive" or _derive_traits_safe(raw)


def _struct_attrs_safe(attrs: list[str]) -> bool:
    return all(_attr_allows_struct_scan(raw) for raw in attrs)


def _field_has_skip_attr(field_node, source: bytes) -> bool:
    attrs = _leading_attrs(field_node, source)
    return any("dead_code" in a or _attr_name(a) in _SKIP_FIELD_ATTRS for a in attrs)


def _field_is_candidate(field_node, source: bytes) -> tuple[str, int] | None:
    if field_node.type != "field_declaration":
        return None
    if any(c.type == "visibility_modifier" for c in field_node.named_children):
        return None
    name_node = field_node.child_by_field_name("name")
    type_node = field_node.child_by_field_name("type")
    if name_node is None or _field_has_skip_attr(field_node, source):
        return None
    fname = _text(name_node, source).removeprefix("r#")
    is_raii = type_node is not None and bool(_RAII_TYPE_RE.search(_text(type_node, source)))
    if not fname or fname.startswith("_") or is_raii:
        return None
    return fname, name_node.start_point[0] + 1


def _is_plain_assign_lhs(node) -> bool:
    parent = node.parent
    if parent is None or parent.type != "assignment_expression":
        return False
    left = parent.child_by_field_name("left")
    return left is not None and left.id == node.id


def _enclosing_impl_type_name(node, source: bytes) -> str:
    curr = node.parent
    while curr is not None:
        if curr.type == "impl_item":
            typ = curr.child_by_field_name("type")
            if typ is None:
                return ""
            return _text(typ, source).split("<", 1)[0].rsplit("::", 1)[-1].strip().removeprefix("r#")
        curr = curr.parent
    return ""


def _record_field_pattern_read(node, source: bytes, reads: set[str]) -> None:
    name = node.child_by_field_name("name")
    pat = node.child_by_field_name("pattern")
    if name is not None and (pat is None or _text(pat, source).strip() != "_"):
        reads.add(_text(name, source).removeprefix("r#"))


def _record_pattern_or_field_read(node, source: bytes, reads: set[str]) -> None:
    kind = node.type
    if kind == "field_expression" and not _is_plain_assign_lhs(node):
        field = node.child_by_field_name("field")
        if field is not None:
            reads.add(_text(field, source).removeprefix("r#"))
    elif kind == "shorthand_field_identifier":
        if node.parent is not None and node.parent.type == "struct_pattern":
            reads.add(_text(node, source).removeprefix("r#"))
    elif kind == "field_pattern":
        _record_field_pattern_read(node, source, reads)


def _record_struct_name(sname, node, source: bytes, struct_uses: set[str]) -> None:
    parts = [
        p.strip().removeprefix("r#")
        for p in _text(sname, source).strip().split("::")
        if p.strip()
    ]
    if not parts:
        return
    if parts[0] == "Self":
        owner = _enclosing_impl_type_name(node, source)
        if not owner:
            return
        parts[0] = owner
    struct_uses.add(parts[-1])
    if len(parts) >= 2:
        struct_uses.add(f"{parts[-2]}::{parts[-1]}")


def _record_struct_or_opaque(node, source: bytes, reads: set[str], struct_uses: set[str]) -> None:
    kind = node.type
    if kind in {"struct_expression", "struct_pattern"}:
        sname = node.child_by_field_name("name") or node.child_by_field_name("type")
        if sname is not None:
            _record_struct_name(sname, node, source, struct_uses)
    elif kind in _TOKEN_NODES or kind == "unsafe_block":
        reads.update(_IDENT_RE.findall(_text(node, source)))


def _is_dead_function_node(node, skip_lines: set[int]) -> bool:
    if node.type != "function_item" or not skip_lines:
        return False
    name_node = node.child_by_field_name("name")
    fn_line = (name_node.start_point[0] + 1) if name_node is not None else (node.start_point[0] + 1)
    return fn_line in skip_lines or (node.start_point[0] + 1) in skip_lines


def _walk_file_reads(root, source: bytes, skip_lines: set[int], reads: set[str], struct_uses: set[str]) -> None:
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type in _COMMENTS or _is_dead_function_node(node, skip_lines):
            continue
        _record_pattern_or_field_read(node, source, reads)
        _record_struct_or_opaque(node, source, reads, struct_uses)
        if node.type not in _TOKEN_NODES:
            stack.extend(node.named_children)


def _collect_crate_reads(
    project,
    crate_files: set[Path],
    dead_fn_lines: dict[Path, set[int]],
) -> tuple[set[str], set[str]]:
    reads: set[str] = set()
    struct_uses: set[str] = set()
    for fpath in crate_files:
        root = project.source_tree(fpath)
        if root is None or root.has_error:
            return set(), set()
        skip_lines = dead_fn_lines.get(fpath.resolve(), set())
        _walk_file_reads(root, project.source_bytes(fpath), skip_lines, reads, struct_uses)
    return reads, struct_uses


def _candidates_for_struct(node, source: bytes, fpath: Path, project) -> list[tuple[str, str, int]]:
    sname_node = node.child_by_field_name("name")
    body = node.child_by_field_name("body")
    if sname_node is None or body is None or body.type != "field_declaration_list":
        return []
    sname = _text(sname_node, source).removeprefix("r#")
    items = project.items_at(fpath, sname_node.start_point[0] + 1, sname)
    if any(allows_dead_code(it.lints) for it in items):
        return []
    if not _struct_attrs_safe(_leading_attrs(node, source)):
        return []
    out: list[tuple[str, str, int]] = []
    for child in body.named_children:
        cand = _field_is_candidate(child, source)
        if cand is not None:
            out.append((sname, cand[0], cand[1]))
    return out


def _variant_field_candidates(ename: str, variant, source: bytes) -> list[tuple[str, str, int]]:
    if variant.type != "enum_variant" or not _struct_attrs_safe(_leading_attrs(variant, source)):
        return []
    vname_node = variant.child_by_field_name("name")
    vbody = variant.child_by_field_name("body")
    if vname_node is None or vbody is None or vbody.type != "field_declaration_list":
        return []
    owner_key = f"{ename}::{_text(vname_node, source).removeprefix('r#')}"
    return [
        (owner_key, cand[0], cand[1])
        for child in vbody.named_children
        if (cand := _field_is_candidate(child, source)) is not None
    ]


def _candidates_for_enum(node, source: bytes, fpath: Path, project) -> list[tuple[str, str, int]]:
    if any(c.type == "visibility_modifier" for c in node.named_children):
        return []
    ename_node = node.child_by_field_name("name")
    body = node.child_by_field_name("body")
    if ename_node is None or body is None or body.type != "enum_variant_list":
        return []
    ename = _text(ename_node, source).removeprefix("r#")
    items = project.items_at(fpath, ename_node.start_point[0] + 1, ename)
    if any(allows_dead_code(it.lints) for it in items) or not _struct_attrs_safe(
        _leading_attrs(node, source)
    ):
        return []
    out: list[tuple[str, str, int]] = []
    for variant in body.named_children:
        out.extend(_variant_field_candidates(ename, variant, source))
    return out


def _extract_struct_candidates(root, source: bytes, fpath: Path, project) -> list[tuple[str, str, int]]:
    test_lines: set[int] = set()
    mark_test_lines(root, source, test_lines)
    out: list[tuple[str, str, int]] = []
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type in _COMMENTS or (node.start_point[0] + 1) in test_lines:
            continue
        if node.type == "struct_item":
            out.extend(_candidates_for_struct(node, source, fpath, project))
            continue
        if node.type == "enum_item":
            out.extend(_candidates_for_enum(node, source, fpath, project))
            continue
        stack.extend(node.named_children)
    return out


def _scope_allows_field_scan(project, scope, errors) -> bool:
    if project is None or errors or scope.get("changed_files_only"):
        return False
    if scope.get("kind") not in {"repository_root", "repository_root_with_exclusions"}:
        return False
    if scope.get("scan_path") != str(project.root):
        return False
    excluded = set(scope.get("excluded_folders", ()))
    return (
        excluded.issubset(DEFAULT_EXCLUDE_FOLDERS)
        and project.complete
        and project.all_targets_scanned
        and all(_crate_module_tree_closed(project, crate) for crate in project.crates)
    )


def _field_finding(struct_name: str, field_name: str, fpath: Path, line: int) -> dict:
    full_name = f"{struct_name}.{field_name}"
    return {
        "rule_id": RULE_ID,
        "type": "variable",
        "name": full_name,
        "full_name": full_name,
        "simple_name": field_name,
        "file": str(fpath),
        "basename": fpath.name,
        "line": line,
        "confidence": CONFIDENCE_CAPS["experimental_language"],
        "confidence_factors": ["experimental_language"],
        "severity": "LOW",
        "category": "DEAD_CODE",
        "message": f"Private field '{field_name}' on struct '{struct_name}' is never read.",
    }


def _file_field_findings(
    project, fpath: Path, reads: set[str], struct_uses: set[str]
) -> list[dict]:
    root = project.source_tree(fpath)
    if root is None or root.has_error:
        return []
    source = project.source_bytes(fpath)
    return [
        _field_finding(sname, fname, fpath, line)
        for sname, fname, line in _extract_struct_candidates(root, source, fpath, project)
        if sname in struct_uses and fname not in reads
    ]


def _scan_crate_fields(
    project,
    crate,
    crate_files: set[Path],
    dead_fn_lines: dict[Path, set[int]],
) -> list[dict]:
    if crate.root is None or crate.package is None or crate.kind == "orphan":
        return []
    reads, struct_uses = _collect_crate_reads(project, crate_files, dead_fn_lines)
    if not struct_uses:
        return []
    findings: list[dict] = []
    for fpath in sorted(crate_files):
        findings.extend(_file_field_findings(project, fpath, reads, struct_uses))
    return findings


def find_unused_struct_fields(
    project,
    scope,
    errors,
    *,
    dead_fn_lines: dict[Path, set[int]] | None = None,
) -> list[dict]:
    """Flag private named struct fields written/initialized but never read in their crate."""
    if not _scope_allows_field_scan(project, scope, errors):
        return []
    dead_map = dead_fn_lines or {}
    by_crate: dict[object, set[Path]] = {}
    for fpath, modules in project.modules_by_file.items():
        for mod in modules:
            if mod.crate.package is not None and mod.crate.kind != "orphan":
                by_crate.setdefault(mod.crate, set()).add(Path(fpath))
    return _unread_in_all_targets(project, by_crate, dead_map)


def _unread_in_all_targets(project, by_crate, dead_map) -> list[dict]:
    # A source file can be a module in one target and the root of another.
    target_counts = Counter(str(path) for files in by_crate.values() for path in files)
    hits: Counter = Counter()
    findings: dict[tuple[str, int, str], dict] = {}
    for crate, crate_files in by_crate.items():
        for hit in _scan_crate_fields(project, crate, crate_files, dead_map):
            key = (hit["file"], hit["line"], hit["name"])
            hits[key] += 1
            findings[key] = hit
    return [
        hit for key, hit in findings.items()
        if hits[key] == target_counts[hit["file"]]
    ]
