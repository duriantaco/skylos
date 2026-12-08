"""Rust source, doc-test, and build-script identifier scanning for Cargo dependency checks."""

from __future__ import annotations

import json
from os.path import normpath
from pathlib import Path
import re

from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.visitors.languages.rust.core import RUST_LANG, _get_parser
from skylos.visitors.languages.rust.module_paths import has_unmodeled_module_path
from skylos.visitors.languages.rust.project_model import walk_crate_modules
from skylos.visitors.languages.rust.syntax import parse_rust_source

MAX_SOURCE_BYTES = 2_000_000
_AST_SKIP_NODES = frozenset(
    {
        "line_comment",
        "block_comment",
        "string_literal",
        "raw_string_literal",
        "char_literal",
        "raw_byte_string_literal",
        "byte_string_literal",
        "byte_literal",
        "lifetime",
    }
)
_IDENT_RE = re.compile(r"\b(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\b")
_INCLUDE_MACRO_RE = re.compile(r"\binclude!\s*\(")
_FALLBACK_STRIP_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/|r#*\".*?\"#*|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])'",
    re.DOTALL,
)


def _is_include_macro(node, source: bytes) -> bool:
    if node.type != "macro_invocation":
        return False
    macro = node.child_by_field_name("macro")
    if macro is None:
        return False
    return source[macro.start_byte : macro.end_byte].decode("utf-8", "replace").rsplit("::", 1)[-1] == "include"


def ast_identifiers(source: bytes, fpath: Path) -> tuple[set[str], bool]:
    parser = _get_parser(RUST_LANG)
    root = parse_rust_source(parser, source, fpath).root_node
    if root.has_error:
        return set(), True
    idents: set[str] = set()
    opaque = False
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type in _AST_SKIP_NODES:
            continue
        opaque = opaque or _is_include_macro(node, source) or has_unmodeled_module_path(node)
        if node.type in {"identifier", "type_identifier", "field_identifier"}:
            name = source[node.start_byte : node.end_byte].decode("utf-8", "replace").removeprefix("r#")
            if name:
                idents.add(name)
            continue
        stack.extend(reversed(node.named_children))
    return idents, opaque


def _scan_text_identifiers(text: str, fpath: Path) -> tuple[set[str], bool]:
    if RUST_LANG is not None:
        return ast_identifiers(text.encode("utf-8", "replace"), fpath)
    cleaned = _FALLBACK_STRIP_RE.sub(" ", text)
    return set(_IDENT_RE.findall(cleaned)), bool(_INCLUDE_MACRO_RE.search(cleaned))


def collect_identifiers(root: Path, rs_files: set[Path]) -> tuple[set[str], bool, bool]:
    idents: set[str] = set()
    opaque = False
    uses_output_dir = False
    for fpath in sorted(rs_files):
        try:
            rel = fpath.relative_to(root).as_posix()
        except ValueError:
            continue
        text = read_project_text_no_symlink(root, rel, max_bytes=MAX_SOURCE_BYTES)
        if text is None:
            opaque = True
            continue
        uses_output_dir |= "OUT_DIR" in text
        file_idents, file_opaque = _scan_text_identifiers(text, fpath)
        idents.update(file_idents)
        opaque = opaque or file_opaque
    return idents, opaque, uses_output_dir


def package_target_sources(package):
    regular: set[Path] = set()
    build: set[Path] = set()
    complete = package.targets_scanned
    for crate in package.crates:
        modules = set(walk_crate_modules(crate))
        complete = complete and None not in modules
        target = build if crate.kind == "build" else regular
        target.update(module.file for module in modules if module is not None)
    return regular, build, complete


def _is_doc_comment(node) -> bool:
    if node.type == "line_comment":
        return node.text.startswith((b"///", b"//!")) and not node.text.startswith(b"////")
    if node.type == "block_comment":
        return node.text.startswith((b"/**", b"/*!")) and not node.text.startswith(b"/***")
    return False


def _doc_attribute(node):
    for attr in node.named_children:
        if attr.type == "attribute" and attr.named_children and attr.named_children[0].text == b"doc":
            return attr
    return None


def _included_doc_path(value):
    if value.type != "macro_invocation":
        return None
    macro = value.child_by_field_name("macro")
    if macro is None or macro.text not in {b"include_str", b"std::include_str", b"::std::include_str"}:
        return None
    arguments = next((node for node in value.named_children if node.type == "token_tree"), None)
    if arguments is None or len(arguments.named_children) != 1:
        return None
    literal = arguments.named_children[0]
    if literal.type != "string_literal":
        return None
    try:
        return json.loads(literal.text)
    except (UnicodeDecodeError, ValueError):
        return None


def _doc_text(attribute, fpath, read_doc):
    value = attribute.child_by_field_name("value")
    if value is None:
        return ""
    if value.type in {"string_literal", "raw_string_literal"}:
        return value.text.decode("utf-8", "replace")
    included = _included_doc_path(value)
    if not included:
        return None
    relative = Path(included)
    first_step = next((i for i, part in enumerate(relative.parts) if part != ".."), len(relative.parts))
    if relative.is_absolute() or ".." in relative.parts[first_step:]:
        return None
    return read_doc(Path(normpath(fpath.parent / relative)))


def _doc_fragments(root, fpath, read_doc):
    pending = [root]
    while pending:
        node = pending.pop()
        if _is_doc_comment(node):
            yield node.text.decode("utf-8", "replace")
        elif node.type in {"attribute_item", "inner_attribute_item"}:
            attribute = _doc_attribute(node)
            if attribute is not None:
                yield _doc_text(attribute, fpath, read_doc)
        elif node.type not in _AST_SKIP_NODES:
            pending.extend(node.named_children)


def _doc_reader(root, excluded):
    cache = {}

    def read_doc(path):
        if path not in cache:
            cache[path] = (
                read_project_text_no_symlink(root, path.relative_to(root), max_bytes=MAX_SOURCE_BYTES)
                if path.is_relative_to(root) and not excluded(path)
                else None
            )
        return cache[path]

    return read_doc


def collect_doc_idents(root: Path, rs_files: set[Path], project, excluded) -> tuple[set[str], bool]:
    """Identifiers in Rust docs, with incomplete coverage for unknown doc sources."""
    if project is None or RUST_LANG is None:
        return set(), True
    read_doc = _doc_reader(root, excluded)
    doc_idents: set[str] = set()
    opaque = False
    for fpath in sorted(rs_files):
        source = project.source_tree(fpath)
        if source is None or source.has_error:
            opaque = True
            continue
        for fragment in _doc_fragments(source, fpath, read_doc):
            if fragment is None:
                opaque = True
            else:
                doc_idents.update(_IDENT_RE.findall(fragment))
    return doc_idents, opaque
