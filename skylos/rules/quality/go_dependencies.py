"""Bounded Go module dependency usage from go.mod and Go source imports.

Never invokes `go`, `go list`, or build tools. Uses tree-sitter-go to extract
every import path across production, test, blank-imported, and build-tagged
`.go` files inside each module, plus Go 1.24 `tool` directives in `go.mod`.
Abstains on syntax errors, unreadable manifests, or incomplete file scopes.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from skylos.core.file_discovery import exclusion_matcher
from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.visitors.languages.go.quality import GO_LANG

try:
    from tree_sitter import Parser
except ImportError:  # pragma: no cover
    Parser = None

RULE_ID = "SKY-U005"
MAX_GO_MOD_BYTES = 1_000_000
MAX_GO_FILES = 10_000

_GO_IGNORED_DIRS = frozenset({"vendor", "testdata"})
_GO_STRING_ESCAPE = re.compile(
    rb"""\\(?:[abfnrtv\\"]|[0-7]{3}|x[\da-fA-F]{2}|u[\da-fA-F]{4}|U[\da-fA-F]{8})"""
)
_GO_SIMPLE_ESCAPES = dict(zip(b'abfnrtv\\"', b'\a\b\f\n\r\t\v\\"', strict=True))


def _strip_line_comment(line: str) -> tuple[str, str]:
    in_quote = False
    for idx, ch in enumerate(line):
        if ch == '"' and (idx == 0 or line[idx - 1] != "\\"):
            in_quote = not in_quote
        elif not in_quote and ch == "/" and idx + 1 < len(line) and line[idx + 1] == "/":
            return line[:idx].strip(), line[idx + 2 :].strip()
    return line.strip(), ""


def _go_escape_bytes(escape: bytes) -> bytes:
    kind = escape[0]
    if kind in _GO_SIMPLE_ESCAPES:
        return bytes([_GO_SIMPLE_ESCAPES[kind]])
    if kind in b"uU":
        return chr(int(escape[1:], 16)).encode("utf-8")
    value = int(escape[1:], 16) if kind == ord("x") else int(escape, 8)
    return bytes([value])


def _decode_go_string(inner: bytes) -> str:
    parts: list[bytes] = []
    cursor = 0
    try:
        for match in _GO_STRING_ESCAPE.finditer(inner):
            plain = inner[cursor : match.start()]
            if b"\\" in plain:
                return ""
            parts.extend((plain, _go_escape_bytes(match[0][1:])))
            cursor = match.end()
        tail = inner[cursor:]
        if b"\\" not in tail:
            parts.append(tail)
            return b"".join(parts).decode("utf-8")
    except ValueError:
        return ""
    return ""


def _unquote_token(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1]:
        if token[0] == "`":
            return token[1:-1].replace("\r", "")
        if token[0] == '"':
            return _decode_go_string(token[1:-1].encode("utf-8"))
    return token


def _is_indirect_comment(comment: str) -> bool:
    return comment.strip().lower().startswith("indirect")


def _parse_require_entry(code: str, comment: str, lineno: int, requires: list[tuple[str, int]]) -> None:
    parts = code.split()
    if len(parts) < 2 or _is_indirect_comment(comment):
        return
    dep = _unquote_token(parts[0])
    if dep:
        requires.append((dep, lineno))


def _parse_tool_entry(code: str, tools: set[str]) -> None:
    parts = code.split()
    if not parts:
        return
    tool_path = _unquote_token(parts[0])
    if tool_path:
        tools.add(tool_path)


_BLOCK_REQUIRE = "require"
_BLOCK_TOOL = "tool"


def _parse_block_directive(
    code: str, comment: str, lineno: int, requires: list[tuple[str, int]], tools: set[str]
) -> str | None:
    if code in {"require (", "require("}:
        return _BLOCK_REQUIRE
    if code in {"tool (", "tool("}:
        return _BLOCK_TOOL
    for prefix, kind in (("require ", _BLOCK_REQUIRE), ("tool ", _BLOCK_TOOL)):
        if not code.startswith(prefix):
            continue
        rest = code[len(prefix) :].strip()
        if rest.startswith("("):
            return kind
        if kind == _BLOCK_REQUIRE:
            _parse_require_entry(rest, comment, lineno, requires)
        else:
            _parse_tool_entry(rest, tools)
        return None
    return "other" if code.endswith("(") else None


def _parse_top_directive(
    code: str, comment: str, lineno: int, requires: list[tuple[str, int]], tools: set[str]
) -> tuple[str, str | None]:
    if code.startswith("module "):
        parts = code.split(None, 1)
        return (_unquote_token(parts[1].strip()) if len(parts) == 2 else ""), None
    return "", _parse_block_directive(code, comment, lineno, requires, tools)


def _parse_go_mod(text: str) -> tuple[str, list[tuple[str, int]], set[str], bool]:
    module_path = ""
    requires: list[tuple[str, int]] = []
    tools: set[str] = set()
    block: str | None = None

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        code, comment = _strip_line_comment(raw_line)
        if not code:
            continue
        if block is not None:
            if code == ")":
                block = None
            elif block == _BLOCK_REQUIRE:
                _parse_require_entry(code, comment, lineno, requires)
            elif block == _BLOCK_TOOL:
                _parse_tool_entry(code, tools)
            continue
        found_mod, block = _parse_top_directive(code, comment, lineno, requires, tools)
        if found_mod:
            module_path = found_mod

    return module_path, requires, tools, block is None


def _spec_import_path(node, source: bytes) -> str:
    path_node = node.child_by_field_name("path")
    if path_node is None:
        return ""
    try:
        raw = source[path_node.start_byte : path_node.end_byte].decode("utf-8")
    except UnicodeDecodeError:
        return ""
    return _unquote_token(raw)


def _collect_decl_imports(decl, source: bytes, imports: set[str]) -> bool:
    stack = [decl]
    while stack:
        node = stack.pop()
        if node.type == "import_spec":
            unquoted = _spec_import_path(node, source)
            if not unquoted:
                return False
            imports.add(unquoted)
        else:
            stack.extend(node.named_children)
    return True


def _extract_file_imports(source: bytes, parser) -> set[str] | None:
    tree = parser.parse(source)
    root = tree.root_node
    if root.has_error:
        return None
    imports: set[str] = set()
    for child in root.named_children:
        if child.type == "import_declaration" and not _collect_decl_imports(child, source, imports):
            return None
    return imports


def _collect_module_imports(go_files: list[Path], root: Path) -> set[str] | None:
    if GO_LANG is None or Parser is None:
        return None
    parser = Parser(GO_LANG)
    all_imports: set[str] = set()
    for path in go_files:
        text = read_project_text_no_symlink(root, path, max_bytes=4 * MAX_GO_MOD_BYTES)
        if text is None:
            return None
        file_imports = _extract_file_imports(text.encode("utf-8"), parser)
        if file_imports is None:
            return None
        all_imports.update(file_imports)
    return all_imports


def _admissible_go_path(path: Path, excluded) -> bool:
    return not path.is_symlink() and not excluded(path)


def _go_package_directories(cur: Path, names: list[str]) -> list[Path]:
    return [
        cur / name
        for name in sorted(names)
        if name not in _GO_IGNORED_DIRS and not name.startswith((".", "_"))
    ]


def _go_sources_at(cur: Path, names: list[str]) -> list[Path]:
    return [
        cur / name
        for name in names
        if name.endswith(".go") and not name.startswith((".", "_"))
    ]


def _admit_paths(paths: list[Path], excluded) -> tuple[list[Path], bool]:
    admitted = [path for path in paths if _admissible_go_path(path, excluded)]
    return admitted, len(admitted) != len(paths)


def _go_source_inventory(root: Path, excluded) -> tuple[list[Path], set[Path], set[Path]]:
    # Git ignores can hide build inputs. Enumerate Go's physical package tree.
    manifests: list[Path] = []
    sources: set[Path] = set()
    incomplete: set[Path] = set()

    def record_error(error: OSError) -> None:
        incomplete.add(Path(error.filename).parent if error.filename else root)

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=record_error):
        cur = Path(dirpath)
        manifest = cur / "go.mod"
        if "go.mod" in filenames:
            if not _admissible_go_path(manifest, excluded):
                incomplete.add(cur)
                dirnames[:] = []
                continue
            manifests.append(manifest)
        dirs, skipped_dirs = _admit_paths(_go_package_directories(cur, dirnames), excluded)
        dirnames[:] = [path.name for path in dirs]
        files, skipped_files = _admit_paths(_go_sources_at(cur, filenames), excluded)
        sources.update(files)
        if skipped_dirs or skipped_files:
            incomplete.add(cur)
    return sorted(manifests), sources, incomplete


def _nearest_module_dir(cur: Path, mod_dirs: set[Path], root: Path) -> Path | None:
    while True:
        if cur in mod_dirs:
            return cur
        if cur == root or cur == cur.parent:
            return None
        cur = cur.parent




def _module_is_used(dep_path: str, used_paths: set[str]) -> bool:
    prefix = dep_path + "/"
    return dep_path in used_paths or any(imp.startswith(prefix) for imp in used_paths)


def _dep_finding(dep_path: str, manifest: Path, root: Path, line: int) -> dict:
    rel_manifest = manifest.relative_to(root).as_posix()
    return {
        "rule_id": RULE_ID,
        "kind": "quality",
        "severity": "LOW",
        "type": "dependency",
        "name": dep_path,
        "simple_name": dep_path,
        "message": (
            f"Unused Go direct dependency '{dep_path}' in {rel_manifest} "
            "(never imported by any Go source or test file in this module)."
        ),
        "file": str(manifest),
        "basename": manifest.name,
        "line": line,
        "col": 0,
        "metadata": {
            "ecosystem": "go",
            "dependency": dep_path,
            "dependency_section": "require",
        },
    }


def _scan_one_go_module(manifest: Path, mod_files: list[Path], root: Path) -> list[dict]:
    if not mod_files or len(mod_files) > MAX_GO_FILES:
        return []
    text = read_project_text_no_symlink(root, manifest, max_bytes=MAX_GO_MOD_BYTES)
    if text is None:
        return []
    module_path, requires, tools, ok = _parse_go_mod(text)
    if not ok or not module_path or not requires:
        return []
    imports = _collect_module_imports(mod_files, root)
    if imports is None:
        return []
    used_paths = imports | tools
    return [
        _dep_finding(dep, manifest, root, line)
        for dep, line in requires
        if not _module_is_used(dep, used_paths)
    ]


def _group_sources_by_module(
    manifests: list[Path], sources: set[Path], root: Path
) -> dict[Path, list[Path]]:
    mod_dirs = {m.parent for m in manifests}
    by_mod: dict[Path, list[Path]] = {d: [] for d in mod_dirs}
    for src in sorted(sources):
        owner = _nearest_module_dir(src.parent, mod_dirs, root)
        if owner is not None:
            by_mod[owner].append(src)
    return by_mod


def scan_go_dependencies(
    project_root: str | Path,
    *,
    complete_scope: bool = True,
    exclude_folders=None,
) -> list[dict]:
    if not complete_scope or GO_LANG is None or Parser is None:
        return []
    root = Path(project_root).resolve()
    excluded = exclusion_matcher(root, exclude_folders)
    manifests, sources, incomplete = _go_source_inventory(root, excluded)
    if not manifests or not sources:
        return []
    by_mod = _group_sources_by_module(manifests, sources, root)
    mod_dirs = set(by_mod)
    blocked = {_nearest_module_dir(path, mod_dirs, root) for path in incomplete}
    findings: list[dict] = []
    for manifest in manifests:
        if manifest.parent not in blocked:
            findings.extend(_scan_one_go_module(manifest, by_mod[manifest.parent], root))
    return findings
