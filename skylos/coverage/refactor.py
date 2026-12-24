"""Refactor-aware exemptions for moved and proven-same-logic lines."""

from __future__ import annotations

import ast
import collections
import os
import re
import subprocess
import textwrap
from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path

from skylos.core.git_context import GitContext
from skylos.coverage.models import RefactorExemptions

REASON_FILE_RENAME = "file_rename"
REASON_SYMBOL_MOVED = "symbol_moved"
REASON_SAME_LOGIC = "same_logic"
REASON_MOVED_BLOCK = "moved_block"

_HUNK_RE = re.compile(rb"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_TRIVIAL_LINE_RE = re.compile(rb"^[\s{}\[\]();,]*$")
_COMMENT_PREFIXES = (b"#", b"//", b"/*", b"*", b"*/", b"--")
_MIN_MOVED_BLOCK_LINES = 3


def _git_path(raw: bytes) -> str:
    value = os.fsdecode(raw)
    if value.startswith('"') and value.endswith('"'):
        from skylos.done.base import _unquote_c_style

        return _unquote_c_style(value[1:-1])
    return value


def _header_path(raw: bytes, prefix: str) -> str | None:
    path = _git_path(raw.partition(b"\t")[0])
    if path.startswith(prefix):
        return path[len(prefix) :]
    return None


@dataclass(frozen=True)
class _DiffRun:
    path: str
    start: int
    lines: tuple[bytes, ...]

    def line_numbers(self) -> range:
        return range(self.start, self.start + len(self.lines))


@dataclass(frozen=True)
class _LineHunk:
    first_changed: int
    added: int
    offset_after: int


class _PatchChanges:
    """Collect renames and exact source bytes with Git's hunk coordinates."""

    def __init__(self) -> None:
        self.renames: dict[str, str] = {}
        self.exact_renames: set[str] = set()
        self.deleted: list[_DiffRun] = []
        self.added: list[_DiffRun] = []
        self.hunks: dict[str, list[_LineHunk]] = {}
        self._old_path: str | None = None
        self._new_path: str | None = None
        self._rename_source: str | None = None
        self._full_similarity = False
        self._hunk: tuple[int, int] | None = None
        self._removed_lines: list[bytes] = []
        self._added_lines: list[bytes] = []

    def _flush_hunk(self) -> None:
        if self._hunk is None:
            return
        old_start, new_start = self._hunk
        if self._old_path and self._removed_lines:
            self.deleted.append(
                _DiffRun(self._old_path, old_start, tuple(self._removed_lines))
            )
        if self._new_path and self._added_lines:
            self.added.append(
                _DiffRun(self._new_path, new_start, tuple(self._added_lines))
            )
        if self._new_path:
            hunks = self.hunks.setdefault(self._new_path, [])
            added = len(self._added_lines)
            first = new_start if added else new_start + 1
            offset = hunks[-1].offset_after if hunks else 0
            hunks.append(
                _LineHunk(first, added, offset + len(self._removed_lines) - added)
            )
        self._removed_lines.clear()
        self._added_lines.clear()
        self._hunk = None

    def original_line(self, path: str, line: int) -> tuple[str, int] | None:
        origin = self.renames.get(path, path)
        hunks = self.hunks.get(path, ())
        index = bisect_right(hunks, line, key=lambda hunk: hunk.first_changed)
        if not index:
            return origin, line
        hunk = hunks[index - 1]
        if line < hunk.first_changed + hunk.added:
            return None
        return origin, line + hunk.offset_after

    def _feed_header(self, line: bytes) -> None:
        if line == b"similarity index 100%":
            self._full_similarity = True
        elif line.startswith(b"rename from "):
            self._rename_source = _git_path(line[len(b"rename from ") :])
        elif line.startswith(b"rename to ") and self._rename_source is not None:
            destination = _git_path(line[len(b"rename to ") :])
            self.renames[destination] = self._rename_source
            if self._full_similarity:
                self.exact_renames.add(destination)
        elif line.startswith(b"--- "):
            self._old_path = _header_path(line[4:], "a/")
        elif line.startswith(b"+++ "):
            self._new_path = _header_path(line[4:], "b/")

    def _feed(self, line: bytes) -> None:
        match = _HUNK_RE.match(line)
        if line.startswith(b"diff --git "):
            self._flush_hunk()
            self._old_path = self._new_path = self._rename_source = None
            self._full_similarity = False
        elif match:
            self._flush_hunk()
            self._hunk = int(match[1]), int(match[2])
        elif self._hunk is None:
            self._feed_header(line)
        elif line.startswith(b"-"):
            self._removed_lines.append(line[1:])
        elif line.startswith(b"+"):
            self._added_lines.append(line[1:])

    @classmethod
    def parse(cls, diff: bytes) -> _PatchChanges:
        changes = cls()
        for line in diff.split(b"\n"):
            changes._feed(line)
        changes._flush_hunk()
        return changes


def _apply_file_rename_exemptions(
    patch: _PatchChanges,
    changed_lines: dict[str, set[int]],
    exemptions: RefactorExemptions,
) -> None:
    added = collections.defaultdict(set)
    for run in patch.added:
        if run.path in patch.renames:
            added[run.path].update(run.line_numbers())
    removed = {run.path for run in patch.deleted}
    compared = (
        patch.exact_renames
        | added.keys()
        | {path for path, source in patch.renames.items() if source in removed}
    )
    for path in compared:
        for line in sorted(changed_lines.get(path, set()) - added[path]):
            exemptions.add(
                path, line, REASON_FILE_RENAME, origin=patch.original_line(path, line)
            )


def _exact_symbol_code(before: dict | None, after: dict | None) -> bool:
    if not before or not after or before.get("truncated") or after.get("truncated"):
        return False
    code = before.get("code")
    return bool(code and "\ufffd" not in code and code == after.get("code"))


def _symbol_lines(symbol: dict) -> range:
    return range(symbol["start"], symbol["end"] + 1)


def _moved_symbol_lines(
    entry: dict, origin: dict, removed_from_rename: dict[str, set[int]]
) -> range:
    before = origin.get("before")
    after = entry.get("after")
    if not _exact_symbol_code(before, after):
        return range(0)
    removed = removed_from_rename.get(origin["file"])
    if removed is not None and not removed.issuperset(_symbol_lines(before)):
        return range(0)
    return _symbol_lines(after)


def _class_docstring_lines(after: dict) -> range:
    try:
        node = ast.parse(textwrap.dedent(after["code"])).body[0]
    except (SyntaxError, ValueError, RecursionError, IndexError):
        return range(0)
    if (
        isinstance(node, ast.ClassDef)
        and ast.get_docstring(node, clean=False) is not None
    ):
        doc = node.body[0]
        return range(after["start"] + doc.lineno - 1, after["start"] + doc.end_lineno)
    return range(0)


def _same_logic_lines(entry: dict) -> range:
    from skylos.changemap.review import SKIP, VERDICT_SAME_DOCS, VERDICT_SAME_RENAMED
    from skylos.changemap.symbols import KIND_CLASS

    before, after = entry.get("before"), entry.get("after")
    if (
        not before
        or not after
        or any("\ufffd" in side["code"] for side in (before, after))
    ):
        return range(0)
    if entry["verdict"] == VERDICT_SAME_DOCS and entry["review"] != SKIP:
        return range(0)
    if entry["verdict"] not in (VERDICT_SAME_DOCS, VERDICT_SAME_RENAMED):
        return range(0)
    if entry["kind"] == KIND_CLASS:
        return _class_docstring_lines(after)
    return _symbol_lines(after)


def _removed_rename_lines(patch: _PatchChanges) -> dict[str, set[int]]:
    removed = {source: set() for source in patch.renames.values()}
    for run in patch.deleted:
        if run.path in removed:
            removed[run.path].update(run.line_numbers())
    return removed


def _unique_move_origin(entry: dict, by_id: dict, destinations: dict) -> dict | None:
    from skylos.changemap.review import VERDICT_MOVED
    from skylos.changemap.symbols import KIND_CLASS

    origin_id = entry["moved_from"]
    if (
        entry["verdict"] != VERDICT_MOVED
        or entry["kind"] == KIND_CLASS
        or destinations[origin_id] != 1
    ):
        return None
    return by_id.get(origin_id)


def _aligned_symbol_origin(
    path: str, before: dict | None, after: dict, line: int
) -> tuple[str, int] | None:
    if not before or len(_symbol_lines(before)) != len(_symbol_lines(after)):
        return None
    return path, before["start"] + line - after["start"]


def _refactor_symbols(root: Path, commit: str) -> list[dict]:
    from skylos.changemap.engine import build_change_map
    from skylos.changemap.languages import supports_refactor_proof

    symbols = build_change_map(root, commit)["symbols"]
    return [entry for entry in symbols if supports_refactor_proof(entry["file"])]


def _apply_changemap_exemptions(
    root: Path,
    commit: str,
    patch: _PatchChanges,
    changed_lines: dict[str, set[int]],
    exemptions: RefactorExemptions,
) -> None:
    try:
        symbols = _refactor_symbols(root, commit)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return

    by_id = {entry["id"]: entry for entry in symbols}
    destinations = collections.Counter(entry["moved_from"] for entry in symbols)
    removed_from_rename = _removed_rename_lines(patch)
    for entry in symbols:
        path = entry["file"]
        changed = changed_lines.get(path)
        if not changed or not entry.get("after"):
            continue
        if entry["moved_from"]:
            origin = _unique_move_origin(entry, by_id, destinations)
            if origin is None:
                continue
            lines = _moved_symbol_lines(entry, origin, removed_from_rename)
            reason = REASON_SYMBOL_MOVED
            source, before = origin["file"], origin.get("before")
        else:
            lines = _same_logic_lines(entry)
            reason = REASON_SAME_LOGIC
            source, before = patch.renames.get(path, path), entry.get("before")
        for line in changed.intersection(lines):
            exemptions.add(
                path,
                line,
                reason,
                origin=_aligned_symbol_origin(source, before, entry["after"], line),
            )


def _meaningful_line(line: bytes) -> bool:
    content = line.strip()
    return not _TRIVIAL_LINE_RE.fullmatch(content) and not content.startswith(
        _COMMENT_PREFIXES
    )


def _block_key(run: _DiffRun) -> tuple[str, tuple[bytes, ...]]:
    return Path(run.path).suffix.lower(), run.lines


def _apply_moved_block_exemptions(
    patch: _PatchChanges,
    changed_lines: dict[str, set[int]],
    exemptions: RefactorExemptions,
) -> None:
    from skylos.changemap.languages import supports_refactor_proof

    deleted: dict[tuple[str, tuple[bytes, ...]], list[_DiffRun]] = (
        collections.defaultdict(list)
    )
    for run in patch.deleted:
        deleted[_block_key(run)].append(run)
    added = collections.Counter(_block_key(run) for run in patch.added)
    for run in patch.added:
        changed = changed_lines.get(run.path)
        # In structured languages, raw lines alone say nothing about bindings
        # in the destination scope. Keep those decisions with the changemap.
        if not changed or supports_refactor_proof(run.path.lower()):
            continue
        key = _block_key(run)
        if added[key] != 1 or len(deleted[key]) != 1:
            continue
        if sum(map(_meaningful_line, run.lines)) < _MIN_MOVED_BLOCK_LINES:
            continue
        before = deleted[key][0]
        for line in changed.intersection(run.line_numbers()):
            exemptions.add(
                run.path,
                line,
                REASON_MOVED_BLOCK,
                origin=(before.path, before.start + line - run.start),
            )


def _refactor_patch(
    context: GitContext, base_ref: str
) -> tuple[str, _PatchChanges] | None:
    base = context.run_bytes("merge-base", "--", base_ref, "HEAD")
    if base.returncode != 0 or not base.stdout.strip():
        return None
    commit = base.stdout.strip().decode("ascii")
    diff = context.run_bytes(
        "diff",
        "-M",
        "-U0",
        "--inter-hunk-context=0",
        "--no-color",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        commit,
        "--",
    )
    if diff.returncode != 0:
        return None
    return commit, _PatchChanges.parse(diff.stdout)


@dataclass(frozen=True)
class RefactorComparison:
    context: GitContext
    base_commit: str
    _patch: _PatchChanges

    def original_line(self, path: str, line: int) -> tuple[str, int] | None:
        return self._patch.original_line(path, line)

    def exemptions_for(self, changed_lines: dict[str, set[int]]) -> RefactorExemptions:
        from skylos.changemap.languages import supports_refactor_proof

        exemptions = RefactorExemptions()
        _apply_file_rename_exemptions(self._patch, changed_lines, exemptions)
        if any(supports_refactor_proof(path) for path in changed_lines):
            _apply_changemap_exemptions(
                self.context.root,
                self.base_commit,
                self._patch,
                changed_lines,
                exemptions,
            )
        _apply_moved_block_exemptions(self._patch, changed_lines, exemptions)
        return exemptions


def load_refactor_comparison(
    project_root: Path, base_ref: str
) -> RefactorComparison | None:
    """Load source line origins from the merge base of the requested comparison."""
    try:
        context = GitContext.from_path(project_root.resolve())
        comparison = _refactor_patch(context, base_ref)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return None
    if comparison is None:
        return None

    commit, patch = comparison
    return RefactorComparison(context, commit, patch)


def detect_refactor_exemptions(
    project_root: Path,
    base_ref: str,
    changed_lines: dict[str, set[int]],
) -> RefactorExemptions:
    """Detect moved and proven-same-logic changed lines for coverage gating."""
    if base_ref and changed_lines:
        comparison = load_refactor_comparison(project_root, base_ref)
        if comparison is not None:
            return comparison.exemptions_for(changed_lines)
    return RefactorExemptions()
