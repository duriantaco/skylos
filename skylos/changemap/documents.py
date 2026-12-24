"""Locate Markdown edits on each side of the change, outside the symbol graph."""

from __future__ import annotations

import re
import subprocess
from bisect import bisect_right
from pathlib import PurePosixPath

import yaml
from markdown_it import MarkdownIt
from markdown_it.token import Token

from skylos.changemap.document_links import document_links
from skylos.changemap.inputs import (
    _HUNK,
    STATUS_ADDED,
    STATUS_DELETED,
    ChangeInputs,
    _blob_entry,
)
from skylos.core.document_paths import MARKDOWN
from skylos.core.git_context import GitContext
from skylos.core.pr_impact import ImpactUnavailable, _read_blobs
from skylos.core.safe_cache_io import read_project_text_no_symlink

_MAX_MARKDOWN_BYTES = 1_000_000
_MAX_MARKDOWN_FILES = 100
_MAX_SECTIONS = 200
_YAML_DELIMITER = re.compile(r"^---[ \t]*\r?$", re.MULTILINE)
_STATUS = {"A": "added", "D": "deleted", "M": "modified", "T": "type changed"}


def _base_text(context: GitContext, commit: str, path: str) -> str:
    listing = context.run("ls-tree", "-l", "-z", commit, "--", ":(literal)" + path)
    entry = _blob_entry(listing.stdout.removesuffix("\0"))
    if (
        listing.returncode
        or not entry
        or entry[0] != path
        or entry[2] > _MAX_MARKDOWN_BYTES
    ):
        raise ValueError("Base document unavailable")
    return _read_blobs(context, [entry])[0].decode("utf-8-sig")


def _sides(context: GitContext, commit: str, path: str, status: str) -> tuple[str, str]:
    before = after = ""
    if status != STATUS_ADDED:
        before = _base_text(context, commit, path)
    if status != STATUS_DELETED:
        source = read_project_text_no_symlink(
            context.root, path, max_bytes=_MAX_MARKDOWN_BYTES, encoding="utf-8-sig"
        )
        if source is None:
            raise ValueError("Current document unavailable")
        after = source
    if "\0" in before or "\0" in after:
        raise ValueError("Binary content")
    return before, after


def _changed_ranges(context: GitContext, commit: str, path: str) -> tuple[list, list]:
    # One literal path avoids guessing how Git quoted patch headers or mistaking
    # a Markdown horizontal rule in the patch for a file boundary.
    diff = context.run_bytes(
        "diff", "-U0", "--no-color", "--no-renames", commit, "--", ":(literal)" + path
    )
    if diff.returncode:
        raise ValueError("No document diff")
    old, new = [], []
    for line in diff.stdout.split(b"\n"):
        if not line.startswith(b"@@ "):
            continue
        match = _HUNK.match(line.decode("utf-8", errors="replace"))
        if not match:
            continue
        for side, index in ((old, 1), (new, 3)):
            start = int(match[index])
            length = int(match[index + 1] or 1)
            if length:
                side.append((start, start + length))
    return old, new


def _markdown_body(source: str) -> str:
    """Keep line numbers while preventing YAML front matter becoming a setext title."""
    opening = _YAML_DELIMITER.match(source)
    if not opening:
        return source
    closing = _YAML_DELIMITER.search(source, opening.end())
    if not closing:
        return source
    try:
        node = yaml.compose(
            source[opening.end() : closing.start()], Loader=yaml.SafeLoader
        )
    except (yaml.YAMLError, RecursionError):
        return source
    if not isinstance(node, yaml.MappingNode):
        return source
    return "\n" * source.count("\n", 0, closing.end()) + source[closing.end() :]


def _headings(tokens: list[Token]) -> list[dict]:
    headings = []
    for i, token in enumerate(tokens):
        if token.type == "heading_open" and token.level == 0 and token.map:
            headings.append(
                {
                    "line": token.map[0] + 1,
                    "level": int(token.tag[1:]),
                    "title": " ".join(tokens[i + 1].content.split())[:300],
                }
            )
    if not headings or headings[0]["line"] > 1:
        headings.insert(0, {"line": 1, "level": 0, "title": None})
    return headings


def _touches(tokens: list[Token], ranges: list[tuple[int, int]]) -> list[dict]:
    if not ranges:
        return []
    headings = _headings(tokens)
    starts = [item["line"] for item in headings]
    touched = set()
    for start, end in ranges:
        first = bisect_right(starts, start) - 1
        last = bisect_right(starts, end - 1)
        touched.update(range(first, last))
    return [headings[i] for i in sorted(touched)]


def _markdown_review(
    context: GitContext, inputs: ChangeInputs, path: str, status: str
) -> dict:
    commit = inputs.base_commit
    before, after = _sides(context, commit, path, status)
    if status in {STATUS_ADDED, STATUS_DELETED}:
        old = [(1, before.count("\n") + 2)] if before else []
        new = [(1, after.count("\n") + 2)] if after else []
    else:
        old, new = _changed_ranges(context, commit, path)
        if not old and not new and before != after:
            raise ValueError("Line ranges unavailable")
    parser = MarkdownIt("commonmark")
    base = _touches(parser.parse(_markdown_body(before)), old) if old else []
    current = parser.parse(_markdown_body(after))
    head = _touches(current, new)
    result = {}
    if inputs.link_targets is not None and status != STATUS_DELETED:
        result["links"] = document_links(current, path, inputs.link_targets)
    result["sections"] = {
        "before": base[:_MAX_SECTIONS],
        "after": head[:_MAX_SECTIONS],
        "truncated": max(len(base), len(head)) > _MAX_SECTIONS,
    }
    return result


def file_review(inputs: ChangeInputs) -> list[dict]:
    rows = []
    remaining = _MAX_MARKDOWN_FILES
    context = GitContext.from_path(inputs.root) if inputs.documents else None
    for path, status in inputs.documents.items():
        row = {
            "file": path,
            "status": _STATUS.get(status, "changed"),
            "kind": "documentation",
        }
        rows.append(row)
        if PurePosixPath(path).suffix.lower() not in MARKDOWN:
            continue
        if not remaining:
            row["warning"] = "Markdown file limit reached"
            continue
        remaining -= 1
        try:
            row.update(_markdown_review(context, inputs, path, status))
        except (
            ImpactUnavailable,
            OSError,
            ValueError,
            subprocess.TimeoutExpired,
            RecursionError,
        ):
            row["warning"] = (
                "Section mapping unavailable (unreadable, binary, oversized or missing diff)"
            )
    for path, status in inputs.assets.items():
        rows.append(
            {"file": path, "status": _STATUS.get(status, "changed"), "kind": "asset"}
        )
    return rows
