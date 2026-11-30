"""Bounded source comparisons that preserve a renamed control's base path."""

from dataclasses import dataclass
import difflib
import os
from pathlib import Path, PurePosixPath

from skylos.cicd.policy import read_base_blob
from skylos.config import ConfigError
from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.core.source_encoding import (
    ECMASCRIPT_SOURCE_SUFFIXES,
    decode_ecmascript_source,
    read_ecmascript_source_no_symlink,
)
from skylos.rules.quality.regression import detect_security_regressions


MAX_SOURCE_BYTES = 2 * 1024 * 1024
SOURCE_SUFFIXES = ECMASCRIPT_SOURCE_SUFFIXES | {
    ".py",
    ".go",
    ".java",
    ".php",
    ".rs",
    ".dart",
}


@dataclass(frozen=True)
class SourceChange:
    path: str
    base_path: str | None
    deleted: bool = False


def _lexical_repository_path(root, path):
    """Resolve a repository alias without following paths inside that repository."""
    root = Path(root).resolve()
    candidate = Path(path).expanduser()
    candidate = Path(os.path.abspath(
        candidate if candidate.is_absolute() else root / candidate
    ))
    if candidate.is_relative_to(root):
        return candidate
    for ancestor in (*reversed(candidate.parents), candidate):
        try:
            if ancestor.resolve() == root:
                return root / candidate.relative_to(ancestor)
        except (OSError, RuntimeError):
            continue
    return candidate


def _valid_path(path):
    candidate = PurePosixPath(path)
    if not path or candidate.is_absolute() or ".." in candidate.parts:
        raise ConfigError("Compared security path must stay inside the repository")
    return path


def _parse_changes(output):
    tokens = iter(output.rstrip("\0").split("\0")) if output else iter(())
    changed = {}
    try:
        for status in tokens:
            kind = status[:1]
            first = _valid_path(next(tokens))
            if kind in {"R", "C"}:
                current = _valid_path(next(tokens))
                old = first if kind == "R" else None
            else:
                current = first
                old = None if kind == "A" else first
            if kind not in {"A", "D", "M", "T", "U", "R", "C"}:
                raise ConfigError("Unknown compared security path status")
            changed[current] = SourceChange(current, old, kind == "D")
    except StopIteration as exc:
        raise ConfigError("Incomplete compared security paths") from exc
    return changed


def changed_sources(context, base, *, head=None):
    result = context.run_bytes(
        "diff",
        "--name-status",
        "--no-relative",
        "--no-ext-diff",
        "--no-textconv",
        "-z",
        "--find-renames",
        base,
        *([head] if head else []),
        "--",
    )
    if result.returncode or not isinstance(result.stdout, bytes):
        raise ConfigError("Could not inspect compared security controls")
    try:
        return _parse_changes(os.fsdecode(result.stdout))
    except UnicodeError as exc:
        raise ConfigError("Could not decode compared security paths") from exc


def compare_source_controls(context, base, change):
    """Classify at the old path; report at the surviving implementation's path."""
    if change.deleted:
        # Git can mark a tracked child deleted after its directory becomes a
        # symlink. Reject that surviving path before accepting genuine removal.
        current = context.root
        for component in PurePosixPath(_valid_path(change.path)).parts:
            current = current / component
            if current.is_symlink():
                raise ConfigError(
                    "Compared security source must be readable, bounded and symlink-free"
                )
        return []
    if change.base_path is None:
        return []
    before_bytes = read_base_blob(
        context,
        base,
        change.base_path,
        max_bytes=MAX_SOURCE_BYTES,
        label="security source",
    )
    if before_bytes is None:
        raise ConfigError("Compared base security source is unavailable")
    try:
        before = (
            decode_ecmascript_source(before_bytes)
            if PurePosixPath(change.base_path).suffix.lower()
            in ECMASCRIPT_SOURCE_SUFFIXES
            else before_bytes.decode("utf-8")
        )
    except UnicodeError as exc:
        raise ConfigError(
            f"Could not decode base security source {change.base_path!r}"
        ) from exc
    try:
        if PurePosixPath(change.path).suffix.lower() in ECMASCRIPT_SOURCE_SUFFIXES:
            current = read_ecmascript_source_no_symlink(
                change.path, max_bytes=MAX_SOURCE_BYTES, project_root=context.root
            )
        else:
            current = read_project_text_no_symlink(
                context.root, change.path, max_bytes=MAX_SOURCE_BYTES
            )
    except UnicodeError as exc:
        raise ConfigError(
            f"Could not decode current security source {change.path!r}"
        ) from exc
    if current is None:
        raise ConfigError(
            "Compared current security source must be readable, bounded and symlink-free"
        )
    before = before.replace("\r\n", "\n").replace("\r", "\n")
    current = current.replace("\r\n", "\n").replace("\r", "\n")
    # Build the text comparison ourselves: repository attributes can otherwise
    # label source as binary or hide text through a custom diff driver.
    diff = "".join(
        difflib.unified_diff(
            before.splitlines(True),
            current.splitlines(True),
            fromfile=f"a/{change.base_path}",
            tofile=f"b/{change.path}",
        )
    )
    findings = detect_security_regressions(
        diff,
        str(context.root / change.base_path),
        old_source=before,
        new_source=current,
        project_root=context.root,
    )
    current_path = str(context.root / change.path)
    return [
        {**finding, "file": current_path, "basename": Path(current_path).name}
        for finding in findings
    ]
