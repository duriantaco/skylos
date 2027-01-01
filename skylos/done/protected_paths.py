"""Protected path parsing, audit accounting, and indexed matching for Done."""

from __future__ import annotations

import hashlib
import io
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass

from skylos.done.protected_matcher import (
    ProtectedPathMatcher,
    build_matcher,
    is_glob_pattern,
)

# Skylos's own settings and the agent hook files that run it. Not all of
# .claude/ or .cursor/: skills and rules there are ordinary project files.
DEFAULT_PROTECTED_PATHS = (
    ".skylos/",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/hooks.json",
    ".codex/config.toml",
    ".cursor/hooks.json",
)

DEFAULT_MAX_PROTECTED_PATHS = 10_000
MIN_PROTECTED_PATHS_LIMIT = 1
# Leave room for a million manifest entries alongside the usual inline budget.
MAX_PROTECTED_PATHS_LIMIT = 1_000_000 + DEFAULT_MAX_PROTECTED_PATHS
MAX_PROTECTED_GLOBS = 1_000
MAX_PROTECTED_PATHS_FILE_BYTES = 128 * 1024 * 1024
MAX_OMITTED_PATHS_IN_RECEIPT = 100
MAX_PROTECTED_REASONS = 20
_MAX_INVALID_PROBLEMS = 10

_SOURCE_INLINE = "protected_paths"
_SOURCE_EXTRA = "extra_protected_paths"
_SOURCE_MANIFEST = "protected_paths_file"
_SHA256_PREFIX = "sha256:"
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


@dataclass(frozen=True)
class ProtectedPathsAudit:
    limit: int = DEFAULT_MAX_PROTECTED_PATHS
    glob_limit: int = MAX_PROTECTED_GLOBS
    manifest_file: str | None = None
    manifest_digest: str | None = None
    config_file: str | None = None
    complete: bool = True
    requested_count: int = len(DEFAULT_PROTECTED_PATHS)
    effective_count: int = len(DEFAULT_PROTECTED_PATHS)
    omitted_count: int = 0
    invalid_count: int = 0
    omitted_paths: tuple[str, ...] = ()
    omitted_truncated: int = 0
    omitted_digest: str | None = None
    reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProtectedPathsBundle:
    inline_patterns: tuple[str, ...]
    audit: ProtectedPathsAudit
    matcher: ProtectedPathMatcher


def _normalize_segments(path: str) -> str:
    from posixpath import normpath

    # Never let normpath discard evidence of a parent reference.
    if re.search(r"(?:^|/)\.\.(?:/|$)", path):
        return ""
    name = normpath(path)
    if name == ".":
        return ""
    return name + "/" if path.endswith(("/", "/.")) else name


def _canonical_relative_path(path: str) -> str | None:
    """Match Git's path spelling while retaining the directory-prefix marker."""
    if path.startswith("/"):
        return None
    if path.startswith(".") or "/." in path or "//" in path:
        path = _normalize_segments(path)
    if not path or _WINDOWS_DRIVE_RE.match(path):
        return None
    return path


def normalize_protected_entry(raw: str, *, allow_globs: bool) -> str | None:
    if _CONTROL_RE.search(raw):
        return None
    if allow_globs:
        # Inline patterns have historically accepted padding and Windows paths.
        raw = raw.strip().replace("\\", "/")
    elif "\\" in raw or "*" in raw or "?" in raw:
        return None
    return _canonical_relative_path(raw)


def normalize_manifest_path(
    value, problems: list[str], reasons: list[str]
) -> str | None:
    from skylos.done.base import is_runtime_path

    if value is None:
        return None
    if not isinstance(value, str):
        message = f"{_SOURCE_MANIFEST} must be a repository-relative path"
        problems.append(message)
        reasons.append(message)
        return None
    path = normalize_protected_entry(value, allow_globs=False)
    if not path or path.startswith("~") or path.endswith("/"):
        message = (
            f"{_SOURCE_MANIFEST} {value!r} must be a file path inside the repository"
        )
    elif is_runtime_path(path):
        message = f"{_SOURCE_MANIFEST} {path!r} is excluded as Skylos runtime state"
    else:
        return path
    problems.append(message)
    reasons.append(message)
    return None


def parse_max_protected_paths(value, problems: list[str], reasons: list[str]) -> int:
    if value is None:
        return DEFAULT_MAX_PROTECTED_PATHS
    if isinstance(value, bool) or not isinstance(value, int):
        message = "max_protected_paths must be a whole number"
        problems.append(message)
        reasons.append(message)
        return DEFAULT_MAX_PROTECTED_PATHS
    if value < MIN_PROTECTED_PATHS_LIMIT or value > MAX_PROTECTED_PATHS_LIMIT:
        message = (
            f"max_protected_paths must be between {MIN_PROTECTED_PATHS_LIMIT} "
            f"and {MAX_PROTECTED_PATHS_LIMIT}"
        )
        problems.append(message)
        reasons.append(message)
        return min(max(value, MIN_PROTECTED_PATHS_LIMIT), MAX_PROTECTED_PATHS_LIMIT)
    return value


def unreadable_policy(reason: str, config_file: str | None) -> ProtectedPathsBundle:
    return ProtectedPathsBundle(
        inline_patterns=DEFAULT_PROTECTED_PATHS,
        audit=ProtectedPathsAudit(
            config_file=config_file,
            complete=False,
            reasons=(reason,),
        ),
        matcher=build_matcher(DEFAULT_PROTECTED_PATHS),
    )


def _digest_entry(path: str) -> bytes:
    return path.encode("utf-8") + b"\0"


def omitted_paths_digest(paths: Iterable[str]) -> str | None:
    """Hash a complete receipt sample in the same order as the policy reader."""
    data = b"".join(map(_digest_entry, paths))
    return _SHA256_PREFIX + hashlib.sha256(data).hexdigest() if data else None


class _OmissionTracker:
    """Streaming digest and bounded sample for omitted protected entries."""

    def __init__(self) -> None:
        self.seen: set[str] = set()
        self.sample: list[str] = []
        self.hasher = hashlib.sha256()
        self.count = 0
        self.by_limit = 0
        self.by_glob_limit = 0
        self.sources: list[str] = []

    def record(self, path: str, *, by_glob: bool, source: str) -> None:
        self.seen.add(path)
        self.count += 1
        if by_glob:
            self.by_glob_limit += 1
        else:
            self.by_limit += 1
            if source not in self.sources:
                self.sources.append(source)
        self.hasher.update(_digest_entry(path))
        if len(self.sample) < MAX_OMITTED_PATHS_IN_RECEIPT:
            self.sample.append(path)

    def digest(self) -> str | None:
        return _SHA256_PREFIX + self.hasher.hexdigest() if self.count else None


class _ProtectedAccumulator:
    """Bounded deduplicating accumulator for inline patterns and manifest paths."""

    def __init__(self, limit: int, glob_limit: int) -> None:
        self.limit = limit
        self.glob_limit = glob_limit
        self.inline_effective: list[str] = []
        self.inline_seen: set[str] = set()
        self.manifest_exact: set[str] = set()
        self.manifest_dir: set[str] = set()
        self.omitted = _OmissionTracker()
        self.effective_count = 0
        self.glob_count = 0
        self.invalid_count = 0
        self.invalid_manifest_globs = 0

    def add_inline(self, raw: str, problems: list[str], *, source: str) -> None:
        path = normalize_protected_entry(raw, allow_globs=True)
        if path is None:
            self._record_invalid(raw, problems, from_manifest=False)
            return
        if path in self.inline_seen or path in self.omitted.seen:
            return
        if self.effective_count >= self.limit:
            self.omitted.record(path, by_glob=False, source=source)
            return
        if is_glob_pattern(path):
            if self.glob_count >= self.glob_limit:
                self.omitted.record(path, by_glob=True, source=source)
                return
            self.glob_count += 1
        self.inline_seen.add(path)
        self.inline_effective.append(path)
        self.effective_count += 1

    def _add_valid_manifest_path(self, path: str) -> None:
        is_dir = path[-1] == "/"
        target = self.manifest_dir if is_dir else self.manifest_exact
        if path in target or path in self.omitted.seen:
            return
        if path in self.inline_seen:
            if not is_dir and "[" in path:
                target.add(path)
            return
        if self.effective_count >= self.limit:
            self.omitted.record(path, by_glob=False, source=_SOURCE_MANIFEST)
            return
        target.add(path)
        self.effective_count += 1

    def add_manifest_line(self, raw: str, problems: list[str]) -> None:
        if not raw:
            return
        path = normalize_protected_entry(raw, allow_globs=False)
        if path is None:
            self._record_invalid(
                raw,
                problems,
                from_manifest=True,
                wildcard=("*" in raw or "?" in raw),
            )
            return
        self._add_valid_manifest_path(path)

    def _record_invalid(
        self,
        raw: str,
        problems: list[str],
        *,
        from_manifest: bool,
        wildcard: bool = False,
    ) -> None:
        self.invalid_count += 1
        if from_manifest and wildcard:
            self.invalid_manifest_globs += 1
        if self.invalid_count > _MAX_INVALID_PROBLEMS:
            return
        display = raw if len(raw) <= 256 else raw[:255] + "…"
        if from_manifest and wildcard:
            problems.append(
                f"{_SOURCE_MANIFEST} entry {display!r} ignored (literal paths and dir/ prefixes only)"
            )
        elif from_manifest:
            problems.append(f"{_SOURCE_MANIFEST} entry {display!r} ignored")
        else:
            problems.append(f"protected path {display!r} ignored")


def _path_list(
    table: Mapping, key: str, problems: list[str], reasons: list[str]
) -> list[str] | None:
    value = table.get(key)
    if value is not None and (
        not isinstance(value, list) or not all(isinstance(p, str) for p in value)
    ):
        message = f"{key} must be a list of strings"
        problems.append(message)
        reasons.append(message)
        return None
    return value


def _load_manifest(
    acc: _ProtectedAccumulator,
    manifest_file: str,
    read_manifest: Callable[[str], tuple[bytes | None, str | None]] | None,
    problems: list[str],
    reasons: list[str],
) -> str | None:
    if read_manifest is None:
        data, error = None, f"{_SOURCE_MANIFEST} requires a base repository reader"
    else:
        data, error = read_manifest(manifest_file)
    if error is not None or data is None:
        message = (
            error
            or f"{_SOURCE_MANIFEST} {manifest_file!r} was not found at the base commit"
        )
        problems.append(message)
        reasons.append(message)
        return None
    digest = _SHA256_PREFIX + hashlib.sha256(data).hexdigest()
    # Only LF and CRLF delimit records. str.splitlines also splits valid text
    # at other control characters and allocates every record at once.
    try:
        with io.TextIOWrapper(
            io.BytesIO(data), encoding="utf-8-sig", newline="\n"
        ) as lines:
            for line in lines:
                acc.add_manifest_line(
                    line.removesuffix("\r\n").removesuffix("\n"), problems
                )
    except UnicodeDecodeError:
        message = f"{_SOURCE_MANIFEST} {manifest_file!r} is not valid UTF-8"
        problems.append(message)
        reasons.append(message)
    return digest


def _append_summary_reasons(
    acc: _ProtectedAccumulator,
    problems: list[str],
    reasons: list[str],
    *,
    manifest_file: str | None,
) -> None:
    if acc.invalid_count > _MAX_INVALID_PROBLEMS:
        extra_invalid = acc.invalid_count - _MAX_INVALID_PROBLEMS
        problems.append(
            f"... and {extra_invalid} more invalid protected path entry/entries ignored"
        )
    if acc.invalid_count:
        if acc.invalid_manifest_globs:
            reasons.append(
                f"{acc.invalid_count} invalid protected path entry/entries ignored "
                f"({_SOURCE_MANIFEST} accepts literal paths and dir/ prefixes only)"
            )
        else:
            reasons.append(
                f"{acc.invalid_count} invalid protected path entry/entries could not be evaluated"
            )
    requested = acc.effective_count + acc.omitted.count
    if acc.omitted.by_limit:
        names = [
            f"{_SOURCE_MANIFEST} ({manifest_file})"
            if src == _SOURCE_MANIFEST and manifest_file
            else src
            for src in acc.omitted.sources
        ]
        source = ", ".join(names) or _SOURCE_INLINE
        message = (
            f"{source} truncated: {requested} unique protected paths requested, "
            f"limit is {acc.limit} ({acc.omitted.by_limit} omitted)"
        )
        problems.append(message)
        reasons.append(message)
    if acc.omitted.by_glob_limit:
        message = (
            f"protected glob patterns truncated: limit is {acc.glob_limit} "
            f"({acc.omitted.by_glob_limit} glob pattern(s) omitted)"
        )
        problems.append(message)
        reasons.append(message)


def _build_audit(
    acc: _ProtectedAccumulator,
    reasons: list[str],
    *,
    manifest_file: str | None,
    manifest_digest: str | None,
    config_file: str | None,
) -> ProtectedPathsAudit:
    omitted_sample = tuple(acc.omitted.sample)
    requested_count = acc.effective_count + acc.omitted.count
    complete = not reasons and acc.omitted.count == 0 and acc.invalid_count == 0
    return ProtectedPathsAudit(
        limit=acc.limit,
        glob_limit=acc.glob_limit,
        manifest_file=manifest_file,
        manifest_digest=manifest_digest,
        config_file=config_file,
        complete=complete,
        requested_count=requested_count,
        effective_count=acc.effective_count,
        omitted_count=acc.omitted.count,
        invalid_count=acc.invalid_count,
        omitted_paths=omitted_sample,
        omitted_truncated=max(0, acc.omitted.count - len(omitted_sample)),
        omitted_digest=acc.omitted.digest(),
        reasons=tuple(reasons[:MAX_PROTECTED_REASONS]),
    )


def parse_protected_paths(
    table: Mapping,
    problems: list[str],
    *,
    read_manifest: Callable[[str], tuple[bytes | None, str | None]] | None = None,
    config_file: str | None = None,
) -> ProtectedPathsBundle:
    reasons: list[str] = []
    limit = parse_max_protected_paths(
        table.get("max_protected_paths"), problems, reasons
    )
    base = _path_list(table, _SOURCE_INLINE, problems, reasons)
    if base is None:
        base = list(DEFAULT_PROTECTED_PATHS)
    extra = _path_list(table, _SOURCE_EXTRA, problems, reasons) or []
    manifest_file = normalize_manifest_path(
        table.get(_SOURCE_MANIFEST), problems, reasons
    )

    acc = _ProtectedAccumulator(limit=limit, glob_limit=MAX_PROTECTED_GLOBS)
    for raw in base:
        acc.add_inline(raw, problems, source=_SOURCE_INLINE)
    for raw in extra:
        acc.add_inline(raw, problems, source=_SOURCE_EXTRA)

    manifest_digest: str | None = None
    if manifest_file is not None:
        manifest_digest = _load_manifest(
            acc, manifest_file, read_manifest, problems, reasons
        )

    _append_summary_reasons(acc, problems, reasons, manifest_file=manifest_file)
    inline_tuple = tuple(acc.inline_effective)
    manifest_exact = frozenset(acc.manifest_exact)
    manifest_dir = frozenset(acc.manifest_dir)
    audit = _build_audit(
        acc,
        reasons,
        manifest_file=manifest_file,
        manifest_digest=manifest_digest,
        config_file=config_file,
    )
    return ProtectedPathsBundle(
        inline_patterns=inline_tuple,
        audit=audit,
        matcher=build_matcher(inline_tuple, manifest_exact, manifest_dir),
    )
