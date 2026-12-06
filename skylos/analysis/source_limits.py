from __future__ import annotations

import os
import stat
import sys
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from skylos.analysis.errors import analysis_error_payload
from skylos.core.safe_cache_io import (
    read_at_most,
    read_project_text_no_symlink,
    read_text_no_symlink,
)

DEFAULT_MAX_FILE_BYTES = 2_000_000
MAX_FILE_BYTES_LIMIT = sys.maxsize - 1


class SourceFileTooLarge(OSError):
    """A regular source file exceeded the scan's byte limit."""

    def __init__(self, size_bytes: int, limit_bytes: int):
        self.size_bytes = size_bytes
        self.limit_bytes = limit_bytes
        super().__init__(
            f"Source file is {size_bytes:,} bytes and exceeds the "
            f"{limit_bytes:,}-byte scan limit"
        )


def resolve_max_file_bytes(
    max_file_bytes: int | None = None, *, default_bytes: int = DEFAULT_MAX_FILE_BYTES
) -> int:
    if max_file_bytes is not None:
        limit = int(max_file_bytes)
        if not 0 <= limit <= MAX_FILE_BYTES_LIMIT:
            raise ValueError(
                f"max_file_bytes must be non-negative and at most {MAX_FILE_BYTES_LIMIT}"
            )
        return limit
    try:
        limit = int(os.environ["SKYLOS_MAX_FILE_BYTES"])
    except (KeyError, ValueError):
        return default_bytes
    return limit if 0 <= limit <= MAX_FILE_BYTES_LIMIT else default_bytes


def check_source_file_size(path: str | Path, max_file_bytes: int) -> None:
    if not max_file_bytes:
        return
    try:
        metadata = os.lstat(path)
    except OSError:
        return
    if stat.S_ISREG(metadata.st_mode) and metadata.st_size > max_file_bytes:
        raise SourceFileTooLarge(metadata.st_size, max_file_bytes)


def read_bounded_bytes(handle, max_file_bytes: int) -> bytes:
    """Read an open binary source, raising when it exceeds the byte limit."""
    if not max_file_bytes:
        return handle.read()
    data = read_at_most(handle, max_file_bytes + 1)
    if len(data) > max_file_bytes:
        size = max(len(data), os.fstat(handle.fileno()).st_size)
        raise SourceFileTooLarge(size, max_file_bytes)
    return data


def file_size_error(path: str | Path, error: SourceFileTooLarge) -> dict:
    return {
        **analysis_error_payload(path, error, kind="file_too_large"),
        "size_bytes": error.size_bytes,
        "max_file_bytes": error.limit_bytes,
    }


def partition_source_files(files, max_file_bytes: int) -> tuple[list, list[dict]]:
    if not max_file_bytes:
        return files, []
    accepted, errors = [], []
    for path in files:
        try:
            check_source_file_size(path, max_file_bytes)
        except SourceFileTooLarge as error:
            errors.append(file_size_error(path, error))
        else:
            accepted.append(path)
    return accepted, errors


def _read_latin1_source(path, max_file_bytes, project_root) -> str | None:
    check_source_file_size(path, max_file_bytes)
    # Latin-1 keeps a one-to-one mapping from raw bytes to characters so the
    # guarded reader counts bytes even when the destination decoder is lossy.
    sizes = []
    read_options = {
        "max_bytes": max_file_bytes or None,
        "encoding": "latin-1",
        "newline": "",
        "too_large": sizes.append,
    }
    if project_root is None:
        raw = read_text_no_symlink(path, **read_options)
    else:
        raw = read_project_text_no_symlink(project_root, path, **read_options)
    if sizes:
        # The file grew after the first stat; the descriptor read saw it.
        raise SourceFileTooLarge(max(sizes), max_file_bytes)
    return raw


def read_source_bytes(
    path: str | Path, max_file_bytes: int, *, project_root: str | Path | None = None
) -> bytes | None:
    """Read a source's raw bytes under the limit and path guards of ``read_source_text``."""
    raw = _read_latin1_source(path, max_file_bytes, project_root)
    return None if raw is None else raw.encode("latin-1")


def read_source_text(
    path: str | Path,
    max_file_bytes: int,
    *,
    project_root: str | Path | None = None,
    encoding: str = "utf-8",
    errors: str = "strict",
    newline: str | None = None,
) -> str | None:
    """Enforce the source byte limit while preserving path guards."""
    raw = _read_latin1_source(path, max_file_bytes, project_root)
    if raw is None:
        return None
    if encoding == "latin-1":
        text = raw
    else:
        try:
            text = raw.encode("latin-1").decode(encoding, errors)
        except UnicodeError:
            return None
    return _translate_newlines(text, newline)


def _translate_newlines(text: str, newline: str | None) -> str:
    if newline is None:
        return text.replace("\r\n", "\n").replace("\r", "\n")
    return text


class _ScanReads:
    """The byte limit of the source being scanned and the first read past it."""

    __slots__ = ("limit", "overflow")

    def __init__(self, limit: int):
        self.limit = limit
        self.overflow: SourceFileTooLarge | None = None

    def exceeded(self, error: SourceFileTooLarge) -> None:
        if self.overflow is None:
            self.overflow = error


_scan_reads: ContextVar[_ScanReads | None] = ContextVar(
    "skylos_scan_reads", default=None
)


@contextmanager
def bounded_source_reads(max_file_bytes: int):
    """Hold the scanner reads in this block to ``max_file_bytes``.

    Language scanners catch their own read errors, so the yielded record
    keeps the first read that went past the limit for the caller to report.
    """
    reads = _ScanReads(max_file_bytes)
    token = _scan_reads.set(reads)
    try:
        yield reads
    finally:
        _scan_reads.reset(token)


def read_scanned_bytes(path: str | Path) -> bytes:
    """Read a scanner's own source, within the active scan byte limit."""
    reads = _scan_reads.get()
    with open(path, "rb") as handle:
        if reads is None:
            return handle.read()
        try:
            return read_bounded_bytes(handle, reads.limit)
        except SourceFileTooLarge as error:
            reads.exceeded(error)
            raise


def read_scanned_text(
    path: str | Path,
    *,
    encoding: str = "utf-8",
    errors: str = "strict",
    newline: str | None = None,
) -> str:
    """``read_scanned_bytes`` decoded like ``Path.read_text``."""
    text = read_scanned_bytes(path).decode(encoding, errors)
    return _translate_newlines(text, newline)


def read_scanned_text_no_symlink(
    path: str | Path,
    *,
    max_bytes: int,
    project_root: str | Path | None = None,
    encoding: str = "utf-8",
    errors: str = "strict",
    newline: str | None = None,
) -> str | None:
    """``read_text_no_symlink`` for a scanner's own source.

    The read also stops at the active scan byte limit. Like the scanner's own
    ``max_bytes``, going past it reads as None.
    """
    reads = _scan_reads.get()
    limit = max_bytes
    if reads is not None and reads.limit:
        limit = min(limit, reads.limit)
    try:
        return read_source_text(
            path,
            limit,
            project_root=project_root,
            encoding=encoding,
            errors=errors,
            newline=newline,
        )
    except SourceFileTooLarge as error:
        if reads is not None and limit == reads.limit:
            reads.exceeded(error)
        return None
