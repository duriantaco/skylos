from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

from skylos.analysis.errors import analysis_error_payload
from skylos.core.safe_cache_io import (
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
    data = handle.read(max_file_bytes + 1)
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
    check_source_file_size(path, max_file_bytes)
    # Latin-1 keeps a one-to-one mapping from raw bytes to characters so the
    # guarded reader counts bytes even when the destination decoder is lossy.
    read_options = {
        "max_bytes": max_file_bytes or None,
        "encoding": "latin-1",
        "newline": "",
    }
    if project_root is None:
        raw = read_text_no_symlink(path, **read_options)
    else:
        raw = read_project_text_no_symlink(project_root, path, **read_options)
    if raw is None:
        # A file can grow after the initial stat. The descriptor read still
        # enforces the limit, and a fresh stat classifies an oversized file.
        check_source_file_size(path, max_file_bytes)
        return None
    if encoding == "latin-1":
        text = raw
    else:
        try:
            text = raw.encode("latin-1").decode(encoding, errors)
        except UnicodeError:
            return None
    if newline is None:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text
