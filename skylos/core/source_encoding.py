"""Deterministic decoding for JavaScript and TypeScript source files."""

from codecs import BOM_UTF8, BOM_UTF16_BE, BOM_UTF16_LE
from pathlib import Path

from skylos.core.safe_cache_io import read_project_text_no_symlink, read_text_no_symlink

ECMASCRIPT_SOURCE_SUFFIXES = frozenset(
    {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
)


def decode_ecmascript_source(data: bytes) -> str:
    """Decode source without dropping bytes or relying on the process locale."""
    if data.startswith(BOM_UTF8):
        text = data.decode("utf-8-sig")
    elif data.startswith((BOM_UTF16_LE, BOM_UTF16_BE)):
        text = data.decode("utf-16")
    else:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("cp1252")

    if "\0" in text:
        raise UnicodeError("JavaScript/TypeScript source contains a NUL character")
    return text


def read_ecmascript_source_no_symlink(
    path: str | Path,
    *,
    max_bytes: int,
    project_root: str | Path | None = None,
) -> str | None:
    """Read guarded source with its original line endings.

    Return None for an unavailable read. Unsupported encoding raises UnicodeError.
    """
    # Latin-1 with no newline translation transports bytes through the bounded
    # readers unchanged, so the source decoder sees the same bytes as Git.
    if project_root is None:
        byte_text = read_text_no_symlink(
            path, max_bytes=max_bytes, encoding="latin-1", newline=""
        )
    else:
        byte_text = read_project_text_no_symlink(
            project_root, path, max_bytes=max_bytes, encoding="latin-1", newline=""
        )
    if byte_text is None:
        return None
    return decode_ecmascript_source(byte_text.encode("latin-1"))
