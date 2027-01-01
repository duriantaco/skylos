from functools import lru_cache
from pathlib import Path

from skylos.constants import SNIPPET_CONTEXT_LINES


__all__ = ["_resolve_snippet_path", "extract_snippet"]

_MAX_SNIPPET_FILE_BYTES = 2_000_000


def _resolve_snippet_path(file_abs, repo_root=None) -> Path | None:
    if not file_abs:
        return None
    try:
        raw_candidate = Path(file_abs)
        if raw_candidate.is_symlink():
            return None
        candidate = raw_candidate.resolve()
        if repo_root:
            root = Path(repo_root).resolve()
            try:
                candidate.relative_to(root)
            except ValueError:
                return None
        if not candidate.is_file():
            return None
        return candidate
    except OSError:
        return None


@lru_cache(maxsize=128)
def _cached_file_lines(path_str: str, _mtime_ns: int, _size: int) -> tuple[str, ...] | None:
    try:
        text = Path(path_str).read_text(encoding="utf-8", errors="ignore")
    except (OSError, UnicodeDecodeError):
        return None
    return tuple(text.splitlines())


def extract_snippet(
    file_abs: str | Path,
    line_number: int,
    context: int = SNIPPET_CONTEXT_LINES,
    repo_root: str | Path | None = None,
) -> str | None:
    safe_path = _resolve_snippet_path(file_abs, repo_root)
    if safe_path is None:
        return None
    try:
        st = safe_path.stat()
    except OSError:
        return None
    if st.st_size > _MAX_SNIPPET_FILE_BYTES:
        return None
    lines = _cached_file_lines(str(safe_path), st.st_mtime_ns, st.st_size)
    if lines is None:
        return None
    start = max(0, line_number - 1 - context)
    end = min(len(lines), line_number + context)
    return "\n".join(lines[start:end])
