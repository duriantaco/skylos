from __future__ import annotations

import hashlib
import os
import stat
import threading
import time
from collections import deque
from contextlib import contextmanager
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from skylos.core.grep_verify_common import _ALL_SOURCE_GLOBS, _GREP_EXCLUDE_DIRS

# Legacy identifiers remain importable, but GrepCache never reads or writes them.
CACHE_DIR = ".skylos/cache"
CACHE_FILE = "grep_results.json"
MAX_ENTRIES = 10_000
MAX_RESULT_CHARS = 5 * 1024 * 1024
HASH_BYTES = 64 * 1024
_FILE_HASH_CACHE_MAX = 4096
_MAX_TSCONFIG_EXTENDS_FILES = 2048
_MAX_TSCONFIG_BYTES = 1_000_000
_FILE_HASH_LOCK = threading.Lock()
_FILE_HASH_CACHE: dict[tuple[str, int, int, int, int], str] = {}
_TSCONFIG_EXTENDS_CACHE: dict[tuple[str, int, int, int, int], tuple[str, ...]] = {}

_EVIDENCE_SUFFIXES = frozenset(
    {
        glob[1:].lower()
        for glob in _ALL_SOURCE_GLOBS
        if glob.startswith("*.") and "*" not in glob[2:]
    }
    | {".html", ".htm"}
)
_EVIDENCE_EXACT_NAMES = frozenset({"package.json", "tsconfig.json", "jsconfig.json"})
_EXCLUDE_DIR_EXACT = frozenset(pat for pat in _GREP_EXCLUDE_DIRS if "*" not in pat)
_EXCLUDE_DIR_PATTERNS = tuple(pat for pat in _GREP_EXCLUDE_DIRS if "*" in pat)


def file_content_hash(file_path: str | Path) -> str:
    path = Path(file_path)
    try:
        stat = path.stat()
        size = stat.st_size
        cache_key = (
            os.path.realpath(path),
            stat.st_ino,
            stat.st_mtime_ns,
            stat.st_ctime_ns,
            size,
        )
        with _FILE_HASH_LOCK:
            cached = _FILE_HASH_CACHE.get(cache_key)
        if cached is not None:
            return cached
        h = hashlib.sha256()
        h.update(str(size).encode())
        with open(
            path, "rb"
        ) as f:  # skylos: ignore[SKY-D215] analyzer hashes discovered files
            while chunk := f.read(HASH_BYTES):
                h.update(chunk)
        digest = h.hexdigest()[:16]
        with _FILE_HASH_LOCK:
            if len(_FILE_HASH_CACHE) >= _FILE_HASH_CACHE_MAX:
                _FILE_HASH_CACHE.clear()
            _FILE_HASH_CACHE[cache_key] = digest
        return digest
    except (OSError, IOError):
        return ""


def _resolve_repository_root(project_root: str | Path) -> Path | None:
    try:
        root = Path(project_root).resolve(strict=True)
    except OSError:
        return None
    if root.is_file():
        root = root.parent
    if not root.is_dir():
        return None
    return root


def _is_repo_evidence_filename(filename: str) -> bool:
    return _is_stat_evidence_filename(filename) or any(
        fnmatch(filename, pattern) for pattern in _ALL_SOURCE_GLOBS
    )


def _append_inherited_evidence(
    seed_configs: list[Path],
    root: Path,
    seen_rel: set[str],
    evidence_files: list[tuple[str, Path]],
) -> bool:
    discovered, truncated = _collect_inherited_tsconfigs(seed_configs, root)
    if truncated:
        return False
    for rel, path in discovered:
        if rel not in seen_rel:
            seen_rel.add(rel)
            evidence_files.append((rel, path))
    return True


def _collect_dir_evidence_files(
    directory_path: Path,
    filenames: list[str],
    root: Path,
    state: tuple[set[str], list[tuple[str, Path]], list[Path]],
) -> None:
    seen_rel, evidence_files, seed_configs = state
    for filename in filenames:
        if not _is_repo_evidence_filename(filename):
            continue
        path = directory_path / filename
        if path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        seen_rel.add(rel)
        evidence_files.append((rel, path))
        if _is_ts_js_config_filename(filename):
            seed_configs.append(path)


def _collect_repository_evidence_files(
    root: Path,
) -> list[tuple[str, Path]] | None:
    evidence_files: list[tuple[str, Path]] = []
    seen_rel: set[str] = set()
    seed_configs: list[Path] = []
    state = (seen_rel, evidence_files, seed_configs)

    try:
        for directory, dirnames, filenames in os.walk(root, followlinks=False):
            directory_path = Path(directory)
            dirnames[:] = sorted(
                name
                for name in dirnames
                if not _is_excluded_dir_name(name)
                and not (directory_path / name).is_symlink()
            )
            _collect_dir_evidence_files(directory_path, filenames, root, state)
        if seed_configs and not _append_inherited_evidence(
            seed_configs, root, seen_rel, evidence_files
        ):
            return None
    except (OSError, ValueError):
        return None
    return evidence_files


def _update_digest_from_evidence_file(
    digest: Any,
    path: Path,
) -> None:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(  # skylos: ignore[SKY-D215] in-root grep evidence
            path, flags
        )
        with os.fdopen(fd, "rb") as evidence_file:
            while chunk := evidence_file.read(64 * 1024):
                digest.update(chunk)
    except OSError:
        digest.update(b"\0<unreadable>")


def repository_evidence_fingerprint(project_root: str | Path) -> str | None:
    """Hash every file that can contribute repository-wide grep evidence."""
    root = _resolve_repository_root(project_root)
    if root is None:
        return None
    evidence_files = _collect_repository_evidence_files(root)
    if evidence_files is None:
        return None

    digest = hashlib.sha256(b"skylos-grep-evidence-v1\0")
    for relative_path, path in sorted(evidence_files):
        encoded_path = relative_path.encode("utf-8", errors="surrogateescape")
        digest.update(len(encoded_path).to_bytes(8, "big"))
        digest.update(encoded_path)
        _update_digest_from_evidence_file(digest, path)
        digest.update(b"\0")

    digest.update(len(evidence_files).to_bytes(8, "big"))
    return digest.hexdigest()[:20]


def _make_key(
    strategy: str,
    simple_name: str,
    full_name: str,
    finding_type: str,
    content_hash: str,
    *,
    file_path: str = "",
    line: int | str | None = None,
    scope: str = "",
) -> str:
    key = f"{strategy}:{simple_name}:{full_name}:{finding_type}:{content_hash}"
    if file_path:
        key += f":file:{file_path}"
    if line not in (None, ""):
        key += f":line:{line}"
    if scope:
        key += f":scope:{scope}"
    return key


def _is_excluded_dir_name(name: str) -> bool:
    return name in _EXCLUDE_DIR_EXACT or any(
        fnmatch(name, pattern) for pattern in _EXCLUDE_DIR_PATTERNS
    )


def _is_ts_js_config_filename(name: str) -> bool:
    lower = name.lower()
    if lower in {"tsconfig.json", "jsconfig.json"}:
        return True
    return lower.endswith(".json") and (
        lower.startswith("tsconfig.") or lower.startswith("jsconfig.")
    )


def _is_stat_evidence_filename(name: str) -> bool:
    lower = name.lower()
    if lower in _EVIDENCE_EXACT_NAMES or _is_ts_js_config_filename(lower):
        return True
    dot = lower.rfind(".")
    return dot != -1 and lower[dot:] in _EVIDENCE_SUFFIXES


def _extract_extends_specs(raw: object) -> tuple[str, ...]:
    extends = raw.get("extends") if isinstance(raw, dict) else None
    if isinstance(extends, str):
        return (extends,) if extends else ()
    if isinstance(extends, list):
        return tuple(item for item in extends if isinstance(item, str) and item)
    return ()


def _read_tsconfig_extends(config_path: Path) -> tuple[str, ...]:
    try:
        st = config_path.lstat()
    except OSError:
        return ()
    if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_TSCONFIG_BYTES:
        return ()
    cache_key = (str(config_path), st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)
    with _FILE_HASH_LOCK:
        if (cached := _TSCONFIG_EXTENDS_CACHE.get(cache_key)) is not None:
            return cached
    from skylos.visitors.languages.typescript.workspace import _load_jsonc

    specs = _extract_extends_specs(_load_jsonc(config_path))
    with _FILE_HASH_LOCK:
        if len(_TSCONFIG_EXTENDS_CACHE) >= _FILE_HASH_CACHE_MAX:
            _TSCONFIG_EXTENDS_CACHE.clear()
        _TSCONFIG_EXTENDS_CACHE[cache_key] = specs
    return specs


def _resolve_in_root_extends_target(
    base_dir: Path, spec: str, root: Path
) -> tuple[str, Path] | None:
    from skylos.visitors.languages.typescript.resolve import _resolve_extends_path

    candidate_str = _resolve_extends_path(str(base_dir), spec)
    if candidate_str is None:
        return None
    try:
        candidate = Path(candidate_str)
        if candidate.is_symlink():
            return None
        resolved = candidate.resolve(strict=True)
        rel = resolved.relative_to(root)
        curr = root
        for part in rel.parts:
            curr = curr / part
            if curr.is_symlink():
                return None
        return (rel.as_posix(), resolved) if resolved.is_file() else None
    except (OSError, ValueError):
        return None


def _seed_visited_paths(seed_configs: list[Path]) -> set[Path]:
    visited: set[Path] = set()
    for seed in seed_configs:
        try:
            visited.add(seed.resolve(strict=True))
        except OSError:
            continue
    return visited


def _expand_config_extends(
    curr: Path,
    root: Path,
    visited: set[Path],
    discovered: list[tuple[str, Path]],
    queue: deque[Path],
) -> bool:
    for spec in _read_tsconfig_extends(curr):
        target = _resolve_in_root_extends_target(curr.parent, spec, root)
        if target is None or target[1] in visited:
            continue
        if len(discovered) >= _MAX_TSCONFIG_EXTENDS_FILES:
            return True
        visited.add(target[1])
        discovered.append(target)
        queue.append(target[1])
    return False


def _collect_inherited_tsconfigs(
    seed_configs: list[Path], root: Path
) -> tuple[list[tuple[str, Path]], bool]:
    queue: deque[Path] = deque(seed_configs)
    visited = _seed_visited_paths(seed_configs)
    discovered: list[tuple[str, Path]] = []
    while queue:
        if _expand_config_extends(queue.popleft(), root, visited, discovered, queue):
            return discovered, True
    return discovered, False


def _scan_stat_directory(
    directory: str,
    prefix: str,
    entries: list[tuple[str, int, int, int, int]],
    stack: list[tuple[str, str]],
    seed_configs: list[Path],
) -> None:
    with os.scandir(directory) as iterator:
        for entry in iterator:
            if entry.is_symlink():
                continue
            name = entry.name
            if entry.is_dir(follow_symlinks=False):
                if not _is_excluded_dir_name(name):
                    stack.append((entry.path, f"{prefix}{name}/"))
            elif entry.is_file(follow_symlinks=False) and _is_stat_evidence_filename(
                name
            ):
                st = entry.stat(follow_symlinks=False)
                entries.append(
                    (
                        f"{prefix}{name}",
                        st.st_ino,
                        st.st_size,
                        st.st_mtime_ns,
                        st.st_ctime_ns,
                    )
                )
                if _is_ts_js_config_filename(name):
                    seed_configs.append(Path(entry.path))


def _repository_stat_fingerprint(root: Path) -> str | None:
    entries: list[tuple[str, int, int, int, int]] = []
    stack: list[tuple[str, str]] = [(str(root), "")]
    seed_configs: list[Path] = []
    try:
        while stack:
            directory, prefix = stack.pop()
            _scan_stat_directory(directory, prefix, entries, stack, seed_configs)
        if seed_configs:
            seen_rel = {item[0] for item in entries}
            discovered, truncated = _collect_inherited_tsconfigs(seed_configs, root)
            if truncated:
                return None
            for rel_path, target_path in discovered:
                if rel_path not in seen_rel:
                    seen_rel.add(rel_path)
                    st = target_path.lstat()
                    entries.append((rel_path, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))
    except OSError:
        return None
    entries.sort()
    digest = hashlib.sha256(
        b"c521ad4ce36d34e54947131e\0" + os.fsencode(root) + b"\0"
    )
    for rel_path, ino, size, mtime_ns, ctime_ns in entries:
        digest.update(rel_path.encode("utf-8", errors="surrogateescape"))
        digest.update(f"\0{ino}:{size}:{mtime_ns}:{ctime_ns}\0".encode("ascii"))
    return digest.hexdigest()[:20]


class GrepCache:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, dict[str, Any]] = {}
        self._result_chars = 0
        self._repository_fingerprint: str | None = None
        self._fingerprint_root: Path | None = None
        self._snapshot_pin_depth = 0

    @contextmanager
    def pin_repository_snapshot(self):
        with self._lock:
            self._snapshot_pin_depth += 1
        try:
            yield
        finally:
            with self._lock:
                self._snapshot_pin_depth = max(0, self._snapshot_pin_depth - 1)

    def _refresh_repository_state(self) -> None:
        with self._lock:
            root = self._fingerprint_root
            if root is None or self._snapshot_pin_depth > 0:
                return
        fresh = _repository_stat_fingerprint(root)
        with self._lock:
            if self._fingerprint_root != root:
                return
            if fresh != self._repository_fingerprint:
                self._entries.clear()
                self._result_chars = 0
                self._repository_fingerprint = fresh

    @property
    def repository_fingerprint(self) -> str | None:
        self._refresh_repository_state()
        with self._lock:
            return self._repository_fingerprint

    @property
    def repository_root(self) -> Path | None:
        with self._lock:
            return self._fingerprint_root

    def bind_repository(self, project_root: str | Path) -> str | None:
        try:
            root = Path(project_root).resolve(strict=True)
        except OSError:
            with self._lock:
                self._entries.clear()
                self._result_chars = 0
                self._fingerprint_root = None
                self._repository_fingerprint = None
            return None
        if root.is_file():
            root = root.parent

        fresh = _repository_stat_fingerprint(root)
        with self._lock:
            if self._fingerprint_root is not None and (
                self._fingerprint_root != root
                or self._repository_fingerprint != fresh
            ):
                self._entries.clear()
                self._result_chars = 0
            self._fingerprint_root = root
            self._repository_fingerprint = fresh
            return fresh

    def get(self, key: str) -> list[str] | None:
        self._refresh_repository_state()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            entry["last_access"] = time.time()
            return list(entry["results"])

    def put(self, key: str, results: list[str]) -> None:
        stored_results = list(results)
        if not all(isinstance(result, str) for result in stored_results):
            return
        result_chars = sum(len(result) for result in stored_results)
        if result_chars > MAX_RESULT_CHARS:
            return
        self._refresh_repository_state()
        with self._lock:
            previous = self._entries.pop(key, None)
            if previous is not None:
                self._result_chars -= previous["result_chars"]
            self._entries[key] = {
                "results": stored_results,
                "result_chars": result_chars,
                "last_access": time.time(),
                "created": time.time(),
            }
            self._result_chars += result_chars
            self._evict_if_needed()

    def _evict_if_needed(self) -> None:
        if (
            len(self._entries) <= MAX_ENTRIES
            and self._result_chars <= MAX_RESULT_CHARS
        ):
            return
        sorted_keys = sorted(
            self._entries.keys(),
            key=lambda k: self._entries[k].get("last_access", 0),
        )
        for key in sorted_keys:
            if (
                len(self._entries) <= MAX_ENTRIES
                and self._result_chars <= MAX_RESULT_CHARS
            ):
                break
            removed = self._entries.pop(key)
            self._result_chars -= removed["result_chars"]

    def invalidate_by_hash(self, content_hash: str) -> int:
        with self._lock:
            to_remove = [k for k in self._entries if content_hash in k]
            for k in to_remove:
                removed = self._entries.pop(k)
                self._result_chars -= removed["result_chars"]
            return len(to_remove)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._result_chars = 0

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._entries)

    def load(self, project_root: str | Path) -> None:
        """Bind a process-local namespace without reading repository state."""
        self.bind_repository(project_root)

    def save(self, project_root: str | Path) -> None:
        """Keep grep results process-local; project directories are untrusted."""
        del project_root

    def cached_search(
        self,
        strategy: str,
        finding: dict,
        content_hash: str,
        search_fn: Any,
    ) -> list[str]:
        simple_name = finding.get("simple_name", finding.get("name", ""))
        full_name = finding.get("full_name", "")
        finding_type = finding.get("type", "")
        file_path = str(finding.get("file", "") or "")
        line = finding.get("line")

        key = _make_key(
            strategy,
            simple_name,
            full_name,
            finding_type,
            content_hash,
            file_path=file_path,
            line=line,
        )
        cached = self.get(key)
        if cached is not None:
            return cached

        results = search_fn()
        self.put(key, results)
        return results
