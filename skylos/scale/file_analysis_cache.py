from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import os
import sqlite3
import stat
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from skylos.config import (
    CONFIG_FILE_ENV_VAR,
    POLICY_BASE_ENV_VAR,
    SYNCED_POLICY_ENV_VAR,
    _LoadedConfig,
    load_config,
)
from skylos.core.safe_cache_io import source_file_max_bytes
from skylos.scale.cache_codec import decode_cache_tuple, encode_cache_tuple


logger = logging.getLogger("Skylos")

CACHE_SCHEMA_VERSION = 5
CACHE_DB_FILENAME = "file_analysis_v5.sqlite"
_CACHE_SUBDIR = "skylos"
MAX_CACHE_ENTRIES = 50_000
MAX_ENTRY_BYTES = 16 * 1024 * 1024
_SELECT_CHUNK_SIZE = 500
_ROOT_MANIFEST_NAMES = (
    "pyproject.toml",
    "setup.cfg",
    "setup.py",
    ".skylos.toml",
    "skylos.toml",
    "package.json",
    "tsconfig.json",
    "jsconfig.json",
    "go.mod",
    "Cargo.toml",
    "composer.json",
    "pubspec.yaml",
)
_TRUTHY_ENV = frozenset({"1", "true", "yes", "on"})
_PYTHON_SUFFIXES = (".py", ".pyi", ".pyw")

_ANALYZER_FINGERPRINT: str | None = None


@dataclasses.dataclass(frozen=True, slots=True)
class CacheKeyRequest:
    changed_files: set[str] | None
    collect_clone_fragments: bool
    clone_cfg: Any
    collect_architecture_metrics: bool
    enable_quality_rules: bool
    enable_danger_rules: bool
    config_file: str | Path | None
    project_root: str | Path
    credential_source_locations: dict[str, Any] | None
    csharp_routes: dict[str, Any] | None
    include_source_lines: bool


def _env_truthy(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in _TRUTHY_ENV


def _cache_disabled() -> bool:
    if _env_truthy("SKYLOS_NO_FILE_CACHE") or os.getenv("SKYLOS_CUSTOM_RULES"):
        return True
    return bool(
        os.getenv("PYTEST_CURRENT_TEST")
        and not _env_truthy("SKYLOS_ENABLE_FILE_CACHE_IN_TESTS")
    )


def _refresh_requested() -> bool:
    return _env_truthy("SKYLOS_REFRESH_FILE_CACHE")


def _analyzer_fingerprint() -> str:
    global _ANALYZER_FINGERPRINT
    if _ANALYZER_FINGERPRINT is not None:
        return _ANALYZER_FINGERPRINT

    import skylos

    package_root = Path(skylos.__file__).resolve().parent
    entries: list[tuple[str, int, int]] = []
    for current, dirs, names in os.walk(package_root):
        dirs[:] = sorted(
            d for d in dirs if d != "__pycache__" and not d.startswith(".")
        )
        for name in sorted(names):
            if not name.endswith((".py", ".so", ".pyd")):
                continue
            full_path = os.path.join(current, name)
            try:
                st = os.stat(full_path)
            except OSError:
                continue
            rel = os.path.relpath(full_path, package_root)
            entries.append((rel, st.st_size, st.st_mtime_ns))

    hasher = hashlib.sha256()
    header = json.dumps(
        {
            "schema": CACHE_SCHEMA_VERSION,
            "version": getattr(skylos, "__version__", ""),
            "python": list(sys.version_info[:3]),
        },
        sort_keys=True,
    )
    hasher.update(header.encode("utf-8"))
    for rel, size, mtime_ns in entries:
        hasher.update(
            f"\0{rel}:{size}:{mtime_ns}".encode("utf-8", errors="surrogateescape")
        )
    _ANALYZER_FINGERPRINT = hasher.hexdigest()
    return _ANALYZER_FINGERPRINT


def _is_owned_real_dir(path: Path) -> bool:
    try:
        if path.is_symlink() or not path.is_dir():
            return False
        if hasattr(os, "getuid"):
            st = os.lstat(path)
            if st.st_uid != os.getuid():
                return False
    except OSError:
        return False
    return True


def _try_cache_dir(candidate: Path) -> Path | None:
    try:
        candidate.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError:
        return None
    if not _is_owned_real_dir(candidate):
        return None
    if not os.access(candidate, os.W_OK | os.R_OK | os.X_OK):
        return None
    return candidate


def _default_cache_dir() -> Path | None:
    override = os.getenv("SKYLOS_CACHE_DIR", "").strip()
    if override:
        return _try_cache_dir(Path(override))

    candidates: list[Path] = []
    xdg = os.getenv("XDG_CACHE_HOME", "").strip()
    if xdg:
        candidates.append(Path(xdg) / _CACHE_SUBDIR)
    elif sys.platform == "win32":
        local_app = os.getenv("LOCALAPPDATA", "").strip()
        if local_app:
            candidates.append(Path(local_app) / _CACHE_SUBDIR / "cache")
    else:
        candidates.append(Path.home() / ".cache" / _CACHE_SUBDIR)

    uid_suffix = str(os.getuid()) if hasattr(os, "getuid") else "user"
    candidates.append(Path(tempfile.gettempdir()) / f"skylos-cache-{uid_suffix}")

    for candidate in candidates:
        resolved = _try_cache_dir(candidate)
        if resolved is not None:
            return resolved
    return None


def _has_symlink_db_files(db_path: Path) -> bool:
    for candidate in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
        try:
            if candidate.is_symlink():
                return True
        except OSError:
            return True
    return False


def _resolve_db_path() -> Path | None:
    cache_dir = _default_cache_dir()
    if cache_dir is None:
        return None
    db_path = cache_dir / CACHE_DB_FILENAME
    if _has_symlink_db_files(db_path):
        return None
    return db_path


def _hash_open_fd(fd: int, max_bytes: int) -> tuple[str, int, int] | None:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
        return None
    hasher = hashlib.sha256()
    remaining = max_bytes + 1
    while True:
        chunk = os.read(fd, min(65536, remaining))
        if not chunk:
            break
        remaining -= len(chunk)
        if remaining <= 0:
            return None
        hasher.update(chunk)
    return hasher.hexdigest(), st.st_size, st.st_mtime_ns


def _file_content_and_stat(
    file_path: Path, max_bytes: int
) -> tuple[str, int, int] | None:
    try:
        if file_path.is_symlink():
            return None
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(file_path), open_flags)
    except OSError:
        return None

    try:
        return _hash_open_fd(fd, max_bytes)
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _json_default(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return dataclasses.asdict(value)
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=repr)
    if isinstance(value, Path):
        return str(value)
    if hasattr(value, "value"):
        return value.value
    return repr(value)


def _config_digest(
    file_path: Path,
    config_file: str | Path | None,
    memo: dict[tuple[str, str], str],
) -> str:
    memo_key = (str(file_path.parent), str(config_file) if config_file else "")
    cached = memo.get(memo_key)
    if cached is not None:
        return cached
    cfg = load_config(file_path.parent, config_file=config_file)
    is_loaded = isinstance(cfg, _LoadedConfig)
    payload = {
        "cfg": dict(cfg),
        "locked": is_loaded and bool(cfg.dependency_baseline_locked),
        "synced_gate": cfg.synced_gate if is_loaded else None,
        "unused_synced_gate": is_loaded and bool(cfg.unused_synced_gate),
    }
    raw = json.dumps(payload, sort_keys=True, default=_json_default).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    memo[memo_key] = digest
    return digest


def _project_tree_digest(
    project_root: str | Path,
    file_stats: Sequence[tuple[str, int, int]],
) -> str:
    hasher = hashlib.sha256()
    for path_str, size, mtime_ns in sorted(file_stats):
        hasher.update(
            f"\0{path_str}:{size}:{mtime_ns}".encode("utf-8", errors="surrogateescape")
        )
    try:
        root = Path(project_root).resolve()
    except OSError:
        root = Path(project_root)
    for name in (*_ROOT_MANIFEST_NAMES, ".skylos/config.yaml"):
        try:
            st = os.stat(root / name)
            hasher.update(
                f"\0manifest:{name}:{st.st_size}:{st.st_mtime_ns}".encode("utf-8")
            )
        except OSError:
            pass
    return hasher.hexdigest()


def is_cacheable_result(out: Any) -> bool:
    if not isinstance(out, tuple):
        return False
    return not (len(out) > 25 and out[25] is not None)


class FileAnalysisCache:
    """Content-addressed SQLite cache for per-file static analysis tuples."""

    def __init__(self, db_path: Path, *, refresh: bool = False) -> None:
        self.db_path = db_path
        self.refresh = refresh
        self._conn = self._connect()

    def _connect(self) -> sqlite3.Connection | None:
        for attempt in range(2):
            try:
                return self._init_connection()
            except sqlite3.DatabaseError:
                logger.debug("File analysis cache corrupted; resetting", exc_info=True)
                if attempt == 0:
                    self._remove_corrupt_files()
                    continue
                return None
            except OSError:
                logger.debug("File analysis cache unavailable", exc_info=True)
                return None
        return None

    def _init_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS file_analysis_cache (
                cache_key TEXT PRIMARY KEY,
                file_path TEXT NOT NULL,
                payload BLOB NOT NULL,
                last_used_ns INTEGER NOT NULL
            ) WITHOUT ROWID
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_file_analysis_last_used
                ON file_analysis_cache(last_used_ns)
            """
        )
        conn.commit()
        return conn

    def _remove_corrupt_files(self) -> None:
        for candidate in (
            self.db_path,
            Path(f"{self.db_path}-wal"),
            Path(f"{self.db_path}-shm"),
        ):
            try:
                if candidate.exists() and not candidate.is_symlink():
                    candidate.unlink()
            except OSError:
                pass

    @property
    def available(self) -> bool:
        return self._conn is not None

    def get_many(self, keys: Sequence[str]) -> dict[str, tuple]:
        if self._conn is None or self.refresh or not keys:
            return {}
        hits: dict[str, tuple] = {}
        try:
            for offset in range(0, len(keys), _SELECT_CHUNK_SIZE):
                chunk = keys[offset : offset + _SELECT_CHUNK_SIZE]
                placeholders = ",".join("?" for _ in chunk)
                rows = self._conn.execute(
                    f"SELECT cache_key, file_path, payload FROM file_analysis_cache "
                    f"WHERE cache_key IN ({placeholders})",
                    chunk,
                ).fetchall()
                for cache_key, file_path, blob in rows:
                    decoded = decode_cache_tuple(blob, file_path=file_path)
                    if decoded is not None and is_cacheable_result(decoded):
                        hits[cache_key] = decoded
        except sqlite3.Error:
            logger.debug("File analysis cache read failed", exc_info=True)
            return {}
        return hits

    def put_many(self, entries: Sequence[tuple[str, str, tuple]]) -> None:
        if self._conn is None or not entries:
            return
        now_ns = time.time_ns()
        rows: list[tuple[str, str, bytes, int]] = []
        for cache_key, file_path, out in entries:
            if not is_cacheable_result(out):
                continue
            blob = encode_cache_tuple(out, max_compressed_bytes=MAX_ENTRY_BYTES)
            if blob is not None:
                rows.append((cache_key, file_path, blob, now_ns))
        if not rows:
            return
        try:
            with self._conn:
                self._conn.executemany(
                    """
                    INSERT OR REPLACE INTO file_analysis_cache
                        (cache_key, file_path, payload, last_used_ns)
                    VALUES (?, ?, ?, ?)
                    """,
                    rows,
                )
                self._evict_if_over_cap()
        except sqlite3.Error:
            logger.debug("File analysis cache write failed", exc_info=True)

    def _evict_if_over_cap(self) -> None:
        if self._conn is None:
            return
        count_row = self._conn.execute(
            "SELECT COUNT(*) FROM file_analysis_cache"
        ).fetchone()
        total_rows = int(count_row[0]) if count_row else 0
        if total_rows <= MAX_CACHE_ENTRIES:
            return
        evict_count = max(total_rows - MAX_CACHE_ENTRIES, MAX_CACHE_ENTRIES // 5)
        self._conn.execute(
            """
            DELETE FROM file_analysis_cache
            WHERE cache_key IN (
                SELECT cache_key FROM file_analysis_cache
                ORDER BY last_used_ns ASC
                LIMIT ?
            )
            """,
            (evict_count,),
        )

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
            self._conn = None


def open_file_analysis_cache(
    *,
    project_root: str | Path | None,
    files: Sequence[Any],
    extra_visitors: Any,
    custom_rules_data: Any,
    worker_fn: Any,
) -> FileAnalysisCache | None:
    if (
        _cache_disabled()
        or project_root is None
        or len(files) <= 1
        or extra_visitors
        or custom_rules_data
        or worker_fn is not None
    ):
        return None
    db_path = _resolve_db_path()
    if db_path is None:
        return None
    cache = FileAnalysisCache(db_path, refresh=_refresh_requested())
    if not cache.available:
        cache.close()
        return None
    return cache


def _shared_options_digest(request: CacheKeyRequest, max_bytes: int) -> str:
    payload = json.dumps(
        {
            "analyzer": _analyzer_fingerprint(),
            "collect_clone_fragments": bool(request.collect_clone_fragments),
            "clone_cfg": request.clone_cfg,
            "collect_architecture_metrics": bool(request.collect_architecture_metrics),
            "enable_quality_rules": bool(request.enable_quality_rules),
            "enable_danger_rules": bool(request.enable_danger_rules),
            "include_source_lines": bool(request.include_source_lines),
            "max_bytes": max_bytes,
            "project_root": str(request.project_root),
            "config_env": os.getenv(CONFIG_FILE_ENV_VAR, ""),
            "policy_base": os.getenv(POLICY_BASE_ENV_VAR, ""),
            "synced_policy": os.getenv(SYNCED_POLICY_ENV_VAR, ""),
        },
        sort_keys=True,
        default=_json_default,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _collect_file_records(
    files: Sequence[Any], max_bytes: int
) -> tuple[list[tuple[Any, str, str]], list[tuple[str, int, int]], bool]:
    records: list[tuple[Any, str, str]] = []
    stats: list[tuple[str, int, int]] = []
    has_non_python = False
    for f in files:
        path_str = str(f)
        if path_str.endswith(".go"):
            continue
        content_stat = _file_content_and_stat(Path(f), max_bytes)
        if content_stat is None:
            continue
        content_digest, size, mtime_ns = content_stat
        stats.append((path_str, size, mtime_ns))
        if not path_str.endswith(_PYTHON_SUFFIXES):
            has_non_python = True
        records.append((f, path_str, content_digest))
    return records, stats, has_non_python


def compute_file_cache_keys(
    files: Sequence[Any],
    modmap: dict[Any, Any],
    request: CacheKeyRequest,
) -> dict[str, str]:
    max_bytes = source_file_max_bytes()
    shared_digest = _shared_options_digest(request, max_bytes)
    records, stats, has_non_python = _collect_file_records(files, max_bytes)
    cross_file_rules = bool(request.enable_quality_rules or request.enable_danger_rules)
    tree_fp = (
        _project_tree_digest(request.project_root, stats)
        if (cross_file_rules or has_non_python)
        else ""
    )

    cfg_memo: dict[tuple[str, str], str] = {}
    keys: dict[str, str] = {}
    for f, path_str, content_digest in records:
        file_path = Path(f)
        cfg_fp = _config_digest(file_path, request.config_file, cfg_memo)
        full_scan = request.changed_files is None or path_str in request.changed_files
        cred_locs = (
            request.credential_source_locations.get(str(file_path.absolute()), ())
            if request.credential_source_locations is not None
            else ()
        )
        cs_routes = (
            request.csharp_routes.get(path_str) if request.csharp_routes else None
        )
        use_tree_fp = cross_file_rules or not path_str.endswith(_PYTHON_SUFFIXES)
        entry_payload = json.dumps(
            {
                "shared": shared_digest,
                "path": path_str,
                "mod": modmap.get(f),
                "content": content_digest,
                "cfg": cfg_fp,
                "full_scan": full_scan,
                "tree": tree_fp if use_tree_fp else "",
                "cred": cred_locs,
                "cs": cs_routes,
            },
            sort_keys=True,
            default=_json_default,
        ).encode("utf-8")
        keys[path_str] = hashlib.sha256(entry_payload).hexdigest()

    return keys
