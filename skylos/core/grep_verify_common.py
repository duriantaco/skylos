from __future__ import annotations

import codecs
import fnmatch
import functools
import io
import json
import locale
import logging
import ntpath
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
import tokenize
import unicodedata
from bisect import bisect_right
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar, copy_context
from dataclasses import dataclass, field
from pathlib import Path

from skylos.core.notebook_sources import is_notebook, notebook_code_names

from skylos.core.file_discovery import (
    _exclude_candidates,
    exclusion_matcher,
    list_git_visible_files,
)
from skylos.core.grep_search_state import grep_probe_limit, retain_grep_probe

logger = logging.getLogger(__name__)


_PYTHON_EXTS = {".py", ".pyi"}
_TS_EXTS = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
_GO_EXTS = {".go"}
_JAVA_EXTS = {".java"}
_CPP_EXTS = {".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"}
_PHP_EXTS = {".php", ".module", ".install", ".inc", ".theme", ".profile", ".engine"}
_RUST_EXTS = {".rs"}
_RUBY_EXTS = {".rb"}
_SWIFT_EXTS = {".swift"}
_DART_EXTS = {".dart"}
_CSHARP_EXTS = {".cs"}
_KOTLIN_EXTS = {".kt", ".kts"}

_ALL_SOURCE_GLOBS = [
    "*.py",
    "*.pyi",
    "*.ts",
    "*.tsx",
    "*.mts",
    "*.cts",
    "*.js",
    "*.jsx",
    "*.mjs",
    "*.cjs",
    "*.go",
    "*.java",
    "*.cpp",
    "*.cc",
    "*.cxx",
    "*.hpp",
    "*.hh",
    "*.hxx",
    "*.h",
    "*.php",
    "*.module",
    "*.install",
    "*.inc",
    "*.theme",
    "*.profile",
    "*.engine",
    "*.rs",
    "*.dart",
    "*.kt",
    "*.kts",
    "*.rst",
    "*.md",
    "*.yaml",
    "*.yml",
    "*.toml",
    "*.cfg",
    "*.ini",
    "*.txt",
]

_LANG_GLOBS: dict[str, list[str]] = {
    "python": ["*.py", "*.pyi"],
    "typescript": [
        "*.ts",
        "*.tsx",
        "*.mts",
        "*.cts",
        "*.js",
        "*.jsx",
        "*.mjs",
        "*.cjs",
    ],
    "go": ["*.go"],
    "java": ["*.java"],
    # Ambiguous .h files are not parsed as C++, but can still refer to C++ symbols.
    "cpp": ["*.cpp", "*.cc", "*.cxx", "*.hpp", "*.hh", "*.hxx", "*.h"],
    "php": ["*.php", "*.module", "*.install", "*.inc", "*.theme", "*.profile", "*.engine"],
    "rust": ["*.rs"],
    "ruby": ["*.rb"],
    "swift": ["*.swift"],
    "dart": ["*.dart"],
    "csharp": ["*.cs"],
    "kotlin": ["*.kt", "*.kts"],
}

_GREP_EXCLUDE_DIRS = (
    ".git",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".skylos",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "*.egg-info",
)

_GREP_BATCH_SIZE = 128
_GREP_BATCH_TIMEOUT_SECONDS = 30.0
_GREP_REQUEST_TIMEOUT_SECONDS = 10.0
_GREP_BATCH_MAX_PATTERN_BYTES = 64 * 1024
_GREP_BATCH_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
_GREP_BATCH_MAX_STDERR_BYTES = 128 * 1024
_GREP_BATCH_MAX_MATCHES = _GREP_BATCH_SIZE * 256
_GREP_STREAM_MAX_RETAINED_BYTES = _GREP_BATCH_MAX_OUTPUT_BYTES
_GREP_UNICODE_MAX_INPUT_BYTES = 512 * 1024
# Every request in a bounded batch must receive the same Unicode-boundary
# adjudication. Skipping later requests makes a successful batch partial and
# forces the analyzer to abstain from all grep-verified dead-code candidates.
_GREP_UNICODE_MAX_ADJUDICATIONS = _GREP_BATCH_SIZE
_GREP_PIPE_READ_BYTES = 64 * 1024
_GREP_PROCESS_CLEANUP_SECONDS = 0.25
# Classification precedes strategy-specific definition filtering. Keep a
# wider deterministic window so early definitions do not crowd out usages.
_GREP_BATCH_RESULT_FLOOR = 256
_DEFAULT_GREP_GLOBS = (
    "*.py",
    "*.rst",
    "*.md",
    "*.yaml",
    "*.yml",
    "*.toml",
    "*.cfg",
    "*.ini",
    "*.txt",
)
_GREP_EVIDENCE_SUFFIXES = frozenset(
    {glob[1:].lower() for glob in _ALL_SOURCE_GLOBS if glob.startswith("*.")}
    | {".go", ".java", ".php", ".rs", ".dart", ".cs", ".kt", ".kts"}
)
# Python's classifier must preserve the same leftmost-first semantics as each
# original ripgrep pattern. Keep this translation deliberately narrow: an
# unsupported POSIX class falls back to the legacy one-pattern subprocess.
_PYTHON_REGEX_TRANSLATIONS = {
    "[[:space:]]": r"[ \t\n\r\f\v]",
    "[[:alnum:]_]": r"[A-Za-z0-9_]",
}
_POSIX_CLASS = re.compile(r"\[\[:[^]]+:\]\]")
_UNICODE_WORD_PATTERN = re.compile(r"\\[bBwW]")
_UNICODE_CASE_INSENSITIVE_PATTERN = re.compile(r"\(\?[a-z-]*i")
_ENGINE_SENSITIVE_SPACE_PATTERN = re.compile(r"\\[sS]")
_UNESCAPED_ALTERNATION_PATTERN = re.compile(r"(?<!\\)(?:\\\\)*\|")
# Python's re \s matches U+001C-U+001F; ripgrep's Unicode White_Space \s does
# not. Those four characters are the complete divergence in both directions.
_ENGINE_DIVERGENT_SPACE_CHARS = ("\x1c", "\x1d", "\x1e", "\x1f")
_ENGINE_SENSITIVE_BYTES = re.compile(rb"[^\x00-\x1b\x20-\x7f]+")
_GREP_MEMO_MAX_LINES = 200_000
# Circled and squared letters: symbols Unicode also calls alphabetic.
_LETTERLIKE_SYMBOLS = (
    ("\u24b6", "\u24e9"),
    ("\U0001f130", "\U0001f149"),
    ("\U0001f150", "\U0001f169"),
    ("\U0001f170", "\U0001f189"),
)
_MAX_GREP_LINE_NUMBER = 999_999_999
_MAX_GREP_LINE_CANDIDATES = 256
_GREP_LINE_NUMBER = re.compile(r":([1-9][0-9]{0,8}):")
_HOST_PATH_CASE_INSENSITIVE = os.name == "nt"


@dataclass(frozen=True, slots=True)
class GrepRequest:
    """One repository grep request."""

    pattern: str
    project_root: str
    use_regex: bool
    include_globs: tuple[str, ...]
    fixed_string: bool
    max_results: int
    project_root_is_file: bool = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Remember single-file roots before a later filesystem race."""
        try:
            is_file = Path(self.project_root).is_file()
        except OSError:
            is_file = False
        object.__setattr__(self, "project_root_is_file", is_file)


class _GrepEvidence(str):
    """Legacy evidence text carrying unambiguous structured match fields."""

    __slots__ = ("path", "line_number", "content")

    def __new__(cls, path: str, line_number: int, content: str) -> _GrepEvidence:
        value = super().__new__(cls, f"{path}:{line_number}:{content}")
        value.path = path
        value.line_number = line_number
        value.content = content
        return value

    def __reduce__(self) -> tuple[object, tuple[str, int, str]]:
        return (
            _GrepEvidence,
            (self.path, self.line_number, self.content),
        )


@dataclass(frozen=True, slots=True)
class _GrepMatch:
    path: str
    line_number: int
    content: str
    evidence: _GrepEvidence = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "evidence",
            _GrepEvidence(self.path, self.line_number, self.content),
        )

    def legacy_line(self) -> _GrepEvidence:
        return self.evidence


@dataclass(frozen=True, slots=True)
class _BoundedProcessResult:
    returncode: int
    stdout: str
    stderr: str


@dataclass(slots=True)
class _BoundedProcessState:
    overflow: threading.Event = field(default_factory=threading.Event)
    stderr_overflow: threading.Event = field(default_factory=threading.Event)
    captured: dict[str, list[bytes]] = field(
        default_factory=lambda: {"stdout": [], "stderr": []}
    )
    thread_errors: list[BaseException] = field(default_factory=list)
    readers: list[threading.Thread] = field(default_factory=list)
    writer: threading.Thread | None = None
    started_threads: list[threading.Thread] = field(default_factory=list)
    timed_out: bool = False


@dataclass(slots=True)
class _StreamedGrepState:
    requests: tuple[GrepRequest, ...]
    matches: dict[GrepRequest, list[_GrepMatch]]
    regexes: dict[GrepRequest, re.Pattern[str] | None]
    deadline: float | None
    trust_ripgrep_attribution: bool = False
    requests_requiring_exact_search: set[GrepRequest] = field(default_factory=set)
    incomplete_requests: set[GrepRequest] = field(default_factory=set)
    retained_counts: dict[int, int] = field(default_factory=dict)
    retained_bytes: int = 0


class _GrepExecutionIncomplete(RuntimeError):
    """A bounded grep operation did not produce a complete result."""


class _GrepDeadlineExceeded(_GrepExecutionIncomplete):
    """The shared grep verification deadline was exhausted."""


class _GrepOutputLimitExceeded(_GrepExecutionIncomplete):
    """A grep operation exceeded its bounded output allowance."""


class _GrepInputLimitExceeded(_GrepExecutionIncomplete):
    """A grep operation exceeded its bounded input allowance."""


class _GrepBatchRejected(RuntimeError):
    """Ripgrep rejected a combined pattern batch."""


class _GrepBatchResults(dict[GrepRequest, tuple[str, ...]]):
    """Completed and conservative partial results from one grep execution."""

    def __init__(self) -> None:
        super().__init__()
        self.incomplete_requests: set[GrepRequest] = set()

    def merge(self, other: Mapping[GrepRequest, tuple[str, ...]]) -> None:
        self.update(other)
        self.incomplete_requests.update(getattr(other, "incomplete_requests", ()))


@dataclass(slots=True)
class _GrepMemo:
    """Finished searches of one scan: many candidates ask the same question."""

    results: dict[GrepRequest, tuple[str, ...]] = field(default_factory=dict)
    readers: dict[Callable, Callable] = field(default_factory=dict)
    lines: int = 0

    def remember(self, batch: _GrepBatchResults) -> None:
        for request, found in batch.items():
            if request in batch.incomplete_requests:
                continue
            if self.lines + len(found) <= _GREP_MEMO_MAX_LINES:
                self.results[request] = found
                self.lines += len(found)


_GREP_MEMO: ContextVar[_GrepMemo | None] = ContextVar("grep_memo", default=None)
_GREP_REQUEST_RECORDER: ContextVar[list[GrepRequest] | None] = ContextVar(
    "grep_request_recorder", default=None
)
_GREP_RESULT_REPLAY: ContextVar[Mapping[GrepRequest, tuple[str, ...]] | None] = (
    ContextVar("grep_result_replay", default=None)
)
_GREP_REPLAY_DEADLINE: ContextVar[float | None] = ContextVar(
    "grep_replay_deadline", default=None
)
_GREP_EXECUTION_DEADLINE: ContextVar[float | None] = ContextVar(
    "grep_execution_deadline", default=None
)


def detect_language(file_path: str) -> str:
    ext = Path(file_path).suffix.lower()
    if ext in _PYTHON_EXTS:
        return "python"
    if ext in _TS_EXTS:
        return "typescript"
    if ext in _GO_EXTS:
        return "go"
    if ext in _JAVA_EXTS:
        return "java"
    if ext in _CPP_EXTS:
        return "cpp"
    if ext in _PHP_EXTS:
        return "php"
    if ext in _RUST_EXTS:
        return "rust"
    if ext in _RUBY_EXTS:
        return "ruby"
    if ext in _SWIFT_EXTS:
        return "swift"
    if ext in _DART_EXTS:
        return "dart"
    if ext in _CSHARP_EXTS:
        return "csharp"
    if ext in _KOTLIN_EXTS:
        return "kotlin"
    return "python"


def source_globs_for_language(lang: str) -> list[str]:
    return _LANG_GLOBS.get(lang, _LANG_GLOBS["python"])


@contextmanager
def record_grep_requests() -> Iterator[list[GrepRequest]]:
    """Record grep requests without executing them."""
    requests: list[GrepRequest] = []
    token = _GREP_REQUEST_RECORDER.set(requests)
    try:
        yield requests
    finally:
        _GREP_REQUEST_RECORDER.reset(token)


@contextmanager
def replay_grep_results(
    results: Mapping[GrepRequest, tuple[str, ...]],
    *,
    deadline: float | None = None,
) -> Iterator[None]:
    """Replay previously collected grep results."""
    replay_token = _GREP_RESULT_REPLAY.set(results)
    deadline_token = _GREP_REPLAY_DEADLINE.set(deadline)
    try:
        yield
    finally:
        _GREP_REPLAY_DEADLINE.reset(deadline_token)
        _GREP_RESULT_REPLAY.reset(replay_token)


@contextmanager
def grep_execution_deadline(deadline: float | None) -> Iterator[None]:
    """Apply one absolute deadline to direct grep calls in this context."""
    token = _GREP_EXECUTION_DEADLINE.set(deadline)
    try:
        yield
    finally:
        _GREP_EXECUTION_DEADLINE.reset(token)


def _make_grep_request(
    pattern: str,
    project_root: str,
    *,
    use_regex: bool,
    include_globs: list[str] | None,
    fixed_string: bool,
    max_results: int,
) -> GrepRequest:
    return GrepRequest(
        pattern=pattern,
        project_root=project_root,
        use_regex=use_regex,
        include_globs=(
            tuple(include_globs) if include_globs is not None else _DEFAULT_GREP_GLOBS
        ),
        fixed_string=fixed_string,
        max_results=max_results,
    )


def _ripgrep_command(request: GrepRequest, rg: str) -> list[str]:
    cmd = [
        rg,
        "--no-config",
        "-n",
        "--no-heading",
        "--color",
        "never",
        "--hidden",
        "--no-ignore",
    ]
    if request.fixed_string:
        cmd.append("-F")
    for glob in request.include_globs:
        cmd.extend(["-g", glob])
    for directory in _backend_prune_names(request.project_root):
        cmd.extend(["-g", f"!**/{directory}/**"])
    return cmd


def _path_is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _trusted_which(
    executable: str,
    project_roots: Sequence[str] = (),
) -> str | None:
    """Resolve a backend without ever executing one supplied by target code."""
    candidate = shutil.which(executable)
    if not candidate:
        return None
    try:
        candidate_path = Path(candidate)
        absolute_candidate = (
            candidate_path
            if candidate_path.is_absolute()
            else Path.cwd() / candidate_path
        )
        resolved_candidate = candidate_path.resolve()
        current_directory = Path.cwd().resolve()
        untrusted_roots = []
        if not project_roots:
            untrusted_roots.append(current_directory)
        for root in project_roots:
            resolved_root = Path(root).resolve()
            untrusted_roots.append(
                resolved_root.parent if resolved_root.is_file() else resolved_root
            )
    except (OSError, RuntimeError):
        return None
    directly_from_cwd = (
        not candidate_path.is_absolute()
        or absolute_candidate.parent == current_directory
    )
    if directly_from_cwd or any(
        _path_is_within(candidate, root)
        for root in untrusted_roots
        for candidate in (absolute_candidate, resolved_candidate)
    ):
        logger.warning(
            "Ignoring %s executable resolved inside an untrusted directory: %s",
            executable,
            resolved_candidate,
        )
        return None
    return str(resolved_candidate)


def _request_trust_root(request: GrepRequest) -> str:
    """Return the directory whose contents may control backend resolution."""
    if request.project_root_is_file:
        return os.path.dirname(os.path.abspath(request.project_root))
    return request.project_root


def _deadline_expired(deadline: float | None) -> bool:
    return deadline is not None and time.monotonic() >= deadline


def _remaining_timeout(deadline: float | None, maximum: float) -> float:
    if deadline is None:
        return maximum
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _GrepDeadlineExceeded("grep verification deadline exceeded")
    return min(maximum, remaining)


def _looks_like_source_path(path: str) -> bool:
    filename = path.replace("\\", "/").rsplit("/", 1)[-1]
    suffix = Path(filename).suffix.lower()
    return suffix in _GREP_EVIDENCE_SUFFIXES


def _split_grep_evidence(line: str) -> tuple[str, int | None, str]:
    if isinstance(line, _GrepEvidence):
        return line.path, line.line_number, line.content

    selected = None
    fallback = None
    for index, candidate in enumerate(_GREP_LINE_NUMBER.finditer(line)):
        if fallback is None:
            fallback = candidate
        if _looks_like_source_path(line[: candidate.start()]):
            selected = candidate
            break
        if index + 1 >= _MAX_GREP_LINE_CANDIDATES:
            break
    selected = selected or fallback
    if selected is None:
        return "", None, line
    return (
        line[: selected.start()],
        int(selected.group(1)),
        line[selected.end() :],
    )


@dataclass(slots=True)
class _GrepScope:
    """The analyzer's scan boundary, which grep evidence must not cross."""

    root: Path
    exclude_folders: tuple[str, ...]
    visible_files: frozenset[str] | None
    prune_names: tuple[str, ...] = ()
    verdicts: dict[str, bool] = field(default_factory=dict)
    root_prefix: str = field(init=False)
    _exclude_matcher: object = field(init=False)

    def __post_init__(self) -> None:
        root_str = str(self.root)
        self.root_prefix = root_str if root_str.endswith(os.sep) else root_str + os.sep
        self._exclude_matcher = (
            exclusion_matcher(self.root, self.exclude_folders)
            if self.exclude_folders
            else None
        )

    def relative_text(self, path: str) -> str | None:
        if (
            path.startswith(self.root_prefix)
            and "\\" not in path
            and "//" not in path
            and "/./" not in path
            and "/../" not in path
            and not path.endswith(("/", "/.", "/.."))
        ):
            return path[len(self.root_prefix) :]
        try:
            return str(Path(path).relative_to(self.root))
        except ValueError:
            return None

    def excludes(self, path: str) -> bool:
        excluded = self.verdicts.get(path)
        if excluded is None:
            excluded = self._excludes(path)
            self.verdicts[path] = excluded
        return excluded

    def _excludes(self, path: str) -> bool:
        if self.visible_files is not None:
            rel = self.relative_text(path)
            if rel is not None:
                rel_posix = rel.replace("\\", "/") if "\\" in rel else rel
                if rel_posix not in self.visible_files:
                    return True
        if self._exclude_matcher is not None and self._exclude_matcher(Path(path)):
            return True
        return False


_GREP_SCOPE: ContextVar[_GrepScope | None] = ContextVar("grep_scope", default=None)


def _scope_prune_names() -> tuple[str, ...]:
    scope = _GREP_SCOPE.get()
    return scope.prune_names if scope is not None else ()


def _backend_prune_names(project_root: str) -> tuple[str, ...]:
    # Backends run from a trusted binary directory and match absolute paths.
    # An ancestor collision would prune the explicit target itself; leave
    # these exclusions to the scope-aware result filter instead.
    target = os.path.abspath(project_root).replace("\\", "/").rstrip("/") + "/"
    return tuple(
        directory
        for directory in (*_GREP_EXCLUDE_DIRS, *_scope_prune_names())
        if not fnmatch.fnmatchcase(target, "*/" + directory.replace("\\", "/") + "/**")
    )


_GREP_PRUNE_DEPTH = 3
_GLOB_METACHARACTERS = frozenset("*?[]{}\\")


def _visible_directories(visible_files: frozenset[str]) -> set[str]:
    visible_dirs: set[str] = set()
    for file_path in visible_files:
        parent = os.path.dirname(file_path)
        while parent and parent not in visible_dirs:
            visible_dirs.add(parent)
            parent = os.path.dirname(parent)
    return visible_dirs


def _directory_suffixes(directories: set[str]) -> set[str]:
    """Every trailing path segment sequence of the given directories."""
    suffixes: set[str] = set()
    for directory in directories:
        parts = directory.split("/")
        suffixes.update("/".join(parts[index:]) for index in range(len(parts)))
    return suffixes


def _subdirectories(directory: str) -> list[os.DirEntry[str]]:
    try:
        with os.scandir(directory) as entries:
            return [entry for entry in entries if entry.is_dir(follow_symlinks=False)]
    except OSError:
        return []


def _invisible_directories(root: Path, visible_files: frozenset[str]) -> list[str]:
    """Shallow directories holding no git-visible file and no name collision."""
    visible_dirs = _visible_directories(visible_files)
    visible_suffixes = _directory_suffixes(visible_dirs)
    invisible: list[str] = []
    pending: list[tuple[str, str, int]] = [(str(root), "", 1)]
    while pending:
        directory, relative, depth = pending.pop()
        for entry in _subdirectories(directory):
            child = f"{relative}/{entry.name}" if relative else entry.name
            if child not in visible_suffixes:
                invisible.append(child)
            elif child in visible_dirs and depth < _GREP_PRUNE_DEPTH:
                pending.append((entry.path, child, depth + 1))
    return sorted(invisible)


def _prune_names(
    exclude_folders: Sequence[str],
    root: Path,
    visible_files: frozenset[str] | None,
) -> tuple[str, ...]:
    """Paths the search backends can skip without changing the boundary."""
    candidates = [
        candidate
        for exclude_folder in exclude_folders
        for candidate in _exclude_candidates(exclude_folder, root)
    ]
    if visible_files is not None:
        candidates.extend(_invisible_directories(root, visible_files))
    # Backends read these as globs, so any name with glob syntax stays with
    # the post-search filter instead of being escaped per backend dialect.
    # A basename equal to the search root also prunes the root itself in both
    # backends. Leave that child exclusion to the authoritative result filter.
    return tuple(
        dict.fromkeys(
            name
            for name in candidates
            if name
            and not name.startswith("/")
            and name != root.name
            and name not in _GREP_EXCLUDE_DIRS
            and _GLOB_METACHARACTERS.isdisjoint(name)
        )
    )


def grep_file_cache(*, maxsize: int):
    """Keep parsed file evidence only for the scan that read those files."""

    def decorate(read):
        @functools.wraps(read)
        def cached(file_path):
            memo = _GREP_MEMO.get()
            if memo is None:
                return read(file_path)
            reader = memo.readers.get(read)
            if reader is None:
                reader = memo.readers.setdefault(
                    read, functools.lru_cache(maxsize=maxsize)(read)
                )
            return reader(file_path)

        return cached

    return decorate


def _visible_relative_files(
    git_files: Sequence[Path], resolved_root: Path
) -> frozenset[str]:
    root_str = str(resolved_root)
    prefix = root_str if root_str.endswith(os.sep) else root_str + os.sep
    prefix_len = len(prefix)
    is_posix = os.sep == "/"
    visible: set[str] = set()
    for file_path in git_files:
        raw = str(file_path)
        if is_posix and raw.startswith(prefix) and "/../" not in raw and "/./" not in raw:
            visible.add(raw[prefix_len:])
            continue
        try:
            visible.add(file_path.relative_to(resolved_root).as_posix())
        except ValueError:
            continue
    return frozenset(visible)


@contextmanager
def grep_verification_scope(
    project_root: str | Path,
    exclude_folders: Sequence[str] | None,
) -> Iterator[None]:
    """Drop grep evidence from files the analyzer was told not to scan."""
    root = Path(os.path.abspath(project_root))
    visible_files: frozenset[str] | None = None
    git_files = list_git_visible_files(root) if root.is_dir() else None
    if git_files is not None:
        visible_files = _visible_relative_files(git_files, root.resolve())
    exclusions = tuple(exclude_folders or ())
    scope = _GrepScope(
        root, exclusions, visible_files, _prune_names(exclusions, root, visible_files)
    )
    token = _GREP_SCOPE.set(scope)
    cache_token = _PYTHON_GREP_CACHES.set({})
    memo_token = _GREP_MEMO.set(_GrepMemo())
    try:
        yield
    finally:
        # Drop file text with the scope: the next scan reads fresh files.
        _GREP_MEMO.reset(memo_token)
        _PYTHON_GREP_CACHES.reset(cache_token)
        _GREP_SCOPE.reset(token)


_IGNORED_GREP_PATH_NAMES = frozenset(
    {
        ".git",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".skylos",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
    }
)


def _is_ignored_grep_path(path: str) -> bool:
    scope = _GREP_SCOPE.get()
    ignored_path = path
    if scope is not None:
        rel = scope.relative_text(path)
        if rel is not None:
            ignored_path = rel
    normalized = ignored_path.replace("\\", "/") if "\\" in ignored_path else ignored_path
    for component in normalized.split("/"):
        if component and (
            component in _IGNORED_GREP_PATH_NAMES or component.endswith(".egg-info")
        ):
            return True
    return scope is not None and scope.excludes(path)


def _filter_null_grep_output(stdout: str) -> list[str]:
    filtered: list[str] = []
    output = stdout.strip("\r\n")
    if not output:
        return filtered
    for raw_line in output.split("\n"):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        path, separator, remainder = line.partition("\0")
        line_text, number_separator, content = remainder.partition(":")
        if (
            not separator
            or not number_separator
            or not line_text.isdigit()
            or len(line_text) > 9
        ):
            raise _GrepExecutionIncomplete("grep emitted malformed null output")
        evidence = _GrepEvidence(path, int(line_text), content)
        if not _is_ignored_grep_path(path):
            filtered.append(evidence)
    return filtered


def _terminate_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    cleanup_deadline = time.monotonic() + _GREP_PROCESS_CLEANUP_SECONDS
    try:
        process.terminate()
        process.wait(timeout=max(0.0, cleanup_deadline - time.monotonic()))
    except (OSError, subprocess.TimeoutExpired):
        try:
            process.kill()
            remaining = max(0.0, cleanup_deadline - time.monotonic())
            if remaining:
                process.wait(timeout=remaining)
        except (OSError, subprocess.TimeoutExpired):
            pass


def _search_environment() -> dict[str, str] | None:
    """``grep`` reads patterns and files in the locale's encoding; ours are UTF-8."""
    if codecs.lookup(locale.getencoding()).name == "utf-8":
        return None
    utf8_locale = "en_US.UTF-8" if sys.platform == "darwin" else "C.UTF-8"
    return {**os.environ, "LC_ALL": utf8_locale}


def _open_grep_process(cmd: Sequence[str]) -> subprocess.Popen[bytes]:
    executable = Path(cmd[0])
    if not executable.is_absolute():
        raise _GrepExecutionIncomplete(
            "grep subprocess executable was not fully qualified"
        )
    return subprocess.Popen(
        list(cmd),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(executable.parent),
        env=_search_environment(),
    )


def _read_bounded_process_pipe(
    process: subprocess.Popen[bytes],
    name: str,
    limit: int,
    state: _BoundedProcessState,
) -> None:
    pipe = process.stdout if name == "stdout" else process.stderr
    assert pipe is not None
    total = 0
    try:
        while chunk := pipe.read(_GREP_PIPE_READ_BYTES):
            total += len(chunk)
            if total > limit:
                state.overflow.set()
                if name == "stderr":
                    state.stderr_overflow.set()
                _terminate_process(process)
                return
            state.captured[name].append(chunk)
    except (OSError, ValueError) as exc:
        state.thread_errors.append(exc)


def _write_bounded_process_input(
    process: subprocess.Popen[bytes],
    encoded_input: bytes,
    state: _BoundedProcessState,
) -> None:
    pipe = process.stdin
    assert pipe is not None
    try:
        pipe.write(encoded_input)
        pipe.flush()
    except (BrokenPipeError, OSError, ValueError) as exc:
        if process.poll() is None:
            state.thread_errors.append(exc)
    finally:
        try:
            pipe.close()
        except (OSError, ValueError):
            pass


def _bounded_process_threads(
    process: subprocess.Popen[bytes],
    encoded_input: bytes,
    state: _BoundedProcessState,
) -> None:
    state.readers = [
        threading.Thread(
            target=_read_bounded_process_pipe,
            args=(
                process,
                "stdout",
                _GREP_BATCH_MAX_OUTPUT_BYTES,
                state,
            ),
            daemon=True,
        ),
        threading.Thread(
            target=_read_bounded_process_pipe,
            args=(
                process,
                "stderr",
                _GREP_BATCH_MAX_STDERR_BYTES,
                state,
            ),
            daemon=True,
        ),
    ]
    state.writer = threading.Thread(
        target=_write_bounded_process_input,
        args=(process, encoded_input, state),
        daemon=True,
    )


def _cleanup_bounded_process(
    process: subprocess.Popen[bytes],
    started_threads: Sequence[threading.Thread],
) -> None:
    cleanup_deadline = time.monotonic() + _GREP_PROCESS_CLEANUP_SECONDS
    if process.poll() is None:
        _terminate_process(process)
    for thread in started_threads:
        thread.join(timeout=max(0.0, cleanup_deadline - time.monotonic()))
    for pipe in (process.stdin, process.stdout, process.stderr):
        if pipe is None:
            continue
        try:
            pipe.close()
        except (OSError, ValueError):
            pass
    for thread in started_threads:
        if thread.is_alive():
            thread.join(timeout=max(0.0, cleanup_deadline - time.monotonic()))


def _run_bounded_process_workers(
    process: subprocess.Popen[bytes],
    state: _BoundedProcessState,
    timeout: float,
) -> None:
    writer = state.writer
    assert writer is not None
    try:
        for thread in state.readers:
            thread.start()
            state.started_threads.append(thread)
        writer.start()
        state.started_threads.append(writer)
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            state.timed_out = True
    except RuntimeError as exc:
        raise _GrepExecutionIncomplete(
            "grep subprocess worker could not start"
        ) from exc
    finally:
        _cleanup_bounded_process(process, state.started_threads)


def _raise_for_bounded_process_failure(
    cmd: Sequence[str],
    timeout: float,
    state: _BoundedProcessState,
) -> None:
    writer = state.writer
    assert writer is not None
    if writer.is_alive() or any(thread.is_alive() for thread in state.readers):
        raise _GrepExecutionIncomplete("ripgrep pipe did not close cleanly")
    if state.timed_out:
        raise subprocess.TimeoutExpired(list(cmd), timeout)
    if state.stderr_overflow.is_set():
        raise _GrepExecutionIncomplete("ripgrep stderr exceeded its size limit")
    if state.overflow.is_set():
        raise _GrepOutputLimitExceeded("ripgrep output exceeded its size limit")
    if state.thread_errors:
        raise OSError(str(state.thread_errors[0]))


def _run_bounded_subprocess(
    cmd: Sequence[str],
    *,
    input_text: str,
    timeout: float,
    input_limit: int = _GREP_BATCH_MAX_PATTERN_BYTES,
) -> _BoundedProcessResult:
    """Run ripgrep with bounded stdin/stdout/stderr memory and wall time."""
    encoded_input = input_text.encode("utf-8")
    if len(encoded_input) > input_limit:
        raise _GrepInputLimitExceeded("grep subprocess input is too large")

    process = _open_grep_process(cmd)
    state = _BoundedProcessState()
    _bounded_process_threads(process, encoded_input, state)
    _run_bounded_process_workers(process, state, timeout)
    _raise_for_bounded_process_failure(cmd, timeout, state)

    return _BoundedProcessResult(
        returncode=process.returncode,
        stdout=b"".join(state.captured["stdout"]).decode("utf-8"),
        stderr=b"".join(state.captured["stderr"]).decode("utf-8"),
    )


def _grep_fallback_command(
    request: GrepRequest,
    grep: str,
    target: str,
) -> list[str]:
    grep_flags = ["-rn", "-I", "-H", "--null"]
    if request.fixed_string:
        grep_flags.append("-F")
    elif request.use_regex:
        grep_flags.append("-E")

    includes: list[str] = []
    for glob in request.include_globs:
        includes.extend(["--include", glob])
    excludes: list[str] = []
    for directory in _backend_prune_names(target):
        if "/" in directory:
            continue
        excludes.extend(["--exclude-dir", directory])
    return [
        grep,
        *grep_flags,
        *includes,
        *excludes,
        *(("-f", "-") if _grep_reads_pattern_from_input() else ("-e", request.pattern)),
        "--",
        target,
    ]


def _grep_reads_pattern_from_input() -> bool:
    """Git's ``grep`` for Windows takes quotes in an argument as its own syntax."""
    return os.name == "nt"


def _direct_grep_command(request: GrepRequest) -> tuple[list[str], bool]:
    trust_root = _request_trust_root(request)
    target = os.path.abspath(request.project_root)
    rg = _trusted_which("rg", (trust_root,))
    if rg:
        command = _ripgrep_command(request, rg)
        command.extend(["--json", "--", request.pattern, target])
        return command, True

    grep = _trusted_which("grep", (trust_root,))
    if not grep:
        raise _GrepExecutionIncomplete("no grep executable is available")
    return _grep_fallback_command(request, grep, target), False


def _direct_grep_results(
    request: GrepRequest,
    result: _BoundedProcessResult,
    *,
    used_ripgrep: bool,
    deadline: float | None,
) -> list[str]:
    if result.returncode not in (0, 1):
        message = result.stderr.strip() or f"exit status {result.returncode}"
        raise _GrepExecutionIncomplete(message)
    if used_ripgrep:
        matches = _parse_ripgrep_json_matches(result.stdout, deadline=deadline)
        return [match.legacy_line() for match in matches[: request.max_results]]
    # grep -r walks in directory order; clip in ripgrep's path order instead
    # so the retained prefix does not depend on the filesystem.
    lines = sorted(_filter_null_grep_output(result.stdout), key=_grep_match_sort_key)
    return lines[: request.max_results]


def _run_grep_request(
    request: GrepRequest,
    *,
    deadline: float | None = None,
    require_complete: bool = False,
) -> list[str]:
    try:
        cmd, used_ripgrep = _direct_grep_command(request)
        from_input = not used_ripgrep and _grep_reads_pattern_from_input()
        result = _run_bounded_subprocess(
            cmd,
            input_text=f"{request.pattern}\n" if from_input else "",
            timeout=_remaining_timeout(deadline, _GREP_REQUEST_TIMEOUT_SECONDS),
        )
        return _direct_grep_results(
            request,
            result,
            used_ripgrep=used_ripgrep,
            deadline=deadline,
        )
    except subprocess.TimeoutExpired as exc:
        logger.debug("grep timed out for pattern %r: %s", request.pattern, exc)
        if deadline is not None or require_complete:
            raise _GrepExecutionIncomplete("direct grep request timed out") from exc
        return []
    except _GrepExecutionIncomplete as exc:
        logger.debug("grep was incomplete for pattern %r: %s", request.pattern, exc)
        if deadline is not None or require_complete:
            raise
        return []
    except (OSError, subprocess.SubprocessError, UnicodeError, ValueError) as exc:
        logger.debug("grep failed for pattern %r: %s", request.pattern, exc)
        if deadline is not None or require_complete:
            raise _GrepExecutionIncomplete("direct grep request failed") from exc
        return []


def _python_regex(pattern: str) -> re.Pattern[str] | None:
    translated = pattern
    for source, replacement in _PYTHON_REGEX_TRANSLATIONS.items():
        translated = translated.replace(source, replacement)
    if _POSIX_CLASS.search(translated):
        return None
    try:
        return re.compile(translated)
    except re.error:
        return None


def _grep_match_sort_key(match: _GrepMatch | _GrepEvidence) -> tuple[str, int, str]:
    return match.path.replace("\\", "/"), match.line_number, match.content


def _remove_one_line_ending(content: str) -> str:
    if content.endswith("\r\n"):
        return content[:-2]
    if content.endswith(("\n", "\r")):
        return content[:-1]
    return content


def _ripgrep_json_text(value: object, field_name: str) -> str:
    if not isinstance(value, dict) or not isinstance(value.get("text"), str):
        raise ValueError(f"ripgrep match has non-text {field_name}")
    return value["text"]


def _load_ripgrep_json_event(raw_line: str) -> dict[str, object]:
    try:
        event = json.loads(raw_line)
    except json.JSONDecodeError as exc:
        raise ValueError("ripgrep emitted malformed JSON") from exc
    if not isinstance(event, dict):
        raise ValueError("ripgrep emitted a non-object JSON event")
    return event


def _ripgrep_line_number(data: Mapping[str, object]) -> int:
    line_number = data.get("line_number")
    if (
        not isinstance(line_number, int)
        or isinstance(line_number, bool)
        or line_number <= 0
        or line_number > _MAX_GREP_LINE_NUMBER
    ):
        raise ValueError("ripgrep match has an invalid line number")
    return line_number


def _ripgrep_match_from_event(event: Mapping[str, object]) -> _GrepMatch | None:
    if event.get("type") != "match":
        return None
    data = event.get("data")
    if not isinstance(data, dict):
        raise ValueError("ripgrep match has no data object")
    path = _ripgrep_json_text(data.get("path"), "path")
    content = _remove_one_line_ending(_ripgrep_json_text(data.get("lines"), "lines"))
    return _GrepMatch(
        path=path,
        line_number=_ripgrep_line_number(data),
        content=content,
    )


def _parse_ripgrep_json_matches(
    stdout: str,
    *,
    deadline: float | None,
) -> list[_GrepMatch]:
    matches: list[_GrepMatch] = []
    for index, raw_line in enumerate(stdout.split("\n")):
        if index % 256 == 0 and _deadline_expired(deadline):
            raise _GrepDeadlineExceeded("deadline exceeded while parsing ripgrep")
        if not raw_line:
            continue
        match = _ripgrep_match_from_event(_load_ripgrep_json_event(raw_line))
        if match is None or _is_ignored_grep_path(match.path):
            continue
        matches.append(match)
        if len(matches) > _GREP_BATCH_MAX_MATCHES:
            raise _GrepOutputLimitExceeded("ripgrep emitted too many matches")
    return sorted(matches, key=_grep_match_sort_key)


def _ripgrep_pattern_file_command(
    request: GrepRequest,
    rg: str,
) -> list[str]:
    cmd = _ripgrep_command(request, rg)
    cmd.extend(
        [
            "--json",
            "-f",
            "-",
            "--",
            os.path.abspath(request.project_root),
        ]
    )
    return cmd


def _grep_pattern_input(requests: Sequence[GrepRequest]) -> str:
    patterns = "\n".join(dict.fromkeys(request.pattern for request in requests))
    return f"{patterns}\n"


def _release_streamed_match(
    match: _GrepMatch,
    state: _StreamedGrepState,
) -> None:
    match_id = id(match)
    count = state.retained_counts[match_id]
    if count > 1:
        state.retained_counts[match_id] = count - 1
        return
    del state.retained_counts[match_id]
    state.retained_bytes -= len(match.evidence.encode("utf-8"))


def _retain_streamed_match(
    match: _GrepMatch,
    state: _StreamedGrepState,
) -> None:
    match_id = id(match)
    count = state.retained_counts.get(match_id, 0)
    if count == 0:
        match_bytes = len(match.evidence.encode("utf-8"))
        if state.retained_bytes + match_bytes > _GREP_STREAM_MAX_RETAINED_BYTES:
            raise _GrepOutputLimitExceeded(
                "streamed ripgrep evidence exceeded its retained-data limit"
            )
        state.retained_bytes += match_bytes
    state.retained_counts[match_id] = count + 1


def _insert_streamed_match(
    request: GrepRequest,
    match: _GrepMatch,
    state: _StreamedGrepState,
) -> None:
    limit = max(request.max_results, _GREP_BATCH_RESULT_FLOOR)
    if limit <= 0:
        return

    retained = state.matches[request]
    match_key = _grep_match_sort_key(match)
    if len(retained) >= limit:
        if match_key >= _grep_match_sort_key(retained[-1]):
            return
        removed = retained.pop()
        _release_streamed_match(removed, state)

    _retain_streamed_match(match, state)
    retained.insert(
        bisect_right(retained, match_key, key=_grep_match_sort_key),
        match,
    )


def _literal_regex_fragment(body: str) -> str | None:
    literal: list[str] = []
    index = 0
    while index < len(body):
        character = body[index]
        if character == "\\":
            index += 1
            if index >= len(body) or body[index].isalnum():
                return None
            literal.append(body[index])
        elif character.isalnum() or character == "_":
            literal.append(character)
        else:
            return None
        index += 1
    return "".join(literal) or None


def _required_trailing_boundary_literal(pattern: str) -> str | None:
    if (
        not pattern.endswith(r"\b")
        or _UNICODE_CASE_INSENSITIVE_PATTERN.search(pattern)
        or _UNESCAPED_ALTERNATION_PATTERN.search(pattern)
    ):
        return None
    boundary_start = pattern.rfind(r"\b", 0, len(pattern) - 2)
    if boundary_start < 0:
        return None
    return _literal_regex_fragment(pattern[boundary_start + 2 : -2])


def _streamed_match_can_improve(
    request: GrepRequest,
    match: _GrepMatch,
    state: _StreamedGrepState,
) -> bool:
    if request in state.requests_requiring_exact_search:
        return False
    retained = state.matches[request]
    limit = max(request.max_results, _GREP_BATCH_RESULT_FLOOR)
    return len(retained) < limit or (
        _grep_match_sort_key(match) < _grep_match_sort_key(retained[-1])
    )


def _contains_engine_divergent_space(content: str) -> bool:
    return any(char in content for char in _ENGINE_DIVERGENT_SPACE_CHARS)


def _streamed_request_matches(
    request: GrepRequest,
    match: _GrepMatch,
    state: _StreamedGrepState,
) -> bool:
    if state.trust_ripgrep_attribution:
        return True
    if request.fixed_string:
        return request.pattern in match.content

    regex = state.regexes[request]
    assert regex is not None
    python_matches = regex.search(match.content) is not None
    if _ENGINE_SENSITIVE_SPACE_PATTERN.search(
        request.pattern
    ) and _contains_engine_divergent_space(match.content):
        state.requests_requiring_exact_search.add(request)
        return False
    if not match.content.isascii():
        needs_adjudication = bool(
            _UNICODE_CASE_INSENSITIVE_PATTERN.search(request.pattern)
        )
        if not needs_adjudication and _UNICODE_WORD_PATTERN.search(request.pattern):
            needs_adjudication = _rust_and_python_word_classes_can_differ(
                match.content,
                deadline=state.deadline,
            )
        if needs_adjudication:
            required_literal = _required_trailing_boundary_literal(request.pattern)
            if required_literal is None or required_literal in match.content:
                state.requests_requiring_exact_search.add(request)
                python_matches = False
    return python_matches


def _record_streamed_grep_match(
    match: _GrepMatch,
    state: _StreamedGrepState,
) -> None:
    for request in state.requests:
        if (
            request.max_results > 0
            and _streamed_match_can_improve(request, match, state)
            and _streamed_request_matches(request, match, state)
        ):
            _insert_streamed_match(request, match, state)


def _read_streamed_grep_output(
    process: subprocess.Popen[bytes],
    process_state: _BoundedProcessState,
    search_state: _StreamedGrepState,
) -> None:
    pipe = process.stdout
    assert pipe is not None
    try:
        while raw_line := pipe.readline(_GREP_BATCH_MAX_OUTPUT_BYTES + 1):
            if len(raw_line) > _GREP_BATCH_MAX_OUTPUT_BYTES:
                raise _GrepOutputLimitExceeded(
                    "ripgrep emitted an oversized JSON event"
                )
            if not raw_line.endswith(b"\n"):
                raise _GrepExecutionIncomplete(
                    "ripgrep emitted an unterminated JSON event"
                )
            event = _load_ripgrep_json_event(raw_line.decode("utf-8"))
            match = _ripgrep_match_from_event(event)
            if match is None or _is_ignored_grep_path(match.path):
                continue
            _record_streamed_grep_match(match, search_state)
    except _GrepOutputLimitExceeded:
        process_state.overflow.set()
        _terminate_process(process)
    except (
        AssertionError,
        _GrepExecutionIncomplete,
        KeyError,
        OSError,
        RuntimeError,
        TypeError,
        UnicodeError,
        ValueError,
    ) as exc:
        process_state.thread_errors.append(exc)
        _terminate_process(process)


def _streamed_grep_process_threads(
    process: subprocess.Popen[bytes],
    encoded_input: bytes,
    process_state: _BoundedProcessState,
    search_state: _StreamedGrepState,
) -> None:
    process_state.readers = [
        threading.Thread(
            target=copy_context().run,
            args=(_read_streamed_grep_output, process, process_state, search_state),
            daemon=True,
        ),
        threading.Thread(
            target=_read_bounded_process_pipe,
            args=(
                process,
                "stderr",
                _GREP_BATCH_MAX_STDERR_BYTES,
                process_state,
            ),
            daemon=True,
        ),
    ]
    process_state.writer = threading.Thread(
        target=_write_bounded_process_input,
        args=(process, encoded_input, process_state),
        daemon=True,
    )


def _run_streamed_process_workers(
    process: subprocess.Popen[bytes],
    state: _BoundedProcessState,
    timeout: float,
) -> None:
    """Run workers while allowing the parsing reader to drain to EOF."""
    writer = state.writer
    assert writer is not None
    worker_deadline = time.monotonic() + timeout
    try:
        for thread in state.readers:
            thread.start()
            state.started_threads.append(thread)
        writer.start()
        state.started_threads.append(writer)
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            state.timed_out = True

        if not state.timed_out:
            for thread in state.started_threads:
                thread.join(timeout=max(0.0, worker_deadline - time.monotonic()))
    except RuntimeError as exc:
        raise _GrepExecutionIncomplete(
            "grep subprocess worker could not start"
        ) from exc
    finally:
        _cleanup_bounded_process(process, state.started_threads)


def _prepare_streamed_grep(
    requests: Sequence[GrepRequest],
    *,
    deadline: float | None,
    trust_ripgrep_attribution: bool,
) -> tuple[bytes, _StreamedGrepState]:
    retained_slots = sum(
        max(request.max_results, _GREP_BATCH_RESULT_FLOOR) for request in requests
    )
    if retained_slots > _GREP_BATCH_MAX_MATCHES:
        raise _GrepOutputLimitExceeded(
            "streamed grep requested too many retained matches"
        )

    encoded_input = _grep_pattern_input(requests).encode("utf-8")
    if len(encoded_input) > _GREP_BATCH_MAX_PATTERN_BYTES:
        raise _GrepInputLimitExceeded("grep subprocess input is too large")

    regexes = {
        request: None if request.fixed_string else _python_regex(request.pattern)
        for request in requests
    }
    if any(
        regex is None and not request.fixed_string for request, regex in regexes.items()
    ):
        raise _GrepExecutionIncomplete("streamed grep received an unsupported regex")
    return encoded_input, _StreamedGrepState(
        requests=tuple(requests),
        matches={request: [] for request in requests},
        regexes=regexes,
        deadline=deadline,
        trust_ripgrep_attribution=trust_ripgrep_attribution,
    )


def _raise_for_streamed_grep_exit(
    cmd: Sequence[str],
    process: subprocess.Popen[bytes],
    process_state: _BoundedProcessState,
    timeout: float,
) -> None:
    _raise_for_bounded_process_failure(cmd, timeout, process_state)
    if process.returncode in (0, 1):
        return
    stderr = b"".join(process_state.captured["stderr"]).decode("utf-8").strip()
    raise _GrepBatchRejected(stderr or f"exit status {process.returncode}")


def _execute_streamed_grep(
    requests: Sequence[GrepRequest],
    rg: str,
    *,
    deadline: float | None,
    trust_ripgrep_attribution: bool = False,
) -> _StreamedGrepState:
    encoded_input, search_state = _prepare_streamed_grep(
        requests,
        deadline=deadline,
        trust_ripgrep_attribution=trust_ripgrep_attribution,
    )
    cmd = _ripgrep_pattern_file_command(requests[0], rg)
    timeout = _remaining_timeout(deadline, _GREP_BATCH_TIMEOUT_SECONDS)
    process = _open_grep_process(cmd)
    process_state = _BoundedProcessState()
    _streamed_grep_process_threads(
        process,
        encoded_input,
        process_state,
        search_state,
    )
    _run_streamed_process_workers(process, process_state, timeout)
    _raise_for_streamed_grep_exit(cmd, process, process_state, timeout)
    return search_state


def _replace_streamed_request_matches(
    request: GrepRequest,
    replacements: Sequence[_GrepMatch],
    state: _StreamedGrepState,
) -> None:
    for match in state.matches[request]:
        _release_streamed_match(match, state)
    state.matches[request] = []
    for match in replacements:
        _retain_streamed_match(match, state)
        state.matches[request].append(match)


def _resolve_streamed_exact_searches(
    state: _StreamedGrepState,
    rg: str,
) -> None:
    pending = tuple(
        request
        for request in state.requests
        if request in state.requests_requiring_exact_search
    )
    for index, request in enumerate(pending):
        if _deadline_expired(state.deadline):
            state.incomplete_requests.update(pending[index:])
            return
        try:
            exact_state = _execute_streamed_grep(
                (request,),
                rg,
                deadline=state.deadline,
                trust_ripgrep_attribution=True,
            )
            _replace_streamed_request_matches(
                request,
                exact_state.matches[request],
                state,
            )
        except (
            _GrepExecutionIncomplete,
            OSError,
            RuntimeError,
            subprocess.SubprocessError,
            UnicodeError,
            ValueError,
        ) as exc:
            logger.debug(
                "Exact streamed grep was unavailable for %r: %s",
                request.pattern,
                exc,
            )
            state.incomplete_requests.add(request)


def _merge_streamed_grep_results(
    results: _GrepBatchResults,
    search_state: _StreamedGrepState,
) -> None:
    for request, matches in search_state.matches.items():
        results[request] = tuple(match.legacy_line() for match in matches)
    results.incomplete_requests.update(search_state.incomplete_requests)


def _run_streamed_grep_batch(
    requests: Sequence[GrepRequest],
    rg: str,
    *,
    deadline: float | None,
) -> _GrepBatchResults:
    if not requests:
        raise _GrepExecutionIncomplete("streamed grep retry requires requests")

    batched, direct = _partition_grep_requests(requests)
    results = _GrepBatchResults()
    for request in batched:
        results[request] = ()

    searchable = [request for request in batched if request.max_results > 0]
    if searchable:
        search_state = _execute_streamed_grep(
            searchable,
            rg,
            deadline=deadline,
        )
        _resolve_streamed_exact_searches(search_state, rg)
        _merge_streamed_grep_results(results, search_state)

    results.merge(_run_serial_grep_requests(direct, deadline=deadline))
    return results


def _batch_group_key(request: GrepRequest) -> tuple[str, tuple[str, ...], bool]:
    return request.project_root, request.include_globs, request.fixed_string


def _requires_direct_grep(request: GrepRequest) -> bool:
    if "\n" in request.pattern or "\r" in request.pattern:
        return True
    if not request.pattern.isascii():
        return True
    return not request.fixed_string and _python_regex(request.pattern) is None


def _partition_grep_requests(
    requests: Sequence[GrepRequest],
) -> tuple[list[GrepRequest], list[GrepRequest]]:
    batched: list[GrepRequest] = []
    direct: list[GrepRequest] = []
    for request in requests:
        target = direct if _requires_direct_grep(request) else batched
        target.append(request)
    return batched, direct


def _run_ripgrep_pattern_file(
    requests: Sequence[GrepRequest],
    rg: str,
    timeout: float = _GREP_BATCH_TIMEOUT_SECONDS,
    *,
    deadline: float | None = None,
) -> list[_GrepMatch]:
    representative = requests[0]
    cmd = _ripgrep_pattern_file_command(representative, rg)
    result = _run_bounded_subprocess(
        cmd,
        input_text=_grep_pattern_input(requests),
        timeout=_remaining_timeout(deadline, timeout),
    )
    if result.returncode not in (0, 1):
        msg = result.stderr.strip() or f"exit status {result.returncode}"
        raise _GrepBatchRejected(msg)
    return _parse_ripgrep_json_matches(result.stdout, deadline=deadline)


def _grep_stdin_chunks(
    contents: Sequence[str],
    limit: int,
) -> Iterator[tuple[int, list[str]]]:
    """Yield ``(offset, lines)`` groups whose encoded stdin fits in ``limit``.

    A single line wider than the cap cannot be sent at all, so it keeps the
    fail-closed behavior rather than being silently dropped from adjudication.
    """
    chunk: list[str] = []
    chunk_bytes = 0
    offset = 0
    for index, content in enumerate(contents):
        line_bytes = len(content.encode("utf-8")) + 1
        if line_bytes > limit:
            raise _GrepInputLimitExceeded("grep adjudication line is too large")
        if chunk and chunk_bytes + line_bytes > limit:
            yield offset, chunk
            chunk = []
            chunk_bytes = 0
            offset = index
        chunk.append(content)
        chunk_bytes += line_bytes
    if chunk:
        yield offset, chunk


def _ripgrep_stdin_match_positions(
    pattern: str,
    contents: Sequence[str],
    rg: str,
    *,
    deadline: float | None = None,
) -> set[int]:
    """Return the 0-based positions of the given lines that ripgrep matches.

    The candidate lines are adjudicated in stdin-sized chunks. A repository
    can hold more divergent lines than one bounded stdin write allows, and a
    direct per-pattern search would have resolved all of them, so refusing the
    whole request there would drop real evidence.
    """
    positions: set[int] = set()
    for offset, chunk in _grep_stdin_chunks(contents, _GREP_UNICODE_MAX_INPUT_BYTES):
        if _deadline_expired(deadline):
            raise _GrepDeadlineExceeded("deadline exceeded while adjudicating grep")
        result = _run_bounded_subprocess(
            [
                rg,
                "--no-config",
                "-n",
                "--no-heading",
                "--color",
                "never",
                "--",
                pattern,
                "-",
            ],
            input_text="\n".join(chunk) + "\n",
            timeout=_remaining_timeout(deadline, _GREP_REQUEST_TIMEOUT_SECONDS),
            input_limit=_GREP_UNICODE_MAX_INPUT_BYTES,
        )
        if result.returncode not in (0, 1):
            msg = result.stderr.strip() or f"exit status {result.returncode}"
            raise RuntimeError(msg)
        for line in result.stdout.split("\n"):
            prefix = line.split(":", 1)[0]
            if prefix.isdigit():
                positions.add(offset + int(prefix) - 1)
    return positions


def _rust_and_python_word_classes_can_differ(
    content: str,
    *,
    deadline: float | None = None,
) -> bool:
    for index, character in enumerate(content):
        if index % 4096 == 0 and _deadline_expired(deadline):
            raise _GrepDeadlineExceeded(
                "deadline exceeded while checking Unicode classes"
            )
        if character.isascii():
            continue
        if (character.isalnum() or character == "_") != _is_rust_word(character):
            return True
    return False


def _is_rust_word(character: str) -> bool:
    category = unicodedata.category(character)
    return (
        category[0] in {"L", "M"}
        or category in {"Nd", "Nl", "Pc"}
        or character in {"\u200c", "\u200d"}
        or any(first <= character <= last for first, last in _LETTERLIKE_SYMBOLS)
    )


def _word_divergent_lines(
    non_ascii_lines: Sequence[tuple[int, str]],
    *,
    deadline: float | None,
) -> list[tuple[int, str]]:
    divergent: list[tuple[int, str]] = []
    for index, line in enumerate(non_ascii_lines):
        if index % 64 == 0 and _deadline_expired(deadline):
            raise _GrepDeadlineExceeded(
                "deadline exceeded while checking non-ASCII lines"
            )
        if _rust_and_python_word_classes_can_differ(line[1], deadline=deadline):
            divergent.append(line)
    return divergent


def _space_divergent_lines(
    grep_matches: Sequence[_GrepMatch],
) -> list[tuple[int, str]]:
    return [
        (index, match.content)
        for index, match in enumerate(grep_matches)
        if _contains_engine_divergent_space(match.content)
    ]


def _unicode_sensitive_lines(
    request: GrepRequest,
    non_ascii_lines: Sequence[tuple[int, str]],
    word_divergent_lines: Sequence[tuple[int, str]],
    space_divergent_lines: Sequence[tuple[int, str]] = (),
) -> list[tuple[int, str]]:
    if request.fixed_string:
        return []
    sensitive: dict[int, str] = {}
    if _ENGINE_SENSITIVE_SPACE_PATTERN.search(request.pattern):
        sensitive.update(space_divergent_lines)
    if non_ascii_lines:
        if _UNICODE_CASE_INSENSITIVE_PATTERN.search(request.pattern):
            sensitive.update(non_ascii_lines)
        elif _UNICODE_WORD_PATTERN.search(request.pattern):
            sensitive.update(word_divergent_lines)
    return sorted(sensitive.items())


def _non_ascii_line_overrides(
    request: GrepRequest,
    non_ascii_lines: Sequence[tuple[int, str]],
    word_divergent_lines: Sequence[tuple[int, str]],
    rg: str,
    *,
    space_divergent_lines: Sequence[tuple[int, str]] = (),
    deadline: float | None = None,
) -> dict[int, bool] | None:
    # After POSIX-class translation two engine-sensitive constructs remain in
    # classifier patterns. \b: ripgrep's UTS#18 word class includes combining
    # marks, join controls, and non-decimal numerics that Python's re does not
    # (and vice versa). \s: Python's re matches U+001C-U+001F, which ripgrep's
    # Unicode White_Space class excludes. Let ripgrep itself adjudicate the
    # affected lines so batched attribution matches what a per-pattern search
    # returns. Fixed strings are byte-exact substring checks and never diverge.
    sensitive_lines = _unicode_sensitive_lines(
        request, non_ascii_lines, word_divergent_lines, space_divergent_lines
    )
    if not sensitive_lines:
        return None
    matched = _ripgrep_stdin_match_positions(
        request.pattern,
        [content for _, content in sensitive_lines],
        rg,
        deadline=deadline,
    )
    return {
        index: position in matched
        for position, (index, _) in enumerate(sensitive_lines)
    }


def _request_matches_line(
    request: GrepRequest,
    regex: re.Pattern[str] | None,
    content: str,
) -> bool:
    if request.fixed_string:
        return request.pattern in content
    return regex is not None and regex.search(content) is not None


def _classify_grep_request(
    request: GrepRequest,
    grep_matches: Iterable[_GrepMatch],
    overrides: dict[int, bool] | None = None,
    *,
    deadline: float | None = None,
) -> tuple[str, ...]:
    if request.max_results <= 0:
        return ()
    regex = None if request.fixed_string else _python_regex(request.pattern)
    limit = max(request.max_results, _GREP_BATCH_RESULT_FLOOR)
    matches: list[str] = []
    for index, grep_match in enumerate(grep_matches):
        if index % 256 == 0 and _deadline_expired(deadline):
            raise _GrepDeadlineExceeded("deadline exceeded while classifying grep")
        override = overrides.get(index) if overrides is not None else None
        is_match = (
            override
            if override is not None
            else _request_matches_line(request, regex, grep_match.content)
        )
        if not is_match:
            continue
        matches.append(grep_match.legacy_line())
        if len(matches) >= limit:
            break
    return tuple(matches)


def _run_serial_grep_requests(
    requests: Sequence[GrepRequest],
    *,
    deadline: float | None = None,
) -> _GrepBatchResults:
    results = _GrepBatchResults()
    for request in requests:
        if _deadline_expired(deadline):
            break
        try:
            direct_results = _run_grep_request(
                request,
                deadline=deadline,
                require_complete=True,
            )
        except _GrepExecutionIncomplete:
            continue
        results[request] = tuple(direct_results)
    return results


def _run_ripgrep_batch(
    requests: Sequence[GrepRequest],
    rg: str,
    timeout: float = _GREP_BATCH_TIMEOUT_SECONDS,
    *,
    deadline: float | None = None,
) -> _GrepBatchResults:
    batched, direct = _partition_grep_requests(requests)
    batch_results = _GrepBatchResults()
    if not batched:
        return _run_serial_grep_requests(direct, deadline=deadline)

    grep_matches = _run_ripgrep_pattern_file(batched, rg, timeout, deadline=deadline)
    non_ascii_lines = [
        (index, match.content)
        for index, match in enumerate(grep_matches)
        if not match.content.isascii()
    ]
    word_divergent_lines = _word_divergent_lines(non_ascii_lines, deadline=deadline)
    has_space_pattern = any(
        not request.fixed_string
        and _ENGINE_SENSITIVE_SPACE_PATTERN.search(request.pattern)
        for request in batched
    )
    space_divergent_lines = (
        _space_divergent_lines(grep_matches) if has_space_pattern else []
    )
    unicode_adjudications = 0
    for request in batched:
        if _deadline_expired(deadline):
            break
        sensitive_lines = _unicode_sensitive_lines(
            request, non_ascii_lines, word_divergent_lines, space_divergent_lines
        )
        overrides: dict[int, bool] | None = None
        request_incomplete = False
        if sensitive_lines:
            unresolved = {index: False for index, _ in sensitive_lines}
            if unicode_adjudications < _GREP_UNICODE_MAX_ADJUDICATIONS:
                unicode_adjudications += 1
                try:
                    overrides = _non_ascii_line_overrides(
                        request,
                        non_ascii_lines,
                        word_divergent_lines,
                        rg,
                        space_divergent_lines=space_divergent_lines,
                        deadline=deadline,
                    )
                except (
                    _GrepExecutionIncomplete,
                    OSError,
                    RuntimeError,
                    subprocess.SubprocessError,
                    UnicodeError,
                    ValueError,
                ) as exc:
                    if _deadline_expired(deadline):
                        break
                    logger.debug(
                        "Treating unresolved engine-sensitive matches as non-matches "
                        "for %r: %s",
                        request.pattern,
                        exc,
                    )
                    overrides = unresolved
                    request_incomplete = True
            else:
                logger.debug(
                    "Unicode adjudication cap reached for %r; retaining only "
                    "unambiguous matches",
                    request.pattern,
                )
                overrides = unresolved
                request_incomplete = True
        try:
            batch_results[request] = _classify_grep_request(
                request,
                grep_matches,
                overrides,
                deadline=deadline,
            )
            if request_incomplete:
                batch_results.incomplete_requests.add(request)
        except (
            _GrepExecutionIncomplete,
            OSError,
            RuntimeError,
            subprocess.SubprocessError,
            UnicodeError,
            ValueError,
        ) as exc:
            logger.debug(
                "Grep attribution was incomplete for %r: %s",
                request.pattern,
                exc,
            )
    batch_results.merge(_run_serial_grep_requests(direct, deadline=deadline))
    return batch_results


def _group_grep_requests(
    requests: Sequence[GrepRequest],
) -> dict[tuple[str, tuple[str, ...], bool], list[GrepRequest]]:
    groups: dict[tuple[str, tuple[str, ...], bool], list[GrepRequest]] = {}
    for request in requests:
        groups.setdefault(_batch_group_key(request), []).append(request)
    return groups


def _try_streamed_grep_retry(
    requests: Sequence[GrepRequest],
    rg: str,
    *,
    deadline: float | None,
) -> _GrepBatchResults | None:
    if _deadline_expired(deadline):
        return None
    try:
        return _run_streamed_grep_batch(requests, rg, deadline=deadline)
    except (
        _GrepExecutionIncomplete,
        _GrepBatchRejected,
        OSError,
        subprocess.TimeoutExpired,
        UnicodeError,
        ValueError,
    ) as exc:
        logger.debug("streamed grep was unavailable: %s", exc)
        return None


def _recover_from_grep_resource_limit(
    requests: Sequence[GrepRequest],
    rg: str,
    exc: _GrepExecutionIncomplete,
    *,
    deadline: float | None,
) -> _GrepBatchResults:
    if isinstance(exc, _GrepOutputLimitExceeded):
        streamed = _try_streamed_grep_retry(
            requests,
            rg,
            deadline=deadline,
        )
        if streamed is not None:
            return streamed
    if len(requests) <= 1 or _deadline_expired(deadline):
        logger.debug("grep request exceeded a resource limit: %s", exc)
        return _GrepBatchResults()

    midpoint = len(requests) // 2
    logger.debug("splitting oversized grep batch of %d requests", len(requests))
    results = _GrepBatchResults()
    results.merge(_execute_grep_chunk(requests[:midpoint], rg, deadline=deadline))
    if not _deadline_expired(deadline):
        results.merge(_execute_grep_chunk(requests[midpoint:], rg, deadline=deadline))
    return results


def _execute_grep_chunk(
    requests: Sequence[GrepRequest],
    rg: str,
    *,
    deadline: float | None = None,
) -> _GrepBatchResults:
    try:
        return _run_ripgrep_batch(requests, rg, deadline=deadline)
    except (_GrepOutputLimitExceeded, _GrepInputLimitExceeded) as exc:
        return _recover_from_grep_resource_limit(
            requests,
            rg,
            exc,
            deadline=deadline,
        )
    except (
        _GrepExecutionIncomplete,
        subprocess.TimeoutExpired,
    ) as exc:
        logger.debug("batched grep was incomplete; not retrying: %s", exc)
        return _GrepBatchResults()
    except (
        OSError,
        RuntimeError,
        UnicodeError,
        ValueError,
    ) as exc:
        logger.debug("batched grep failed; using serial fallback: %s", exc)
        return _run_serial_grep_requests(requests, deadline=deadline)


def _grep_request_chunks(
    requests: Sequence[GrepRequest],
) -> Iterator[list[GrepRequest]]:
    chunk: list[GrepRequest] = []
    pattern_bytes = 0
    for request in requests:
        request_bytes = len(request.pattern.encode("utf-8")) + 1
        if chunk and (
            len(chunk) >= _GREP_BATCH_SIZE
            or pattern_bytes + request_bytes > _GREP_BATCH_MAX_PATTERN_BYTES
        ):
            yield chunk
            chunk = []
            pattern_bytes = 0
        chunk.append(request)
        pattern_bytes += request_bytes
    if chunk:
        yield chunk


# ---------------------------------------------------------------------------
# In-process batch backend, used when ripgrep is not installed.
#
# Without ripgrep every request used to start its own `grep -r`, one process
# per pattern over the whole tree: thousands of processes on a real project,
# minutes of wall time, and a grep-verification budget that runs out (the scan
# is then incomplete and uploads are refused). This backend reads each
# candidate file once, finds the lines that contain the literal every match of
# a request must contain, and decides each request on those lines with the
# same Python classifier the ripgrep batch path uses. Requests it cannot
# decide in Python (non-ASCII or multi-line patterns, untranslatable regex)
# keep the one-pattern subprocess path.
# ---------------------------------------------------------------------------

_PY_BACKEND_MIN_ANCHOR = 2
_PY_BACKEND_DEADLINE_STRIDE = 64
# Most text the in-process backend will hold for one scan (all glob sets).
_PY_BACKEND_DEFAULT_MAX_BYTES = 512 * 1024 * 1024


def _env_byte_limit(name: str, default: int) -> int:
    """A positive integer from the environment; a bad value never breaks a scan."""
    raw = os.getenv(name, "").strip()
    try:
        value = int(raw)
    except ValueError:
        if raw:
            logger.warning("Ignoring invalid %s=%r; using %d", name, raw, default)
        return default
    return value if value > 0 else default


_PY_BACKEND_MAX_TOTAL_BYTES = _env_byte_limit(
    "SKYLOS_GREP_MAX_BYTES", _PY_BACKEND_DEFAULT_MAX_BYTES
)
_PY_WORD_INDEX_MIN_BYTES = 256 * 1024
_PY_WORD_INDEX_THRESHOLD = 4
_ASCII_WORD_RE = re.compile(r"[A-Za-z0-9_]+")
_ASCII_WORD_BYTES_RE = re.compile(rb"[A-Za-z0-9_]+")


class _PythonCorpusTooLarge(RuntimeError):
    """The in-process corpus would exceed its memory cap."""


# Characters that are literal when unescaped outside a class ("." is not).
_REGEX_ESCAPED_LITERALS = frozenset(".-/:=,'\"#@%&~<>!;` ")
# Characters that are literal when escaped.
_REGEX_ESCAPED_METACHARS = _REGEX_ESCAPED_LITERALS | frozenset("()[]{}|*+?^$\\")
_VERBOSE_FLAG_PATTERN = re.compile(r"\(\?[a-z-]*x")
_COUNTED_QUANTIFIER_PATTERN = re.compile(r"\{(?:[0-9]+(?:,[0-9]*)?|,[0-9]*)\}")


def _is_ascii_word_char(char: str) -> bool:
    return char.isascii() and (char.isalnum() or char == "_")


def _char_class_escape_is_nonword(body: str, index: int) -> tuple[int, bool]:
    length = len(body)
    if index + 1 >= length:
        return length, False
    esc = body[index + 1]
    next_index = index + 2
    if esc in "sWtnrfv":
        return next_index, True
    if esc == "x" and next_index + 2 <= length:
        try:
            decoded = chr(int(body[next_index : next_index + 2], 16))
        except ValueError:
            return next_index, False
        return next_index + 2, not _is_ascii_word_char(decoded)
    ok = esc in _REGEX_ESCAPED_METACHARS and not _is_ascii_word_char(esc)
    return next_index, ok


def _char_class_posix_is_nonword(body: str, index: int) -> tuple[int, bool]:
    close = body.find(":]", index + 2)
    if close == -1:
        return len(body), False
    ok = body[index + 2 : close] in {"space", "blank", "punct"}
    return close + 2, ok


def _step_char_class_atom(body: str, index: int) -> tuple[int, bool]:
    ch = body[index]
    if ch == "[" and body.startswith("[:", index):
        return _char_class_posix_is_nonword(body, index)
    if ch == "\\":
        return _char_class_escape_is_nonword(body, index)
    if ch == "-" and 0 < index < len(body) - 1:
        return index + 1, False
    return index + 1, not _is_ascii_word_char(ch)


def _char_class_is_nonword(body: str) -> bool:
    """True only when every character the bracket body can match is non-word."""
    if not body or body.startswith("^"):
        return False
    if body == "[:space:]":
        return True
    index = 0
    length = len(body)
    while index < length:
        index, ok = _step_char_class_atom(body, index)
        if not ok:
            return False
    return True


def _skip_bracket_body(pattern: str, pos: int) -> int:
    length = len(pattern)
    while pos < length and pattern[pos] != "]":
        if pattern[pos] == "[" and pattern.startswith("[:", pos):
            close = pattern.find(":]", pos + 2)
            pos = close + 2 if close != -1 else length
            continue
        pos += 2 if pattern[pos] == "\\" else 1
    return pos


def _scan_char_class(pattern: str, index: int) -> tuple[int, bool]:
    """Skip a bracket expression starting at ``index``; report if non-word-only."""
    length = len(pattern)
    start = index + 1
    pos = start
    if pos < length and pattern[pos] == "^":
        pos += 1
    if pos < length and pattern[pos] == "]":
        pos += 1
    pos = _skip_bracket_body(pattern, pos)
    end = min(pos + 1, length)
    return end, _char_class_is_nonword(pattern[start:pos])


def _outer_group_prefix(pattern: str) -> int:
    if len(pattern) < 2 or pattern[0] != "(" or pattern[-1] != ")":
        return 0
    if pattern.startswith("(?:"):
        return 3
    return 0 if pattern.startswith("(?") else 1


def _group_closes_at_end(pattern: str) -> bool:
    depth = 0
    index = 0
    length = len(pattern)
    while index < length:
        char = pattern[index]
        if char == "\\" and index + 1 < length:
            index += 2
            continue
        if char == "[":
            index, _ = _scan_char_class(pattern, index)
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index == length - 1
        index += 1
    return False


def _unwrap_outer_group(pattern: str) -> str:
    """Strip a single non-quantified outer ``(...)`` or ``(?:...)`` group."""
    while True:
        prefix = _outer_group_prefix(pattern)
        if not prefix or not _group_closes_at_end(pattern):
            return pattern
        pattern = pattern[prefix:-1]


def _split_top_level_alternation(pattern: str) -> list[str] | None:
    branches: list[str] = []
    start = 0
    depth = 0
    index = 0
    length = len(pattern)
    while index < length:
        char = pattern[index]
        if char == "\\" and index + 1 < length:
            index += 2
            continue
        if char == "[":
            index, _ = _scan_char_class(pattern, index)
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif char == "|" and depth == 0:
            branches.append(pattern[start:index])
            start = index + 1
        index += 1
    if not branches:
        return None
    branches.append(pattern[start:])
    return branches


def _consume_optional_quantifier(pattern: str, index: int) -> tuple[int, bool, bool]:
    """Return ``(next_index, is_optional, is_repeated)`` for a trailing quantifier."""
    if index >= len(pattern):
        return index, False, False
    ch = pattern[index]
    if ch in "?*":
        return index + 1, True, ch == "*"
    if ch == "+":
        return index + 1, False, True
    if ch == "{":
        match = _COUNTED_QUANTIFIER_PATTERN.match(pattern, index)
        if match is not None:
            return match.end(), True, True
    return index, False, False


class _BranchAnchorState:
    """Tracks literal runs and word-bounded ASCII tokens along one regex branch."""

    __slots__ = (
        "runs",
        "words",
        "current",
        "word_chars",
        "word_start_bounded",
        "pending_word",
        "at_nonword",
    )

    def __init__(self) -> None:
        self.runs: list[str] = []
        self.words: set[str] = set()
        self.current: list[str] = []
        self.word_chars: list[str] = []
        self.word_start_bounded = False
        self.pending_word: str | None = None
        self.at_nonword = False

    def end_run(self) -> None:
        if self.current:
            self.runs.append("".join(self.current))
            self.current.clear()

    def close_word(self, *, bounded_end: bool) -> None:
        if bounded_end and self.pending_word is not None:
            self.words.add(self.pending_word)
        self.pending_word = None
        if self.word_chars and self.word_start_bounded and bounded_end:
            self.words.add("".join(self.word_chars))
        self.word_chars.clear()
        self.word_start_bounded = False

    def note_optional_nonword(self) -> None:
        self.end_run()
        if self.word_chars:
            self.pending_word = (
                "".join(self.word_chars) if self.word_start_bounded else None
            )
            self.word_chars.clear()
            self.word_start_bounded = False

    def note_mandatory_nonword(self) -> None:
        self.end_run()
        self.close_word(bounded_end=True)
        self.at_nonword = True

    def note_unknown(self) -> None:
        self.end_run()
        self.close_word(bounded_end=False)
        self.at_nonword = False

    def push_literal(self, literal: str, next_ch: str) -> None:
        is_word = _is_ascii_word_char(literal)
        if next_ch and next_ch in "?*{":
            if is_word:
                self.note_unknown()
            else:
                self.note_optional_nonword()
            return
        self.current.append(literal)
        is_plus = next_ch == "+"
        if is_plus:
            self.end_run()
        if is_word:
            self.pending_word = None
            if not self.word_chars:
                self.word_start_bounded = self.at_nonword
            self.word_chars.append(literal)
            self.at_nonword = False
            if is_plus:
                self.close_word(bounded_end=False)
        else:
            self.close_word(bounded_end=True)
            self.at_nonword = True


def _skip_hex_or_property_escape(pattern: str, index: int, escaped: str) -> int:
    length = len(pattern)
    if index < length and pattern[index] == "{":
        close = pattern.find("}", index)
        return close + 1 if close != -1 else length
    if escaped in "pP":
        return index + 1
    width = {"x": 2, "u": 4, "U": 8}[escaped]
    while (
        width
        and index < length
        and pattern[index] in "0123456789abcdefABCDEF"
    ):
        index += 1
        width -= 1
    return index


def _apply_nonword_quantifier(
    state: _BranchAnchorState,
    pattern: str,
    index: int,
    *,
    is_nonword: bool,
) -> int:
    next_index, is_optional, _ = _consume_optional_quantifier(pattern, index)
    if not is_nonword:
        state.note_unknown()
    elif is_optional:
        state.note_optional_nonword()
    else:
        state.note_mandatory_nonword()
    return next_index


def _step_escape_anchor(
    pattern: str, index: int, depth: int, state: _BranchAnchorState
) -> int | None:
    escaped = pattern[index + 1]
    next_index = index + 2
    if escaped in "0123456789":
        return None
    if escaped in "xuUpP":
        next_index = _skip_hex_or_property_escape(pattern, next_index, escaped)
        if depth == 0:
            state.note_unknown()
        return next_index
    if depth > 0:
        return next_index
    if escaped == "b":
        state.note_mandatory_nonword()
    elif escaped in {"s", "W"}:
        return _apply_nonword_quantifier(
            state, pattern, next_index, is_nonword=True
        )
    elif escaped in _REGEX_ESCAPED_METACHARS:
        next_ch = pattern[next_index] if next_index < len(pattern) else ""
        state.push_literal(escaped, next_ch)
    else:
        state.note_unknown()
    return next_index


def _step_top_level_char(
    pattern: str, index: int, char: str, state: _BranchAnchorState
) -> int | None:
    if char == "{":
        state.note_unknown()
        quantifier = _COUNTED_QUANTIFIER_PATTERN.match(pattern, index)
        return quantifier.end() if quantifier is not None else None
    if char == "^":
        state.end_run()
        state.close_word(bounded_end=False)
        state.at_nonword = True
        return index + 1
    if char == "$":
        state.note_mandatory_nonword()
        return index + 1
    if (
        char.isalnum()
        or char == "_"
        or (char in _REGEX_ESCAPED_LITERALS and char != ".")
    ):
        next_index = index + 1
        next_ch = pattern[next_index] if next_index < len(pattern) else ""
        state.push_literal(char, next_ch)
        return next_index
    state.note_unknown()
    return index + 1


def _step_group_paren(
    char: str, index: int, depth: int, state: _BranchAnchorState
) -> tuple[int, int]:
    if char == "(":
        if depth == 0:
            state.note_unknown()
        return index + 1, depth + 1
    next_depth = max(0, depth - 1)
    if next_depth == 0:
        state.note_unknown()
    return index + 1, next_depth


def _step_branch_token(
    pattern: str, index: int, depth: int, state: _BranchAnchorState
) -> tuple[int | None, int]:
    char = pattern[index]
    if char == "\\" and index + 1 < len(pattern):
        return _step_escape_anchor(pattern, index, depth, state), depth
    if char == "[":
        next_index, nonword_class = _scan_char_class(pattern, index)
        if depth == 0:
            next_index = _apply_nonword_quantifier(
                state, pattern, next_index, is_nonword=nonword_class
            )
        return next_index, depth
    if char in "()":
        return _step_group_paren(char, index, depth, state)
    if depth > 0:
        return index + 1, depth
    next_index = (
        None if char == "|" else _step_top_level_char(pattern, index, char, state)
    )
    return next_index, depth


def _extract_branch_anchors(pattern: str) -> tuple[list[str], set[str]] | None:
    state = _BranchAnchorState()
    depth = 0
    index = 0
    length = len(pattern)
    while index < length:
        next_index, depth = _step_branch_token(pattern, index, depth, state)
        if next_index is None:
            return None
        index = next_index
    state.end_run()
    state.close_word(bounded_end=False)
    return state.runs, state.words


def _intersect_branch_anchors(
    parsed_branches: Sequence[tuple[list[str], set[str]]],
) -> tuple[list[str], set[str]]:
    common_words = set(parsed_branches[0][1])
    for _runs, words in parsed_branches[1:]:
        common_words &= words
    candidates = list(dict.fromkeys(r for runs, _ in parsed_branches for r in runs))
    common_runs = [
        candidate
        for candidate in candidates
        if all(any(candidate in run for run in runs) for runs, _ in parsed_branches)
    ]
    return common_runs, common_words


def _pattern_anchors(
    pattern: str, _depth: int = 0
) -> tuple[list[str], set[str]] | None:
    if _depth > 4:
        return None
    unwrapped = _unwrap_outer_group(pattern)
    branches = _split_top_level_alternation(unwrapped)
    if branches is None:
        return _extract_branch_anchors(unwrapped)
    parsed_branches: list[tuple[list[str], set[str]]] = []
    for branch in branches:
        if not branch:
            return [], set()
        parsed = _pattern_anchors(branch, _depth + 1)
        if parsed is None:
            return None
        parsed_branches.append(parsed)
    return _intersect_branch_anchors(parsed_branches)


def _required_literal(request: GrepRequest) -> str | None:
    """A substring every line matching the request must contain, or None.

    Fixed strings are their own literal. For a regex, top-level runs of
    mandatory literal atoms count (including substrings required by every branch
    of a top-level alternation): anything inside an optional or repeated atom
    or an unanalyzed construct cannot establish a mandatory substring.
    """
    pattern = request.pattern
    if request.fixed_string:
        return pattern if pattern else None
    if _UNICODE_CASE_INSENSITIVE_PATTERN.search(
        pattern
    ) or _VERBOSE_FLAG_PATTERN.search(pattern):
        return None
    parsed = _pattern_anchors(pattern)
    if parsed is None:
        return None
    runs, _words = parsed
    best = max(runs, key=len, default="")
    return best if len(best) >= _PY_BACKEND_MIN_ANCHOR else None


def _fixed_string_interior_words(text: str) -> tuple[str, ...]:
    """Maximal ASCII word tokens bounded on both sides by non-word chars."""
    length = len(text)
    if length < 3:
        return ()
    words: list[str] = []
    for match in _ASCII_WORD_RE.finditer(text):
        start, end = match.span()
        if start > 0 and end < length:
            words.append(match.group(0))
    return tuple(dict.fromkeys(words))


def _required_words(request: GrepRequest) -> tuple[str, ...]:
    """ASCII word tokens every line matching ``request`` must contain whole."""
    pattern = request.pattern
    if request.fixed_string:
        return _fixed_string_interior_words(pattern)
    if _UNICODE_CASE_INSENSITIVE_PATTERN.search(
        pattern
    ) or _VERBOSE_FLAG_PATTERN.search(pattern):
        return ()
    parsed = _pattern_anchors(pattern)
    if parsed is None:
        return ()
    _runs, words = parsed
    return tuple(words)


@dataclass(slots=True)
class _PythonGrepCorpus:
    """Text of the files one glob set selects, read once per scan."""

    paths: list[str]
    blob: bytes
    file_starts: list[int]
    file_ends: list[int]
    non_utf8: list[bytes] = field(default_factory=list)
    non_utf8_hits: dict[str, bool] = field(default_factory=dict)
    anchor_hits: dict[str, list[tuple[int, int, int]]] = field(default_factory=dict)
    engine_sensitive_line_starts: frozenset[int] | None = None
    path_to_idx: dict[str, int] | None = None
    words_indexed: bool = False
    word_queries: int = 0


class _AllCorpusLines:
    """Reusable lazy view of every (file_idx, line_start, line_end) in a corpus."""

    __slots__ = ("_corpus",)

    def __init__(self, corpus: _PythonGrepCorpus) -> None:
        self._corpus = corpus

    def __iter__(self) -> Iterator[tuple[int, int, int]]:
        blob = self._corpus.blob
        for file_idx, (fstart, fend) in enumerate(
            zip(self._corpus.file_starts, self._corpus.file_ends)
        ):
            pos = fstart
            while True:
                nl = blob.find(b"\n", pos, fend)
                if nl == -1:
                    yield (file_idx, pos, fend)
                    break
                yield (file_idx, pos, nl)
                pos = nl + 1


_PYTHON_GREP_CACHE_LOCK = threading.Lock()


@dataclass(slots=True)
class _PythonGrepCache:
    scope: object
    target: str
    lock: threading.Lock = field(default_factory=threading.Lock)
    loaded_bytes: int = 0
    materialized_bytes: int = 0
    # Set once the memory cap is hit: later requests skip straight to the
    # subprocess path instead of re-reading files until the cap trips again.
    disabled: bool = False
    incomplete: bool = False
    file_text: dict[str, str | None] = field(default_factory=dict)
    normalized_bytes: dict[str, bytes | None] = field(default_factory=dict)
    word_paths: dict[bytes, list[str]] = field(default_factory=dict)
    indexed_word_paths: set[str] = field(default_factory=set)
    walked_files: list[tuple[str, str, str]] | None = None
    resolved_base: str | None = None
    # Files that are not valid UTF-8. ripgrep reports their lines as raw bytes,
    # which the batch path never trusts as evidence; requests matching there
    # keep the one-pattern subprocess path so both backends agree.
    non_utf8: dict[str, bytes] = field(default_factory=dict)
    corpora: dict[tuple[str, ...], _PythonGrepCorpus] = field(default_factory=dict)
    corpora_by_files: dict[tuple[str, ...], _PythonGrepCorpus] = field(
        default_factory=dict
    )


# One cache per verification scope, carried in the context (worker threads
# started with copy_context share it; separate scans never do).
_PYTHON_GREP_CACHES: ContextVar[dict[str, _PythonGrepCache] | None] = ContextVar(
    "python_grep_caches", default=None
)


def _python_grep_cache(target: str) -> _PythonGrepCache:
    caches = _PYTHON_GREP_CACHES.get()
    if caches is None:
        # Outside a verification scope (direct calls, tests): nothing to reuse.
        return _PythonGrepCache(scope=None, target=target)
    with _PYTHON_GREP_CACHE_LOCK:
        cache = caches.get(target)
        if cache is None:
            cache = _PythonGrepCache(scope=_GREP_SCOPE.get(), target=target)
            caches[target] = cache
        return cache


def _excluded_walk_directory(
    name: str, relative: str, prune_names: Sequence[str]
) -> bool:
    if name in _GREP_EXCLUDE_DIRS or name.endswith(".egg-info"):
        return True
    return any(
        relative == prune or relative.endswith("/" + prune) for prune in prune_names
    )


def _matches_any_glob(name: str, relative: str, globs: tuple[str, ...]) -> bool:
    """ripgrep -g semantics: a glob without "/" matches the file name anywhere."""
    for glob in globs:
        candidate = relative if "/" in glob else name
        if fnmatch.fnmatchcase(candidate, glob.lstrip("/")):
            return True
    return False


def _python_grep_globs_supported(globs: tuple[str, ...]) -> bool:
    """Use the fast path only for basename globs with matching semantics."""
    return bool(globs) and all(
        glob
        and not glob.startswith("!")
        and not any(character in glob for character in "/\\{}")
        for glob in globs
    )


def _split_suffix_globs(
    globs: tuple[str, ...],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    suffixes: list[str] = []
    other: list[str] = []
    for glob in globs:
        if (
            glob.startswith("*")
            and len(glob) > 1
            and not any(ch in glob[1:] for ch in "*?[]/\\")
        ):
            suffixes.append(glob[1:])
        else:
            other.append(glob)
    return tuple(suffixes), tuple(other)


def _scan_grep_directory(
    directory: str,
    relative_dir: str,
    prune_names: Sequence[str],
    entries: list[tuple[str, str, str]],
) -> list[tuple[str, str, str]]:
    subdirs: list[tuple[str, str, str]] = []
    with os.scandir(directory) as scan_iter:
        for entry in scan_iter:
            name = entry.name
            try:
                if entry.is_symlink():
                    continue
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                is_dir = False
            child = f"{relative_dir}/{name}" if relative_dir else name
            if not is_dir:
                entries.append((name, child, entry.path))
            elif not _excluded_walk_directory(name, child, prune_names):
                subdirs.append((name, entry.path, child))
    subdirs.sort(key=lambda item: item[0], reverse=True)
    return subdirs


def _walk_python_grep_entries(
    target: str, deadline: float | None
) -> list[tuple[str, str, str]]:
    prune_names = _scope_prune_names()
    entries: list[tuple[str, str, str]] = []
    stack: list[tuple[str, str]] = [(target, "")]
    while stack:
        directory, relative_dir = stack.pop()
        if _deadline_expired(deadline):
            raise _GrepDeadlineExceeded("deadline exceeded while listing files")
        for _name, subpath, child in _scan_grep_directory(
            directory, relative_dir, prune_names, entries
        ):
            stack.append((subpath, child))
    entries.sort(key=lambda item: item[2].replace("\\", "/"))
    return entries


def _cached_walked_entries(
    target: str, deadline: float | None
) -> list[tuple[str, str, str]]:
    cache = _python_grep_cache(target)
    if cache.walked_files is None:
        cache.walked_files = _walk_python_grep_entries(target, deadline)
    return cache.walked_files


def _entry_matches_globs(
    name: str,
    relative: str,
    suffixes: tuple[str, ...],
    other_globs: tuple[str, ...],
) -> bool:
    if suffixes and name.endswith(suffixes):
        return True
    return bool(other_globs and _matches_any_glob(name, relative, other_globs))


def _python_grep_files(
    target: str, globs: tuple[str, ...], deadline: float | None
) -> list[str]:
    """Files ripgrep would search for these globs, in deterministic order."""
    if os.path.isfile(target):
        name = os.path.basename(target)
        return [target] if _matches_any_glob(name, name, globs) else []
    if not os.path.isdir(target):
        # ripgrep exits with an error for a missing root: never "no matches".
        raise OSError(f"search root is not a directory: {target}")
    walked = _cached_walked_entries(target, deadline)
    suffixes, other_globs = _split_suffix_globs(globs)
    return [
        path
        for name, relative, path in walked
        if _entry_matches_globs(name, relative, suffixes, other_globs)
        and not _is_ignored_grep_path(path)
    ]


def _read_python_grep_bytes(
    target: str,
    path: str,
    max_bytes: int,
    deadline: float | None,
    *,
    logical_base: str | None = None,
    resolved_base: str | None = None,
) -> bytes:
    """Read a regular file beneath the target without following repository links."""
    if not _python_grep_secure_reads_available():
        raise OSError("secure directory-relative reads are unavailable")
    if logical_base is None:
        logical_base = target if os.path.isdir(target) else os.path.dirname(target)
    relative = os.path.relpath(path, logical_base)
    base = resolved_base if resolved_base is not None else os.path.realpath(logical_base)
    parts = relative.split(os.sep)
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise OSError("grep file is outside the search root")
    leaf_name = os.path.basename(parts[-1])
    directory_flags = os.O_RDONLY | os.O_NOFOLLOW
    directory_flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | os.O_NOFOLLOW
    file_flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    directory_fd = os.open(base, directory_flags)
    file_fd: int | None = None
    try:
        for part in parts[:-1]:
            next_fd = os.open(part, directory_flags, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = next_fd
        file_fd = os.open(leaf_name, file_flags, dir_fd=directory_fd)
        opened = os.fstat(file_fd)
        if not stat.S_ISREG(opened.st_mode):
            raise OSError("grep target is not a regular file")
        if opened.st_size > max_bytes:
            raise _PythonCorpusTooLarge("in-process grep corpus exceeds its byte cap")
        chunks: list[bytes] = []
        total = 0
        while True:
            if _deadline_expired(deadline):
                raise _GrepDeadlineExceeded(
                    "deadline exceeded while reading grep files"
                )
            chunk = os.read(file_fd, min(1024 * 1024, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise _PythonCorpusTooLarge(
                    "in-process grep corpus exceeds its byte cap"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(directory_fd)


def _python_grep_secure_reads_available() -> bool:
    return os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW")


def _normalize_corpus_bytes(text: str) -> bytes | None:
    """Normalize file text to match line-by-line newline/CR stripping."""
    if not text:
        return None
    if text.endswith("\n"):
        text = text[:-1]
    if "\r" in text:
        text = text.replace("\r\n", "\n")
        if text.endswith("\r"):
            text = text[:-1]
    return text.encode("utf-8")


def _read_python_grep_text(
    cache: _PythonGrepCache, path: str, deadline: float | None
) -> str | None:
    if path in cache.file_text:
        return cache.file_text[path]
    try:
        remaining = _PY_BACKEND_MAX_TOTAL_BYTES - cache.loaded_bytes
        if remaining <= 0:
            raise _PythonCorpusTooLarge("in-process grep corpus exceeds its byte cap")
        logical_base = (
            cache.target if os.path.isdir(cache.target) else os.path.dirname(cache.target)
        )
        if cache.resolved_base is None:
            cache.resolved_base = os.path.realpath(logical_base)
        data = _read_python_grep_bytes(
            cache.target,
            path,
            remaining,
            deadline,
            logical_base=logical_base,
            resolved_base=cache.resolved_base,
        )
        cache.loaded_bytes += len(data)
    except OSError as exc:
        raise _GrepExecutionIncomplete(f"could not safely read {path}") from exc
    else:
        # Like ripgrep's default binary detection: a NUL byte means binary.
        if b"\0" in data:
            text = None
        else:
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                # A replacement character can change a regex verdict. The
                # request must use the byte-preserving subprocess path.
                text = None
                cache.non_utf8[path] = data
    cache.file_text[path] = text
    return text


def _python_grep_corpus(
    cache: _PythonGrepCache,
    globs: tuple[str, ...],
    deadline: float | None,
) -> _PythonGrepCorpus:
    with cache.lock:
        corpus = cache.corpora.get(globs)
        if corpus is not None:
            return corpus
        selected = _python_grep_files(cache.target, globs, deadline)
        file_key = tuple(selected)
        corpus = cache.corpora_by_files.get(file_key)
        if corpus is None:
            corpus = _build_python_grep_corpus_for_files(cache, selected, deadline)
            cache.corpora_by_files[file_key] = corpus
        cache.corpora[globs] = corpus
        return corpus


def _build_python_grep_corpus(
    cache: _PythonGrepCache,
    globs: tuple[str, ...],
    deadline: float | None,
) -> _PythonGrepCorpus:
    selected = _python_grep_files(cache.target, globs, deadline)
    return _build_python_grep_corpus_for_files(cache, selected, deadline)


def _build_python_grep_corpus_for_files(
    cache: _PythonGrepCache,
    selected: Sequence[str],
    deadline: float | None,
) -> _PythonGrepCorpus:
    paths: list[str] = []
    file_blobs: list[bytes] = []
    file_starts: list[int] = []
    file_ends: list[int] = []
    offset = 0
    non_utf8: list[bytes] = []
    for path in selected:
        if _deadline_expired(deadline):
            raise _GrepDeadlineExceeded("deadline exceeded while building grep corpus")
        text = _read_python_grep_text(cache, path, deadline)
        if text is None:
            if path in cache.non_utf8:
                non_utf8.append(cache.non_utf8[path])
            continue
        if path in cache.normalized_bytes:
            norm = cache.normalized_bytes[path]
        else:
            norm = _normalize_corpus_bytes(text)
            cache.normalized_bytes[path] = norm
        if norm is None:
            continue
        end = offset + len(norm)
        new_offset = end + 1
        if (
            cache.loaded_bytes + cache.materialized_bytes + new_offset
            > _PY_BACKEND_MAX_TOTAL_BYTES
        ):
            raise _PythonCorpusTooLarge(
                "in-process grep corpus exceeds its byte cap"
            )
        paths.append(path)
        file_blobs.append(norm)
        file_starts.append(offset)
        file_ends.append(end)
        offset = new_offset
    blob = b"\n".join(file_blobs)
    cache.materialized_bytes += offset
    return _PythonGrepCorpus(
        paths=paths,
        blob=blob,
        file_starts=file_starts,
        file_ends=file_ends,
        non_utf8=non_utf8,
    )


def _index_corpus_words(
    cache: _PythonGrepCache,
    corpus: _PythonGrepCorpus,
    deadline: float | None,
) -> None:
    word_paths = cache.word_paths
    indexed = cache.indexed_word_paths
    blob = corpus.blob
    file_starts = corpus.file_starts
    file_ends = corpus.file_ends
    findall = _ASCII_WORD_BYTES_RE.findall
    get_posting = word_paths.get
    for file_idx, path in enumerate(corpus.paths):
        if file_idx % 256 == 0 and _deadline_expired(deadline):
            raise _GrepDeadlineExceeded("deadline exceeded indexing grep corpus")
        if path in indexed:
            continue
        words = set(findall(blob, file_starts[file_idx], file_ends[file_idx]))
        for token in words:
            posting = get_posting(token)
            if posting is None:
                word_paths[token] = [path]
            else:
                posting.append(path)
        indexed.add(path)
    if corpus.path_to_idx is None:
        corpus.path_to_idx = {path: idx for idx, path in enumerate(corpus.paths)}
    corpus.words_indexed = True


def _ensure_corpus_word_index(
    cache: _PythonGrepCache,
    corpus: _PythonGrepCorpus,
    deadline: float | None,
) -> dict[bytes, list[str]] | None:
    if corpus.words_indexed:
        return cache.word_paths
    if len(corpus.blob) < _PY_WORD_INDEX_MIN_BYTES:
        return None
    corpus.word_queries += 1
    if corpus.word_queries < _PY_WORD_INDEX_THRESHOLD:
        return None
    with cache.lock:
        if not corpus.words_indexed:
            _index_corpus_words(cache, corpus, deadline)
        return cache.word_paths


def _line_span_at(blob: bytes, fstart: int, fend: int, position: int) -> tuple[int, int]:
    nl_before = blob.rfind(b"\n", fstart, position)
    line_start = fstart if nl_before == -1 else nl_before + 1
    nl_after = blob.find(b"\n", position, fend)
    line_end = fend if nl_after == -1 else nl_after
    return line_start, line_end


def _iter_file_needle_lines(
    corpus: _PythonGrepCorpus,
    file_idx: int,
    needle: bytes,
    deadline: float | None,
) -> Iterator[tuple[int, int, int]]:
    blob = corpus.blob
    fstart = corpus.file_starts[file_idx]
    fend = corpus.file_ends[file_idx]
    position = blob.find(needle, fstart, fend)
    examined = 0
    while position != -1:
        if examined % 256 == 0 and _deadline_expired(deadline):
            raise _GrepDeadlineExceeded("deadline exceeded while locating grep lines")
        examined += 1
        line_start, line_end = _line_span_at(blob, fstart, fend, position)
        yield (file_idx, line_start, line_end)
        if line_end >= fend:
            break
        position = blob.find(needle, line_end + 1, fend)


def _iter_word_indexed_lines(
    corpus: _PythonGrepCorpus,
    file_indices: Sequence[int],
    needle: bytes,
    deadline: float | None,
) -> Iterator[tuple[int, int, int]]:
    for file_idx in file_indices:
        yield from _iter_file_needle_lines(corpus, file_idx, needle, deadline)


def _iter_anchor_lines(
    corpus: _PythonGrepCorpus,
    needle: bytes,
    deadline: float | None,
) -> Iterator[tuple[int, int, int]]:
    blob = corpus.blob
    file_starts = corpus.file_starts
    file_ends = corpus.file_ends
    position = blob.find(needle)
    examined = 0
    while position != -1:
        if examined % 256 == 0 and _deadline_expired(deadline):
            raise _GrepDeadlineExceeded("deadline exceeded while locating grep lines")
        examined += 1
        file_idx = bisect_right(file_starts, position) - 1
        line_start, line_end = _line_span_at(
            blob, file_starts[file_idx], file_ends[file_idx], position
        )
        yield (file_idx, line_start, line_end)
        position = blob.find(needle, line_end + 1)


def _rarest_word_files(
    word_index: dict[bytes, list[str]],
    corpus: _PythonGrepCorpus,
    words: Sequence[str],
) -> tuple[bytes, list[int]] | None:
    rarest_word = b""
    rarest_paths: list[str] | None = None
    for word in words:
        encoded = word.encode("ascii")
        posting = word_index.get(encoded)
        if not posting:
            return None
        if rarest_paths is None or len(posting) < len(rarest_paths):
            rarest_paths = posting
            rarest_word = encoded
    if rarest_paths is None or corpus.path_to_idx is None:
        return None
    path_to_idx = corpus.path_to_idx
    indices = [path_to_idx[p] for p in rarest_paths if p in path_to_idx]
    if not indices:
        return None
    indices.sort()
    return rarest_word, indices


def _branch_anchor_spec(branch: str) -> tuple[str | None, tuple[str, ...]] | None:
    if not branch:
        return None
    parsed = _pattern_anchors(branch)
    if parsed is None:
        return None
    runs, words = parsed
    best = max(runs, key=len, default="")
    branch_anchor = best if len(best) >= _PY_BACKEND_MIN_ANCHOR else None
    branch_words = tuple(words)
    if branch_anchor is None and not branch_words:
        return None
    return branch_anchor, branch_words


def _branch_union_anchors(
    request: GrepRequest,
) -> tuple[tuple[str | None, tuple[str, ...]], ...] | None:
    """Per-branch required anchors when every top-level branch is constrained."""
    pattern = request.pattern
    if (
        request.fixed_string
        or _UNICODE_CASE_INSENSITIVE_PATTERN.search(pattern)
        or _VERBOSE_FLAG_PATTERN.search(pattern)
    ):
        return None
    branches = _split_top_level_alternation(_unwrap_outer_group(pattern))
    if not branches:
        return None
    specs: list[tuple[str | None, tuple[str, ...]]] = []
    for branch in branches:
        spec = _branch_anchor_spec(branch)
        if spec is None:
            return None
        specs.append(spec)
    return tuple(specs)


def _branch_candidate_lines(
    cache: _PythonGrepCache,
    corpus: _PythonGrepCorpus,
    branch_anchor: str | None,
    branch_words: tuple[str, ...],
    deadline: float | None,
) -> Iterable[tuple[int, int, int]]:
    if branch_anchor is not None and "\n" in branch_anchor:
        return ()
    if branch_words:
        word_index = _ensure_corpus_word_index(cache, corpus, deadline)
        if word_index is not None:
            rarest = _rarest_word_files(word_index, corpus, branch_words)
            if rarest is None:
                return ()
            rarest_word, rarest_files = rarest
            needle = (
                branch_anchor.encode("utf-8")
                if branch_anchor is not None
                else rarest_word
            )
            return _iter_word_indexed_lines(corpus, rarest_files, needle, deadline)
    needle_text = branch_anchor if branch_anchor is not None else branch_words[0]
    return _iter_anchor_lines(corpus, needle_text.encode("utf-8"), deadline)


def _union_branch_candidates(
    cache: _PythonGrepCache,
    corpus: _PythonGrepCorpus,
    request: GrepRequest,
    deadline: float | None,
) -> list[tuple[int, int, int]] | None:
    specs = _branch_union_anchors(request)
    if specs is None:
        return None
    seen: set[tuple[int, int, int]] = set()
    for branch_anchor, branch_words in specs:
        seen.update(
            _branch_candidate_lines(
                cache, corpus, branch_anchor, branch_words, deadline
            )
        )
    return sorted(seen)


def _word_index_candidates(
    cache: _PythonGrepCache,
    corpus: _PythonGrepCorpus,
    words: Sequence[str],
    anchor: str | None,
    deadline: float | None,
) -> Iterable[tuple[int, int, int]] | None:
    word_index = _ensure_corpus_word_index(cache, corpus, deadline)
    if word_index is None:
        return None
    rarest = _rarest_word_files(word_index, corpus, words)
    if rarest is None:
        return ()
    rarest_word, rarest_files = rarest
    needle = anchor.encode("utf-8") if anchor is not None else rarest_word
    return _iter_word_indexed_lines(corpus, rarest_files, needle, deadline)


def _stream_python_grep_candidates(
    cache: _PythonGrepCache,
    corpus: _PythonGrepCorpus,
    request: GrepRequest,
    anchor: str | None,
    deadline: float | None,
) -> Iterable[tuple[int, int, int]]:
    if (anchor is not None and "\n" in anchor) or not corpus.paths:
        return ()
    words = _required_words(request)
    if words:
        indexed = _word_index_candidates(cache, corpus, words, anchor, deadline)
        if indexed is not None:
            return indexed
    if anchor is None:
        unioned = _union_branch_candidates(cache, corpus, request, deadline)
        return unioned if unioned is not None else _AllCorpusLines(corpus)
    hits = corpus.anchor_hits.get(anchor)
    return hits if hits is not None else _iter_anchor_lines(corpus, anchor.encode("utf-8"), deadline)


def _may_match_non_utf8(corpus: _PythonGrepCorpus, anchor: str | None) -> bool:
    """Whether a file that cannot be decoded could hold a match.

    Batched patterns are ASCII, and every match contains the anchor, so a file
    whose raw bytes lack it cannot match whatever its encoding is.
    """
    if not corpus.non_utf8 or anchor is None:
        return bool(corpus.non_utf8)
    found = corpus.non_utf8_hits.get(anchor)
    if found is None:
        raw = anchor.encode("utf-8")
        found = any(raw in data for data in corpus.non_utf8)
        corpus.non_utf8_hits[anchor] = found
    return found


def _engine_sensitive_line_starts(corpus: _PythonGrepCorpus) -> frozenset[int]:
    """Byte offsets of line starts containing characters engines may classify differently."""
    if corpus.engine_sensitive_line_starts is None:
        blob = corpus.blob
        starts: set[int] = set()
        for found in _ENGINE_SENSITIVE_BYTES.finditer(blob):
            nl = blob.rfind(b"\n", 0, found.start())
            starts.add(0 if nl == -1 else nl + 1)
        corpus.engine_sensitive_line_starts = frozenset(starts)
    return corpus.engine_sensitive_line_starts


def _python_grep_needs_exact_search(
    request: GrepRequest,
    corpus: _PythonGrepCorpus,
    candidates: Iterable[tuple[int, int, int]],
) -> bool:
    """Case folding of other alphabets is the one difference not modelled."""
    if request.fixed_string:
        return False
    if any(char in request.pattern for char in _ENGINE_DIVERGENT_SPACE_CHARS):
        return True
    if not _UNICODE_CASE_INSENSITIVE_PATTERN.search(request.pattern):
        return False
    sensitive_starts = _engine_sensitive_line_starts(corpus)
    if not sensitive_starts:
        return False
    return isinstance(candidates, _AllCorpusLines) or any(
        line_start in sensitive_starts for _file_idx, line_start, _line_end in candidates
    )


def _as_ripgrep_reads(content: str) -> str:
    """Swap characters the engines classify differently for ones they agree on.

    Patterns here are ASCII, so they tell other characters apart only by class.
    """
    return "".join(
        _ripgrep_equivalent(character)
        if not character.isascii() or character in _ENGINE_DIVERGENT_SPACE_CHARS
        else character
        for character in content
    )


@functools.lru_cache(maxsize=4096)
def _ripgrep_equivalent(character: str) -> str:
    if character in _ENGINE_DIVERGENT_SPACE_CHARS:
        return "\x01"
    rust_word = _is_rust_word(character)
    if (character.isalnum() or character == "_") == rust_word:
        return character
    return "\u00e9" if rust_word else "\u00a7"


def _next_corpus_line_number(
    corpus: _PythonGrepCorpus,
    file_idx: int,
    line_start: int,
    prev: tuple[int, int, int],
) -> tuple[int, tuple[int, int, int]]:
    prev_file, prev_start, prev_line_no = prev
    if file_idx == prev_file:
        line_no = prev_line_no + corpus.blob.count(b"\n", prev_start, line_start)
    else:
        line_no = corpus.blob.count(b"\n", corpus.file_starts[file_idx], line_start) + 1
    return line_no, (file_idx, line_start, line_no)


def _python_grep_evidence(
    request: GrepRequest,
    corpus: _PythonGrepCorpus,
    candidates: Iterable[tuple[int, int, int]],
    deadline: float | None,
) -> tuple[str, ...]:
    if request.max_results <= 0:
        return ()
    regex = None if request.fixed_string else _python_regex(request.pattern)
    limit = max(request.max_results, _GREP_BATCH_RESULT_FLOOR)
    blob = corpus.blob
    paths = corpus.paths
    prev = (-1, 0, 0)
    found: list[str] = []
    for index, (file_idx, line_start, line_end) in enumerate(candidates):
        if index % 256 == 0 and _deadline_expired(deadline):
            raise _GrepDeadlineExceeded("deadline exceeded while classifying grep")
        line_bytes = blob[line_start:line_end]
        content = line_bytes.decode("utf-8")
        searched = (
            _as_ripgrep_reads(content)
            if regex is not None and _ENGINE_SENSITIVE_BYTES.search(line_bytes) is not None
            else content
        )
        if not _request_matches_line(request, regex, searched):
            continue
        line_no, prev = _next_corpus_line_number(corpus, file_idx, line_start, prev)
        found.append(_GrepEvidence(paths[file_idx], line_no, content))
        if len(found) >= limit:
            break
    return tuple(found)


def _run_python_grep_batch(
    requests: Sequence[GrepRequest],
    *,
    deadline: float | None = None,
) -> _GrepBatchResults:
    """Decide batchable requests in-process; the rest keep the subprocess path."""
    if not _python_grep_secure_reads_available():
        return _run_serial_grep_requests(requests, deadline=deadline)
    batched, direct = _partition_grep_requests(requests)
    results = _GrepBatchResults()
    for index, request in enumerate(batched):
        if index % _PY_BACKEND_DEADLINE_STRIDE == 0 and _deadline_expired(deadline):
            return results
        if not _python_grep_globs_supported(request.include_globs):
            direct.append(request)
            continue
        target = os.path.abspath(request.project_root)
        cache = _python_grep_cache(target)
        if cache.incomplete:
            continue
        if cache.disabled:
            direct.append(request)
            continue
        try:
            corpus = _python_grep_corpus(cache, request.include_globs, deadline)
            anchor = _required_literal(request)
            if _may_match_non_utf8(corpus, anchor):
                direct.append(request)
                continue
            candidates = _stream_python_grep_candidates(
                cache, corpus, request, anchor, deadline
            )
            if _python_grep_needs_exact_search(request, corpus, candidates):
                direct.append(request)
                continue

            results[request] = _python_grep_evidence(
                request, corpus, candidates, deadline
            )
        except _GrepDeadlineExceeded:
            return results
        except (_GrepExecutionIncomplete, OSError) as exc:
            logger.debug("in-process grep was incomplete: %s", exc)
            cache.incomplete = True
        except _PythonCorpusTooLarge as exc:
            logger.warning("In-process grep disabled for this scan: %s", exc)
            cache.disabled = True
            direct.append(request)
        except (RuntimeError, UnicodeError, ValueError) as exc:
            logger.debug("in-process grep failed for %r: %s", request.pattern, exc)
            direct.append(request)
    results.merge(_run_serial_grep_requests(direct, deadline=deadline))
    return results


def grep_backend_name(project_root: str) -> str:
    """Which search backend grep verification uses for this root."""
    request_root = (
        os.path.dirname(os.path.abspath(project_root))
        if os.path.isfile(project_root)
        else project_root
    )
    if _trusted_which("rg", (request_root,)):
        return "ripgrep"
    return "in_process" if _python_grep_secure_reads_available() else "serial_grep"


def execute_grep_batch(
    requests: Sequence[GrepRequest],
    *,
    deadline: float | None = None,
) -> _GrepBatchResults:
    """Execute compatible grep requests within one optional absolute deadline.

    A present empty tuple means a completed search with no matches. A missing
    request means bounded verification could not complete and must not be
    cached as a negative result.
    """
    memo = _GREP_MEMO.get()
    if memo is None:
        return _execute_unique_requests(list(dict.fromkeys(requests)), deadline)
    known = _GrepBatchResults()
    unknown = []
    for request in dict.fromkeys(requests):
        if request in memo.results:
            known[request] = memo.results[request]
        else:
            unknown.append(request)
    fresh = _execute_unique_requests(unknown, deadline)
    memo.remember(fresh)
    known.merge(fresh)
    return known


def _execute_unique_requests(
    unique_requests: list[GrepRequest], deadline: float | None
) -> _GrepBatchResults:
    if not unique_requests:
        return _GrepBatchResults()

    rg = _trusted_which(
        "rg", tuple(_request_trust_root(request) for request in unique_requests)
    )
    if not rg:
        return _run_python_grep_batch(unique_requests, deadline=deadline)

    results = _GrepBatchResults()
    for group_requests in _group_grep_requests(unique_requests).values():
        for chunk in _grep_request_chunks(group_requests):
            if _deadline_expired(deadline):
                return results
            results.merge(_execute_grep_chunk(chunk, rg, deadline=deadline))
    return results


def _run_grep(
    pattern: str,
    project_root: str,
    use_regex: bool = False,
    include_globs: list[str] | None = None,
    fixed_string: bool = False,
    max_results: int = 20,
) -> list[str]:
    request = _make_grep_request(
        pattern,
        project_root,
        use_regex=use_regex,
        include_globs=include_globs,
        fixed_string=fixed_string,
        max_results=grep_probe_limit(max_results),
    )
    recorder = _GREP_REQUEST_RECORDER.get()
    if recorder is not None:
        recorder.append(request)
        return []

    replay = _GREP_RESULT_REPLAY.get()
    if replay is not None:
        replayed = replay.get(request)
        if replayed is not None:
            return retain_grep_probe(list(replayed), max_results)
        logger.warning("grep replay miss for pattern %r; executing directly", pattern)
        deadline = _GREP_REPLAY_DEADLINE.get()
        lines = (
            _run_grep_request(request)
            if deadline is None
            else _run_grep_request(request, deadline=deadline)
        )
        return retain_grep_probe(lines, max_results)

    deadline = _GREP_EXECUTION_DEADLINE.get()
    lines = (
        _run_grep_request(request)
        if deadline is None
        else _run_grep_request(request, deadline=deadline)
    )
    return retain_grep_probe(lines, max_results)


def repo_relative_path(file_path: str, project_root: str | Path) -> str:
    try:
        rel = Path(file_path).resolve().relative_to(Path(project_root).resolve())
        return rel.as_posix()
    except (OSError, RuntimeError, ValueError) as exc:
        logger.debug(
            "Failed to compute repo-relative path for %s under %s: %s",
            file_path,
            project_root,
            exc,
        )
        return Path(file_path).as_posix()


def module_candidates(file_path: str, project_root: str | Path) -> list[str]:
    rel = repo_relative_path(file_path, project_root)
    lang = detect_language(file_path)

    if lang == "python":
        if not rel.endswith(".py"):
            return []
        stem = rel[:-3]
        parts = [p for p in stem.split("/") if p]
        if not parts:
            return []
        if parts[-1] == "__init__":
            parts = parts[:-1]
        if not parts:
            return []
        candidates = [".".join(parts)]
        if parts[0] == "src" and len(parts) > 1:
            candidates.append(".".join(parts[1:]))
        return list(dict.fromkeys(candidates))

    elif lang == "typescript":
        for ext in (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"):
            if rel.endswith(ext):
                stem = rel[: -len(ext)]
                break
        else:
            return []
        parts = [p for p in stem.split("/") if p]
        if not parts:
            return []
        if parts[-1] == "index":
            parts = parts[:-1]
        if not parts:
            return []
        candidates = ["/".join(parts)]
        if parts[0] == "src" and len(parts) > 1:
            candidates.append("/".join(parts[1:]))
        candidates.append(".".join(parts))
        return list(dict.fromkeys(candidates))

    elif lang == "go":
        parts = [p for p in rel.split("/") if p]
        if parts:
            pkg_parts = parts[:-1] if len(parts) > 1 else parts
            return ["/".join(pkg_parts)]
        return []

    elif lang == "java":
        if not rel.endswith(".java"):
            return []
        stem = rel[:-5]
        parts = [p for p in stem.split("/") if p]
        if not parts:
            return []
        for prefix in ("src/main/java", "src/test/java", "src"):
            prefix_parts = prefix.split("/")
            if parts[: len(prefix_parts)] == prefix_parts:
                parts = parts[len(prefix_parts) :]
                break
        return [".".join(parts)] if parts else []

    elif lang == "php":
        if not rel.endswith(".php"):
            return []
        stem = rel[:-4]
        parts = [p for p in stem.split("/") if p]
        if not parts:
            return []
        if parts[0] in {"src", "app", "lib"} and len(parts) > 1:
            parts = parts[1:]
        return list(dict.fromkeys(["/".join(parts), ".".join(parts)]))

    elif lang == "rust":
        if not rel.endswith(".rs"):
            return []
        stem = rel[:-3]
        parts = [p for p in stem.split("/") if p]
        if not parts:
            return []
        if parts[-1] in ("mod", "lib", "main"):
            parts = parts[:-1]
        if parts and parts[0] == "src":
            parts = parts[1:]
        return ["::".join(parts)] if parts else []

    elif lang == "kotlin":
        if rel.endswith(".kts"):
            stem = rel[:-4]
        elif rel.endswith(".kt"):
            stem = rel[:-3]
        else:
            return []
        parts = [p for p in stem.split("/") if p]
        for prefix in ("src/main/kotlin", "src/test/kotlin", "src"):
            prefix_parts = prefix.split("/")
            if parts[: len(prefix_parts)] == prefix_parts:
                parts = parts[len(prefix_parts) :]
                break
        return [".".join(parts)] if parts else []

    return []


def parameter_owner_name(finding: dict) -> str:
    if str(finding.get("type", "")).lower() != "parameter":
        return ""
    full_name = str(finding.get("full_name", finding.get("name", "")))
    if "." not in full_name:
        return ""
    return full_name.rsplit(".", 1)[0]


def _grep_paths_equal(first: str, second: str) -> bool:
    normalized_first = first.replace("\\", "/")
    normalized_second = second.replace("\\", "/")
    if _HOST_PATH_CASE_INSENSITIVE:
        return ntpath.normcase(normalized_first) == ntpath.normcase(normalized_second)
    return normalized_first == normalized_second


_TS_LOCAL_NAMED_EXPORT_RE = re.compile(
    r"^\s*export(?:\s+type)?\s*\{(?P<clause>[^}]*)\}\s*;?\s*$"
)
_TS_LOCAL_DEFAULT_OR_ASSIGN_EXPORT_RE = re.compile(
    r"^\s*export(?:\s+default\s+|\s*=\s*)(?P<target>[A-Za-z_$][\w$]*)\s*;?\s*$"
)


def _advance_ts_quoted(content: str, start: int, quote: str) -> int:
    idx = start + 1
    length = len(content)
    while idx < length:
        ch = content[idx]
        if ch == "\\":
            idx += 2
            continue
        if ch == quote:
            return idx + 1
        idx += 1
    return length


def _strip_ts_line_comments(content: str) -> str:
    """Remove // and /* ... */ comments outside string literals on one line."""
    out: list[str] = []
    idx = 0
    length = len(content)
    while idx < length:
        ch = content[idx]
        if ch in ("'", '"', "`"):
            end = _advance_ts_quoted(content, idx, ch)
            out.append(content[idx:end])
            idx = end
            continue
        if content.startswith("//", idx):
            break
        if content.startswith("/*", idx):
            close = content.find("*/", idx + 2)
            if close == -1:
                break
            out.append(" ")
            idx = close + 2
            continue
        out.append(ch)
        idx += 1
    return "".join(out)


def _contains_ts_ident(text: str, simple_name: str) -> bool:
    if not simple_name:
        return False
    return (
        re.search(rf"(?<![\w$]){re.escape(simple_name)}(?![\w$])", text) is not None
    )


def _is_ts_local_export_line(content: str, simple_name: str) -> bool:
    """Return True for a separated local TS/JS export with no ``from`` clause."""
    code = _strip_ts_line_comments(content)
    named = _TS_LOCAL_NAMED_EXPORT_RE.match(code)
    if named is not None:
        return _contains_ts_ident(named.group("clause"), simple_name)
    direct = _TS_LOCAL_DEFAULT_OR_ASSIGN_EXPORT_RE.match(code)
    if direct is not None:
        return direct.group("target") == simple_name
    return False


def _is_same_file_ts_local_export(
    file_path: str, path: str, content: str, finding: dict
) -> bool:
    target_name = str(finding.get("simple_name") or finding.get("name") or "")
    if not file_path or not target_name:
        return False
    if detect_language(str(file_path)) != "typescript":
        return False
    return _grep_paths_equal(str(file_path), path) and _is_ts_local_export_line(
        content, target_name
    )


def is_definition_line(grep_line: str, finding: dict) -> bool:
    file_path = finding.get("file", "")
    line_num = finding.get("line", 0)
    path, match_line, content = _split_grep_evidence(grep_line)

    if (
        file_path
        and match_line is not None
        and _grep_paths_equal(str(file_path), path)
        and abs(match_line - line_num) <= 2
    ):
        return True

    if _is_same_file_ts_local_export(str(file_path), path, content, finding):
        return True

    simple_name = finding.get("simple_name", "")
    definition_patterns = [
        # Python
        f"def {simple_name}",
        f"class {simple_name}",
        f"{simple_name} =",
        f'TypeVar("{simple_name}"',
        f"TypeVar('{simple_name}'",
        # TypeScript/JS
        f"function {simple_name}",
        f"const {simple_name}",
        f"let {simple_name}",
        f"var {simple_name}",
        f"interface {simple_name}",
        f"type {simple_name}",
        f"enum {simple_name}",
        f"export default function {simple_name}",
        f"export function {simple_name}",
        f"export const {simple_name}",
        f"export class {simple_name}",
        f"export interface {simple_name}",
        f"export type {simple_name}",
        # Go
        f"func {simple_name}",
        f"type {simple_name} struct",
        f"type {simple_name} interface",
        # Java
        f"public class {simple_name}",
        f"public interface {simple_name}",
        f"private void {simple_name}",
        f"public void {simple_name}",
        f"protected void {simple_name}",
        # PHP
        f"function {simple_name}",
        f"class {simple_name}",
        f"interface {simple_name}",
        f"trait {simple_name}",
        f"private function {simple_name}",
        f"public function {simple_name}",
        f"protected function {simple_name}",
        f"private ${simple_name}",
        f"public ${simple_name}",
        f"protected ${simple_name}",
        # Rust
        f"fn {simple_name}",
        f"pub fn {simple_name}",
        f"pub(crate) fn {simple_name}",
        f"struct {simple_name}",
        f"pub struct {simple_name}",
        f"trait {simple_name}",
        f"pub trait {simple_name}",
        f"impl {simple_name}",
        # Kotlin
        f"fun {simple_name}",
        f"private fun {simple_name}",
        f"class {simple_name}",
        f"object {simple_name}",
        f"interface {simple_name}",
        f"enum class {simple_name}",
    ]
    for pattern in definition_patterns:
        if pattern in content:
            return True

    return False


def filter_grep_results(
    lines: list[str],
    finding: dict,
) -> tuple[list[str], list[str]]:
    """Separate grep results into definitions and usages."""
    definitions = []
    usages = []
    for line in lines:
        if is_definition_line(line, finding):
            definitions.append(line)
        else:
            usages.append(line)
    return definitions, usages


def is_substring_match(grep_line: str, simple_name: str) -> bool:
    """Check if the match is a false positive due to substring matching."""
    content = _grep_line_content(grep_line)

    for match in re.finditer(re.escape(simple_name), content):
        start, end = match.start(), match.end()
        before_ok = start == 0 or not content[start - 1].isalnum()
        after_ok = end == len(content) or not content[end].isalnum()
        if before_ok and after_ok:
            return False
    return True


def _grep_line_path(grep_line: str) -> str:
    return _split_grep_evidence(grep_line)[0]


def _grep_line_number(grep_line: str) -> int | None:
    return _split_grep_evidence(grep_line)[1]


def _grep_line_content(grep_line: str) -> str:
    return _split_grep_evidence(grep_line)[2]


def _python_line_has_name_token(grep_line: str, simple_name: str) -> bool:
    content = _grep_line_content(grep_line)
    try:
        tokens = tokenize.generate_tokens(io.StringIO(content).readline)
        return any(
            token.type == tokenize.NAME and token.string == simple_name
            for token in tokens
        )
    except tokenize.TokenError:
        return bool(re.search(rf"\b{re.escape(simple_name)}\b", content))


def _is_python_source_reference(grep_line: str, simple_name: str) -> bool:
    path = _grep_line_path(grep_line)
    if path and is_notebook(path):
        return simple_name in notebook_code_names(path)
    if path and Path(path).suffix.lower() not in _PYTHON_EXTS:
        return False
    return _python_line_has_name_token(grep_line, simple_name)


def _method_owner_simple(finding: dict) -> str:
    full_name = str(finding.get("full_name", finding.get("name", "")))
    parts = full_name.split(".")
    if len(parts) < 3:
        return ""
    return parts[-2]


def _called_owner_method_names(finding: dict) -> set[tuple[str, str]]:
    calls = finding.get("calls", []) or []
    if not isinstance(calls, list):
        return set()

    out: set[tuple[str, str]] = set()
    for call in calls:
        parts = str(call).split(".")
        if len(parts) >= 2:
            out.add((parts[-2], parts[-1]))
    return out


def _is_other_owner_same_method_call(grep_line: str, finding: dict) -> bool:
    if str(finding.get("type", "")).lower() != "method":
        return False

    simple_name = str(finding.get("simple_name", finding.get("name", "")))
    owner = _method_owner_simple(finding)
    if not simple_name or not owner:
        return False

    content = _grep_line_content(grep_line)
    for call_owner, call_name in _called_owner_method_names(finding):
        if call_name != simple_name or call_owner == owner:
            continue
        pattern = rf"\b{re.escape(call_owner)}\.{re.escape(simple_name)}\s*\("
        if re.search(pattern, content):
            return True
    return False


def _filter_other_owner_same_method_calls(lines: list[str], finding: dict) -> list[str]:
    return [
        line for line in lines if not _is_other_owner_same_method_call(line, finding)
    ]


def _deduplicate_grep_results(
    results: dict[str, list[str]],
) -> dict[str, list[str]]:
    deduped: dict[str, list[str]] = {}

    for strategy, lines in results.items():
        seen_in_strategy: set[str] = set()
        unique = []
        for line in lines:
            path, line_number, _ = _split_grep_evidence(line)
            key = f"{path}\0{line_number}" if line_number is not None else str(line)
            if key not in seen_in_strategy:
                seen_in_strategy.add(key)
                unique.append(line)
        if unique:
            deduped[strategy] = unique
        elif strategy in results and not lines:
            deduped[strategy] = lines
    return deduped
