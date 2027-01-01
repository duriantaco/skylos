"""What a change is compared with, and what it changed.

The base is a commit: the merge base of ``--base`` for a pull request, or
HEAD when no base is given (the target branch's merge base when nothing is
uncommitted). The head is the working tree, so committed, staged, unstaged
and untracked (non-ignored) edits all count.

Every Git call runs with repository-configured helpers disabled (no external
diff, textconv, filters or hooks): the repository under check is untrusted.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from skylos.core.git_context import GitContext
from skylos.core.git_safety import read_only_git_command
from skylos.core.safe_cache_io import read_project_text_no_symlink, strip_utf8_bom

if TYPE_CHECKING:
    from skylos.done.config import DoneConfig

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_DIFF_BYTES = 32 * 1024 * 1024
_GIT_TIMEOUT_SECONDS = 60

# Files Skylos itself writes while it works. They never count as part of the
# change, or the gate would trip over its own receipts and session state.
_RUNTIME_PREFIXES = (".skylos/receipts/", ".skylos/cache/")
_RUNTIME_FILES = (".skylos/agent-session.json", ".skylos/agent-session.lock")
_RUNTIME_FILE_PREFIXES = (".skylos/hook.log",)
_GRAPH_STATE_PREFIX = ".skylos/graph/"
SKYLOS_DATA_FILES = (".skylos/graph/notes.json",)

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_SHA_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")


class DoneError(Exception):
    """A problem the user must fix before the gate can run (said plainly)."""


class NothingToCompare(DoneError):
    """No ``--base``, no uncommitted changes, and no committed change to check."""


def is_runtime_path(path: str) -> bool:
    if path.startswith(_GRAPH_STATE_PREFIX) and path not in SKYLOS_DATA_FILES:
        return True
    return (
        path.startswith(_RUNTIME_PREFIXES)
        or path in _RUNTIME_FILES
        or path.startswith(_RUNTIME_FILE_PREFIXES)
    )


_CLOUD_LINK_FILE = ".skylos/link.json"
_SYNCED_POLICY_FILES = {
    ".skylos/config.yaml": "config.yaml",
    ".skylos/suppressions.json": "suppressions.json",
}


def is_synced_policy_file(path: str) -> bool:
    return path in _SYNCED_POLICY_FILES


def is_untracked_skylos_state(root: Path, path: str) -> bool:
    """Whether an untracked ``path`` is a file Skylos's own Cloud commands left.

    Such files are treated as if ``.git/info/exclude`` listed them, so only
    committed or staged edits count. Tracked and staged paths never ask.

    - ``.skylos/link.json`` (``skylos login``, ``skylos cloud``) only picks
      which already-saved Cloud project token this checkout uses. No done,
      gate or test setting is read from it, and reviewed findings pulled from
      Cloud apply only while it names their project, so an edit to it alone
      can only stop them applying.
    - ``.skylos/config.yaml`` and ``.skylos/suppressions.json`` are Cloud
      policy the local gate reads. They count only while their bytes match
      what ``skylos sync pull`` last wrote in this checkout (recorded outside
      the repository), and never in CI, where a pull request's own steps could
      have written both the file and that record.
    """
    if path == _CLOUD_LINK_FILE:
        try:
            return stat.S_ISREG((root / path).lstat().st_mode)
        except OSError:
            return False
    name = _SYNCED_POLICY_FILES.get(path)
    if name is None:
        return False
    from skylos.core.report_context import is_ci

    if is_ci():
        return False
    from skylos.cloud.sync_state import synced_file_matches

    return synced_file_matches(root, name)


# Untracked folders that installing the project or running its tests creates.
# Without this, `pip install -e .` (an `<name>.egg-info/` folder) or Skylos's own
# pytest run (`.pytest_cache/`) makes a clean checkout's receipt dirty. Each is
# limited to content that cannot change which code the tests run:
# - `*.egg-info/` may hold only setuptools metadata files, and its entry points
#   only console or GUI scripts. importlib.metadata finds an in-tree egg-info
#   whenever the repository root is on sys.path, so any other group (`pytest11`
#   above all) could load a plugin into the test run.
# - `.pytest_cache/` steers selection only through --lf/--sw, which the test
#   settings check reports; a changed test that does not run is reported missing.
# - `htmlcov/` is report output that nothing reads.
# Deliberately not listed: `__pycache__/` (Python loads an in-tree .pyc whose
# recorded source mtime and size match, so it can replace a tracked module's
# code), `.coverage*` (pytest-cov --cov-append reads it back), `.eggs/` (installed
# build-dependency code), `.mypy_cache/` and `.ruff_cache/` (pytest plugins can
# reuse them as results).
_ARTIFACT_DIR_NAMES = frozenset({".pytest_cache", "htmlcov"})
_EGG_INFO_SUFFIX = ".egg-info"
_EGG_INFO_FILES = frozenset(
    {
        "PKG-INFO",
        "SOURCES.txt",
        "dependency_links.txt",
        "top_level.txt",
        "requires.txt",
        "entry_points.txt",
        "not-zip-safe",
        "zip-safe",
    }
)
_EGG_INFO_ENTRY_POINT_GROUPS = frozenset({"console_scripts", "gui_scripts"})
_MAX_ENTRY_POINTS_BYTES = 256 * 1024


def _artifact_root(path: str) -> str | None:
    parts = path.rstrip("/").split("/")
    for index, part in enumerate(parts):
        if part in _ARTIFACT_DIR_NAMES or (
            part.endswith(_EGG_INFO_SUFFIX) and len(part) > len(_EGG_INFO_SUFFIX)
        ):
            return "/".join(parts[: index + 1])
    return None


def is_untracked_build_artifact(root: Path, path: str) -> bool:
    """Whether an untracked ``path`` lies in a generated folder that cannot
    change the test run (see ``_ARTIFACT_DIR_NAMES``). Tracked paths never ask."""
    artifact = _artifact_root(path)
    if artifact is None:
        return False
    directory = root / artifact
    try:
        if not stat.S_ISDIR(directory.lstat().st_mode):
            return False
    except OSError:
        return False
    if not artifact.endswith(_EGG_INFO_SUFFIX):
        return True
    return _egg_info_is_metadata_only(root, artifact)


def _egg_info_is_metadata_only(root: Path, artifact: str) -> bool:
    try:
        entries = list(os.scandir(root / artifact))
    except OSError:
        return False
    for entry in entries:
        if entry.name not in _EGG_INFO_FILES or not entry.is_file(
            follow_symlinks=False
        ):
            return False
    if "entry_points.txt" not in {entry.name for entry in entries}:
        return True
    text = read_project_text_no_symlink(
        root,
        f"{artifact}/entry_points.txt",
        max_bytes=_MAX_ENTRY_POINTS_BYTES,
    )
    if text is None:
        return False
    group = None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            group = line[1:-1].strip()
            if group not in _EGG_INFO_ENTRY_POINT_GROUPS:
                return False
        elif group is None:
            return False
    return True


_PYTHON_SUFFIXES = (".py", ".pyi", ".pyw")


def _python_text(path: str, text: str) -> str:
    """Python source without a leading byte-order mark, which Python skips and
    ``ast.parse(str)`` rejects. Other files are returned unchanged."""
    return strip_utf8_bom(text) if path.endswith(_PYTHON_SUFFIXES) else text


@dataclass(frozen=True)
class ChangedFile:
    """One changed path. ``base_path`` is None when the file is new."""

    path: str
    status: str  # "added", "modified", "deleted" or "renamed"
    base_path: str | None

    @property
    def head_path(self) -> str | None:
        return None if self.status == "deleted" else self.path


@dataclass
class Comparison:
    root: Path
    base_sha: str
    base_source: str  # "merge_base" or "head"
    config_sha: str  # where [tool.skylos.done] is read from
    head_sha: str
    head_dirty: bool
    changed: tuple[ChangedFile, ...]
    _context: GitContext = field(repr=False)
    _untracked: frozenset[str] = field(default_factory=frozenset, repr=False)
    _diff_cache: dict[str, str] = field(default_factory=dict, repr=False)
    # Session snapshots include files absent from the user's index. Comparing
    # two trees preserves those files without staging anything in that index.
    _head_tree: str | None = field(default=None, repr=False)
    _session_late: bool = field(default=False, repr=False)
    _index_owner: Any = field(default=None, repr=False)
    # The --base ref as given (e.g. origin/main), for messages only.
    base_ref: str | None = field(default=None, repr=False)
    _session_config: tuple[str, DoneConfig] | None = field(
        default=None, repr=False, compare=False
    )

    # -- file contents ---------------------------------------------------

    def base_text(self, path: str | None, *, sha: str | None = None) -> str | None:
        """Text of ``path`` at the base commit (or ``sha``), None if absent."""
        if not path:
            return None
        data = _git_bytes(
            self._context, "cat-file", "blob", f"{sha or self.base_sha}:{path}"
        )
        if data is None or len(data) > MAX_FILE_BYTES:
            return None
        try:
            return _python_text(path, data.decode("utf-8"))
        except UnicodeDecodeError:
            return None

    def head_text(self, path: str | None) -> str | None:
        """Text of ``path`` in the working tree, never through a symlink."""
        if not path:
            return None
        text = read_project_text_no_symlink(
            self.root, path, max_bytes=MAX_FILE_BYTES, errors="strict"
        )
        return None if text is None else _python_text(path, text)

    def relative_path(self, path: str) -> str | None:
        return self._context.relative_path(path)

    # -- diffs -----------------------------------------------------------

    def file_diff(self, changed: ChangedFile) -> str:
        """Unified diff of one file, base to working tree."""
        key = f"{changed.base_path}\0{changed.path}"
        if key not in self._diff_cache:
            if self._head_tree is None and changed.path in self._untracked:
                self._diff_cache[key] = _new_file_diff(
                    changed.path, self.head_text(changed.path)
                )
            else:
                paths = [changed.path]
                if changed.base_path and changed.base_path != changed.path:
                    paths.insert(0, changed.base_path)
                self._diff_cache[key] = (
                    _git_text(
                        self._context,
                        "diff",
                        "-M",
                        self.base_sha,
                        *((self._head_tree,) if self._head_tree else ()),
                        "--",
                        *(f":(literal){p}" for p in paths),
                    )
                    or ""
                )
        return self._diff_cache[key]

    def diff_text(self) -> str:
        """Unified diff of the whole change, base to working tree."""
        parts = []
        total = 0
        for changed in self.changed:
            diff = self.file_diff(changed)
            total += len(diff)
            if total > MAX_DIFF_BYTES:
                raise DoneError("the change is too large to check (over 32 MB of diff)")
            parts.append(diff)
        return "".join(
            part if part.endswith("\n") else part + "\n" for part in parts if part
        )

    def added_lines(self, changed: ChangedFile) -> set[int]:
        """Line numbers at head that this change added or rewrote."""
        if changed.status == "deleted":
            return set()
        return added_lines_from_diff(self.file_diff(changed)).get(changed.path, set())


def open_comparison(path: str | Path, base_ref: str | None = None) -> Comparison:
    target = Path(path).resolve()
    if not target.exists():
        raise DoneError(f"{path} does not exist")
    context = GitContext.from_path(target)
    if context.filter_config_overrides is None:
        raise DoneError("could not safely read this repository's Git settings")
    if _git_text(context, "rev-parse", "--show-toplevel") is None:
        raise DoneError(f"{path} is not inside a Git repository")

    head = _resolve_commit(context, "HEAD")
    if head is None:
        raise DoneError("this repository has no commits yet")

    if base_ref:
        if base_ref.startswith("-"):
            raise DoneError(f"invalid base {base_ref!r}")
        tip = _resolve_commit(context, base_ref)
        if tip is None:
            raise DoneError(
                f"cannot find base {base_ref!r}; fetch it first "
                "(in GitHub Actions: actions/checkout with fetch-depth: 0)"
            )
        merge_base = (_git_text(context, "merge-base", tip, head) or "").strip()
        if not _SHA_RE.match(merge_base):
            raise DoneError(
                f"{base_ref!r} and HEAD share no history; fetch full history "
                "(in GitHub Actions: actions/checkout with fetch-depth: 0)"
            )
        base_sha, base_source, config_sha = merge_base, "merge_base", tip
    else:
        base_sha, base_source, config_sha = head, "head", head

    root = Path(context.root)
    changed, untracked = _changed_files(context, base_sha)
    return Comparison(
        root=root,
        base_sha=base_sha,
        base_source=base_source,
        config_sha=config_sha,
        head_sha=head,
        head_dirty=_is_dirty(context),
        changed=changed,
        _context=context,
        _untracked=untracked,
        base_ref=base_ref or None,
    )


def target_branch(root: Path) -> str | None:
    """The branch a pull request from here merges into (origin/HEAD, else
    main or master), or None when there is none or it is checked out here."""
    from skylos.commands.setup_cmd import current_branch, default_base

    base = default_base(root)
    if not base or base == current_branch(root):
        return None
    return base


def open_default_comparison(path: str | Path) -> Comparison:
    """What ``skylos done`` without ``--base`` checks.

    Uncommitted changes are compared with HEAD. When there are none, the work
    is in commits: they are compared with the merge base of the branch a pull
    request would merge into. When that finds nothing either, there is nothing
    to check, and a pass would vouch for nothing.
    """
    comparison = open_comparison(path)
    if comparison.changed:
        return comparison
    target = target_branch(comparison.root)
    if target is None:
        from skylos.commands.setup_cmd import default_base

        checked_out = default_base(comparison.root)
        reason = (
            f"{checked_out}, the branch pull requests merge into, is checked out"
            if checked_out
            else "no branch to compare with (Skylos looks for origin/HEAD, then main or master)"
        )
    else:
        committed = open_comparison(path, target)
        if committed.changed:
            return committed
        reason = f"this branch has no changes from {target}"
    raise NothingToCompare(
        f"nothing to compare: there are no uncommitted changes and {reason}. "
        "To check commits, name the commit to compare with, for example "
        "skylos done --base HEAD~1"
    )


def added_lines_from_diff(diff_text: str) -> dict[str, set[int]]:
    """Map each file in a unified diff to the head line numbers it adds."""
    added: dict[str, set[int]] = {}
    current: set[int] | None = None
    line_no = 0
    for raw in diff_text.splitlines():
        if raw.startswith("+++ "):
            target = _diff_header_path(raw[4:])
            current = added.setdefault(target, set()) if target else None
            continue
        if raw.startswith("--- ") or raw.startswith("diff --git "):
            continue
        match = _HUNK_RE.match(raw)
        if match:
            line_no = int(match.group(1))
            continue
        if current is None:
            continue
        if raw.startswith("+"):
            current.add(line_no)
            line_no += 1
        elif raw.startswith(" "):
            line_no += 1
    return added


# ---------------------------------------------------------------------------
# Git plumbing
# ---------------------------------------------------------------------------


def _resolve_commit(context: GitContext, ref: str) -> str | None:
    out = _git_text(context, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    sha = (out or "").strip()
    return sha if _SHA_RE.match(sha) else None


def _changed_files(
    context: GitContext, base_sha: str, *, head_tree: str | None = None
) -> tuple[tuple[ChangedFile, ...], frozenset[str]]:
    out = _git_text(
        context,
        "diff",
        "--name-status",
        "-z",
        "-M",
        base_sha,
        *((head_tree,) if head_tree else ()),
        "--",
    )
    if out is None:
        raise DoneError("git diff failed; check that the base commit is available")
    changed: dict[str, ChangedFile] = {}
    tokens = out.split("\0")
    index = 0
    while index < len(tokens):
        status = tokens[index]
        index += 1
        if not status:
            continue
        kind = status[0]
        if kind in "RC":
            if index + 1 >= len(tokens):
                break
            old, new = tokens[index], tokens[index + 1]
            index += 2
            if kind == "R":
                changed[new] = ChangedFile(new, "renamed", old)
            else:
                changed[new] = ChangedFile(new, "added", None)
            continue
        if index >= len(tokens):
            break
        path = tokens[index]
        index += 1
        if kind == "A":
            changed[path] = ChangedFile(path, "added", None)
        elif kind == "D":
            changed[path] = ChangedFile(path, "deleted", path)
        else:  # M, T (type change), U (unmerged)
            changed[path] = ChangedFile(path, "modified", path)

    untracked_out = _git_text(
        context, "ls-files", "--others", "--exclude-standard", "-z"
    )
    untracked = set()
    for path in (untracked_out or "").split("\0"):
        if (
            path
            and path not in changed
            and head_tree is None
            and not is_untracked_build_artifact(context.root, path)
            and not is_untracked_skylos_state(context.root, path)
        ):
            changed[path] = ChangedFile(path, "added", None)
            untracked.add(path)

    files = tuple(
        item
        for key, item in sorted(changed.items())
        if not is_runtime_path(key)
        and not (item.base_path and is_runtime_path(item.base_path))
    )
    return files, frozenset(untracked)


def _is_dirty(context: GitContext) -> bool:
    # Untracked files one by one (like _changed_files): a folder holding only
    # Skylos runtime files or build artifacts must not show up as one dirty entry.
    out = _git_text(context, "status", "--porcelain=v1", "-z", "--untracked-files=all")
    if out is None:
        return True
    entries = iter(out.split("\0"))
    for entry in entries:
        if len(entry) <= 3:
            continue
        if entry[0] in "RC":
            next(entries, None)  # the rename's original path
        path = entry[3:]
        if is_runtime_path(path):
            continue
        if entry[:2] == "??" and (
            is_untracked_build_artifact(context.root, path)
            or is_untracked_skylos_state(context.root, path)
        ):
            continue
        return True
    return False


def _command(context: GitContext, args: tuple[str, ...]) -> list[str]:
    safe = list(args)
    overrides = ["core.quotePath=false"]
    if safe and safe[0] == "diff":
        # Repository attributes must not hide source hunks by marking them
        # binary. The checks read UTF-8 source independently and need its lines.
        safe[1:1] = ["--no-ext-diff", "--no-textconv", "--no-color", "--text"]
    if safe and safe[0] in {"diff", "status"}:
        # Comparing the working tree runs clean filters; disable them all.
        overrides.extend(context.filter_config_overrides or ())
    return read_only_git_command(safe, config_overrides=overrides)


def _git_bytes(context: GitContext, *args: str) -> bytes | None:
    try:
        result = subprocess.run(
            _command(context, args),
            capture_output=True,
            timeout=_GIT_TIMEOUT_SECONDS,
            cwd=str(context.root),
            env=context.env,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def _git_text(context: GitContext, *args: str) -> str | None:
    data = _git_bytes(context, *args)
    if data is None:
        return None
    return data.decode("utf-8", errors="replace")


def _new_file_diff(path: str, text: str | None) -> str:
    if text is None:
        return ""
    lines = text.splitlines()
    header = f"diff --git a/{path} b/{path}\nnew file mode 100644\n--- /dev/null\n+++ b/{path}\n"
    if not lines:
        return header
    body = "".join(f"+{line}\n" for line in lines)
    return f"{header}@@ -0,0 +1,{len(lines)} @@\n{body}"


def _diff_header_path(raw: str) -> str | None:
    value = raw.rstrip("\n")
    if value.startswith('"') and value.endswith('"') and len(value) >= 2:
        value = _unquote_c_style(value[1:-1])
    if value == "/dev/null":
        return None
    if value.startswith("b/"):
        return value[2:]
    return value


def _unquote_c_style(value: str) -> str:
    """Undo Git's C-style path quoting (``\\t``, ``\\"``, octal bytes)."""
    out = bytearray()
    index = 0
    escapes = {
        "n": 10,
        "t": 9,
        '"': 34,
        "\\": 92,
        "a": 7,
        "b": 8,
        "f": 12,
        "r": 13,
        "v": 11,
    }
    while index < len(value):
        char = value[index]
        if char == "\\" and index + 1 < len(value):
            nxt = value[index + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                index += 2
                continue
            octal = value[index + 1 : index + 4]
            if len(octal) == 3 and all(c in "01234567" for c in octal):
                out.append(int(octal, 8))
                index += 4
                continue
        out.extend(char.encode("utf-8"))
        index += 1
    return out.decode("utf-8", errors="replace")
