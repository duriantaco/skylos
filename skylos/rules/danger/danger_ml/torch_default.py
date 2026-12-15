"""Whether ``torch.load`` without ``weights_only`` uses the weights-only
unpickler (SKY-D265).

PyTorch 2.6 made ``weights_only=True`` the default of ``torch.load``: the
restricted unpickler rebuilds tensors and allowlisted types and refuses any
other global, so a checkpoint cannot run code. The default holds only when
the call passes no ``pickle_module`` (positionally or by name) and nothing
that could carry ``weights_only``, and only when the installed torch is 2.6
or newer. The project's own dependency files must require that: every
declaration of ``torch`` anywhere in the project (requirements files,
``pyproject.toml``, ``setup.cfg``, ``setup.py``, ``Pipfile``, lock files and
the file's inline script metadata) needs a lower bound of 2.6 or more, and
at least one must exist. A dependency file that names torch but cannot be
read with certainty, a conda environment that names torch, and any mention
of ``TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD`` (which turns the default off) leave
the call reported, as does code that replaces ``torch.load`` (a wrapper or
``functools.partial`` passing ``weights_only=False`` is a common way to
restore the old behaviour). Installed environments inside the project are
not its declarations and are skipped.
"""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

from skylos.analysis.ast_cache import run_memo
from skylos.core.safe_cache_io import read_text_no_symlink
from skylos.rules.danger.danger_ml.torch_manifests import (
    MAX_MANIFEST_BYTES,
    Unknown,
    directory_specs,
    inline_script_specs,
)

_WEIGHTS_ONLY_DEFAULT = Version("2.6")
_OPT_OUT = "TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD"
_MAX_OPT_OUT_FILES = 4000
_MAX_OPT_OUT_BYTES = 40_000_000
_OPT_OUT_SUFFIXES = frozenset(
    {".py", ".sh", ".bash", ".zsh", ".yml", ".yaml", ".toml", ".cfg", ".ini",
     ".env", ".ps1", ".bat", ".cmd", ".dockerfile", ".mk"}
)  # fmt: skip
_OPT_OUT_NAMES = ("dockerfile", "containerfile", "makefile", "procfile", ".env")
_SKIPPED_DIRECTORIES = frozenset(
    {".git", ".hg", ".svn", "node_modules", "__pycache__", "site-packages"}
)
_UNKNOWN = None
_LOAD_OVERRIDE = re.compile(
    r"\b(?:torch|serialization)\s*\.\s*(?:load|_default_to_weights_only)\s*=(?!=)"
    r"|setattr\(\s*\w+\s*,\s*['\"](?:load|_default_to_weights_only)['\"]"
)


def default_is_weights_only(node: ast.Call, file_path, project_root, source=None) -> bool:
    """``torch.load(f)`` or ``torch.load(f, map_location)`` with
    ``weights_only`` absent or ``None``, in a project that requires
    torch 2.6 or newer."""
    if not _call_keeps_default(node):
        return False
    if project_root is None or file_path is None:
        return False
    try:
        root = Path(os.path.realpath(project_root))
        file = Path(os.path.realpath(file_path))
        file.relative_to(root)
    except (OSError, ValueError):
        return False
    if source is None:
        source = read_text_no_symlink(
            file, max_bytes=MAX_MANIFEST_BYTES, encoding="utf-8", errors="replace"
        )
    if source is None or _OPT_OUT in source:
        return False
    return _requires_weights_only_torch(root, source)


def _call_keeps_default(node: ast.Call) -> bool:
    if len(node.args) > 2 or any(isinstance(arg, ast.Starred) for arg in node.args):
        return False
    for keyword in node.keywords:
        if keyword.arg is None or keyword.arg == "pickle_module":
            return False
        if keyword.arg == "weights_only" and not (
            isinstance(keyword.value, ast.Constant) and keyword.value.value is None
        ):
            return False
    return True


def _requires_weights_only_torch(root: Path, source) -> bool:
    try:
        specs = [*inline_script_specs(source), *_project_specs(root)]
    except Unknown:
        return False
    return bool(specs) and all(_minimum(spec) >= _WEIGHTS_ONLY_DEFAULT for spec in specs)


def _project_specs(root: Path) -> tuple:
    found = run_memo(("torch_default_project", str(root)), lambda: _survey(root))
    if found is _UNKNOWN:
        raise Unknown
    return found


def _survey(root: Path):
    """Every torch declaration in the project's dependency files, or
    ``_UNKNOWN`` when one cannot be read, the opt-out is mentioned, or the
    project is too large to read in full."""
    specs = []
    budget = _ReadBudget()
    try:
        for directory, names in _project_directories(root):
            specs.extend(directory_specs(Path(directory), root))
            if any(
                _mentions_opt_out(os.path.join(directory, name), budget)
                for name in names
                if _may_set_environment(name)
            ):
                return _UNKNOWN
    except (Unknown, AttributeError, TypeError, ValueError):
        return _UNKNOWN
    return tuple(specs)


def _project_directories(root: Path):
    for directory, subdirectories, names in os.walk(root):
        subdirectories[:] = [
            name for name in subdirectories
            if name not in _SKIPPED_DIRECTORIES
            and not _is_environment(os.path.join(directory, name))
        ]  # fmt: skip
        yield directory, names


def _is_environment(path: str) -> bool:
    """An installed Python environment: its packages, torch included, are
    not the project's declarations."""
    return os.path.isfile(os.path.join(path, "pyvenv.cfg")) or os.path.isdir(
        os.path.join(path, "conda-meta")
    )


def _may_set_environment(name: str) -> bool:
    lowered = name.lower()
    return (
        lowered.startswith(_OPT_OUT_NAMES)
        or os.path.splitext(lowered)[1] in _OPT_OUT_SUFFIXES
    )


class _ReadBudget:
    def __init__(self):
        self.files = 0
        self.total = 0


def _mentions_opt_out(path: str, budget: _ReadBudget) -> bool:
    try:
        size = os.path.getsize(path)
    except OSError:
        return False
    budget.files += 1
    budget.total += size
    if budget.files > _MAX_OPT_OUT_FILES or budget.total > _MAX_OPT_OUT_BYTES:
        raise Unknown
    text = read_text_no_symlink(
        path, max_bytes=MAX_MANIFEST_BYTES, encoding="utf-8", errors="replace"
    )
    return text is not None and (_OPT_OUT in text or bool(_LOAD_OVERRIDE.search(text)))


def _minimum(spec: str) -> Version:
    """The lowest torch version ``spec`` admits; ``0`` when unbounded."""
    try:
        requirement = Requirement(spec)
    except InvalidRequirement:
        return Version("0")
    if requirement.url:
        return Version("0")
    lowest = Version("0")
    for specifier in requirement.specifier:
        bound = _lower_bound(specifier.operator, specifier.version)
        if bound is not None and bound > lowest:
            lowest = bound
    return lowest


def _lower_bound(operator: str, version: str):
    if operator not in {">=", ">", "==", "~=", "==="}:
        return None
    try:
        return Version(version.removesuffix(".*"))
    except InvalidVersion:
        return None
