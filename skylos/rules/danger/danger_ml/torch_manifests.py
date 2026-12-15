"""PyTorch requirements declared in a project's dependency files.

Yields every requirement string for the ``torch`` distribution found in one
directory (requirements files and folders, ``pyproject.toml`` including
Poetry, uv and PDM tables, ``Pipfile``, ``Pipfile.lock``, ``uv.lock``,
``poetry.lock``, ``pdm.lock``, ``setup.cfg``, ``setup.py``) or in a script's
inline metadata block. ``Unknown`` is raised when a file that could declare
torch cannot be read with certainty: an unreadable or malformed file, an
unresolved include, a URL requirement, ``dynamic`` dependencies, or a conda
environment that names PyTorch.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from skylos.core.python_requirements import (
    normalize_distribution_name,
    read_requirements_tree,
    read_setup_cfg,
    read_setup_py,
)
from skylos.core.safe_cache_io import read_text_no_symlink

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    import tomli as tomllib

TORCH = "torch"
MAX_MANIFEST_BYTES = 5_000_000
_CONDA_FILES = ("environment.yml", "environment.yaml", "conda.yml", "conda.yaml")
_SCRIPT_BLOCK = re.compile(
    r"^# /// script\s*$\n(?P<body>(?:^#(?: .*)?$\n)+?)^# ///\s*$", re.MULTILINE
)
_PYTORCH_WORD = re.compile(r"\b(?:py)?torch\b", re.IGNORECASE)
_DEPENDENCIES = "dependencies"
_VERSION = "version"


@dataclass(frozen=True)
class TorchDeclaration:
    spec: str
    required: bool = True


class Unknown(Exception):
    """A dependency file exists that cannot be read with certainty."""


def directory_specs(directory: Path, root: Path):
    try:
        entries = sorted(os.listdir(directory))
    except OSError:
        raise Unknown from None
    for name in entries:
        reader = _manifest_reader(name)
        if reader is not None:
            yield from reader(directory / name, root)


def _manifest_reader(name: str):
    lowered = name.lower()
    if lowered == "requirements":
        return _requirements_folder_specs
    if lowered.startswith("requirements") and lowered.endswith(".txt"):
        return _requirements_specs
    if lowered in _CONDA_FILES:
        return _conda_specs
    return _MANIFEST_READERS.get(name)


def _text(path: Path) -> str:
    text = read_text_no_symlink(
        path, max_bytes=MAX_MANIFEST_BYTES, encoding="utf-8", errors="replace"
    )
    if text is None:
        raise Unknown
    return text


def _toml(path: Path) -> dict:
    try:
        return tomllib.loads(_text(path))
    except (tomllib.TOMLDecodeError, ValueError):
        raise Unknown from None


def _has_unparsed_torch(parsed) -> bool:
    if any(_PYTORCH_WORD.search(str(item)) for item in parsed.editables):
        return True
    if not parsed.unsupported_lines:
        return False
    parsed_lines = {requirement.line for requirement in parsed.requirements}
    return any(
        lineno not in parsed_lines and _PYTORCH_WORD.search(raw_line.split("#", 1)[0])
        for lineno, raw_line in enumerate(_text(parsed.path).splitlines(), start=1)
    )


def _requirements_specs(path: Path, root: Path):
    tree = read_requirements_tree(path, root=root)
    if tree.limit_reached or tree.unresolved_includes or not tree.files:
        raise Unknown
    if any(_has_unparsed_torch(parsed) for parsed in tree.files):
        raise Unknown
    requirements = [
        requirement
        for parsed in tree.files
        for requirement in parsed.requirements
        if requirement.normalized == TORCH
    ]
    if any(requirement.url for requirement in requirements):
        raise Unknown
    required = {
        (requirement.path, requirement.line)
        for requirement in tree.requirements(include_constraints=False)
    }
    for requirement in requirements:
        yield TorchDeclaration(
            requirement.spec, (requirement.path, requirement.line) in required
        )


def _requirements_folder_specs(path: Path, root: Path):
    if path.is_dir():
        for child in sorted(path.glob("*.txt")):
            yield from _requirements_specs(child, root)


def _conda_specs(path: Path, root: Path):
    if _PYTORCH_WORD.search(_text(path)):
        raise Unknown
    yield from ()


def _setup_specs(path: Path, reader):
    if _PYTORCH_WORD.search(_text(path)):
        yield from _setuptools_specs(reader(path))


def _is_torch(spec) -> bool:
    if not isinstance(spec, str):
        return False
    match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9_.-]*)", spec)
    return bool(match) and normalize_distribution_name(match.group(1)) == TORCH


def _string_specs(values, *, required=True):
    if not isinstance(values, list):
        raise Unknown
    for value in values:
        if isinstance(value, str) and _is_torch(value):
            yield TorchDeclaration(value, required)


def _pyproject_specs(data: dict):
    project = data.get("project") or {}
    if {_DEPENDENCIES, "optional-dependencies"} & set(project.get("dynamic") or ()):
        raise Unknown
    tool = data.get("tool") or {}
    groups = [
        *(project.get("optional-dependencies") or {}).values(),
        *_dependency_groups(data),
        *_dev_dependency_groups(tool),
    ]
    yield from _string_specs(project.get(_DEPENDENCIES) or [])
    for group in groups:
        yield from _string_specs(group, required=False)
    yield from _poetry_specs(tool.get("poetry") or {})


def _dependency_groups(data: dict):
    """PEP 735 groups; ``{include-group = ...}`` tables name other groups."""
    for group in (data.get("dependency-groups") or {}).values():
        yield [item for item in group if isinstance(item, str)]


def _dev_dependency_groups(tool: dict):
    for key in ("uv", "pdm"):
        dev = (tool.get(key) or {}).get("dev-dependencies") or []
        yield from dev.values() if isinstance(dev, dict) else [dev]


def _poetry_specs(poetry: dict):
    yield from _poetry_table_specs(poetry.get(_DEPENDENCIES), required=True)
    yield from _poetry_table_specs(poetry.get("dev-dependencies"), required=False)
    for group in (poetry.get("group") or {}).values():
        yield from _poetry_table_specs(group.get(_DEPENDENCIES), required=False)


def _poetry_table_specs(table, *, required):
    for name, value in (table or {}).items():
        if normalize_distribution_name(name) == TORCH:
            conditional = isinstance(value, dict) and bool(
                set(value) & {"markers", "optional", "python", "platform"}
            )
            yield TorchDeclaration(
                TORCH + _poetry_constraint(value), required and not conditional
            )


def _poetry_constraint(value) -> str:
    if isinstance(value, dict):
        if set(value) & {"git", "path", "url", "file"}:
            raise Unknown
        value = value.get(_VERSION)
    if not isinstance(value, str) or "|" in value:
        raise Unknown
    return ",".join(_poetry_part(part.strip()) for part in value.split(","))


def _poetry_part(part: str) -> str:
    """Poetry's caret and tilde ranges start at the version they name, and a
    bare version means exactly that version."""
    if part.startswith(("^", "~")) and not part.startswith("~="):
        return ">=" + part.lstrip("^~").strip()
    if part[:1].isdigit():
        return "==" + part
    return part


def _pipfile_specs(data: dict):
    for section in ("packages", "dev-packages"):
        for name, value in (data.get(section) or {}).items():
            if normalize_distribution_name(name) == TORCH:
                conditional = isinstance(value, dict) and bool(
                    set(value) - {_VERSION, "extras", "index"}
                )
                yield TorchDeclaration(
                    TORCH + _pipfile_constraint(value),
                    section == "packages" and not conditional,
                )


def _pipfile_constraint(value) -> str:
    if isinstance(value, dict):
        if set(value) & {"git", "path", "file", "url", "editable"}:
            raise Unknown
        value = value.get(_VERSION)
    if not isinstance(value, str):
        raise Unknown
    return "" if value.strip() == "*" else value


def _pipfile_lock_specs(path: Path):
    try:
        data = json.loads(_text(path))
    except ValueError:
        raise Unknown from None
    for section in ("default", "develop"):
        for name, value in (data.get(section) or {}).items():
            if normalize_distribution_name(name) == TORCH:
                yield TorchDeclaration(
                    TORCH + str((value or {}).get(_VERSION) or ""),
                    required=False,
                )


def _lock_specs(data: dict):
    for package in data.get("package") or []:
        if normalize_distribution_name(package.get("name")) == TORCH:
            version = package.get(_VERSION)
            if not isinstance(version, str):
                raise Unknown
            yield TorchDeclaration(f"{TORCH}=={version}", required=False)


def _setuptools_specs(parsed):
    if parsed is None or parsed.dynamic:
        raise Unknown
    for group in [parsed.install, parsed.setup, parsed.tests, *parsed.extras.values()]:
        for spec, _line in group:
            if _is_torch(spec):
                yield TorchDeclaration(spec, required=group is parsed.install)


_MANIFEST_READERS = {
    "pyproject.toml": lambda path, root: _pyproject_specs(_toml(path)),
    "Pipfile": lambda path, root: _pipfile_specs(_toml(path)),
    "Pipfile.lock": lambda path, root: _pipfile_lock_specs(path),
    "uv.lock": lambda path, root: _lock_specs(_toml(path)),
    "poetry.lock": lambda path, root: _lock_specs(_toml(path)),
    "pdm.lock": lambda path, root: _lock_specs(_toml(path)),
    "setup.cfg": lambda path, root: _setup_specs(path, lambda p: read_setup_cfg(p, root=root)),
    "setup.py": lambda path, root: _setup_specs(path, read_setup_py),
}


def inline_script_specs(source):
    if not source or "# /// script" not in source:
        return
    match = _SCRIPT_BLOCK.search(source)
    if match is None:
        raise Unknown
    body = "\n".join(line[2:] for line in match.group("body").splitlines())
    try:
        data = tomllib.loads(body)
    except tomllib.TOMLDecodeError:
        raise Unknown from None
    yield from _string_specs(data.get(_DEPENDENCIES) or [])
