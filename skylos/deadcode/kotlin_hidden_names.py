"""Uses of hidden Kotlin declarations that reference matching leaves open.

A reference is only credited when it has one possible target, which an import,
an overload or a name shared by two classes prevents. Java, manifests, layouts,
``META-INF/services`` and configuration files name ``internal`` code as well.
``internal`` code and ``private`` properties are unused only when nothing that
can see them has their name. This pass never creates a finding.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from pathlib import Path

from skylos.core.file_discovery import discover_source_files
from skylos.core.safe_cache_io import read_project_text_no_symlink

_KOTLIN = (".kt", ".kts")
_SUFFIXES = {
    *_KOTLIN,
    ".java",
    ".xml",
    ".properties",
    ".yaml",
    ".yml",
    ".conf",
    ".gradle",
}
_BUILD_FILES = ("build.gradle.kts", "build.gradle", "pom.xml")
_MAX_FILE_BYTES = 512_000
_MAX_FILES = 20_000
_HIDDEN_RE = re.compile(r"\b(?:internal|private)\b")
_WORD_RE = re.compile(r"[A-Za-z_]\w*")
# Java sees the property ``size`` as ``getSize()`` and ``setSize()``.
_ACCESSOR_RE = re.compile(r"(?:get|set)(?P<first>[A-Z])(?P<rest>\w*)")


def credit_kotlin_hidden_names(
    definitions: Iterable,
    references: Iterable[tuple[str, object]],
    project_root: str | Path,
    scanned: Iterable[str | Path],
    *,
    exclude_folders=None,
) -> None:
    root = Path(project_root).resolve()
    definitions = list(definitions)
    waiting = list(_unmentioned(definitions, root))
    if not waiting:
        return
    named = _names_by_file(definitions, references)
    in_kotlin = set().union(*named.values())
    waiting = [
        (definition, word)
        for definition, word in waiting
        if not _credited(
            definition,
            in_kotlin
            if word == "internal"
            else named.get(str(definition.filename), ()),
        )
    ]
    internal = [definition for definition, word in waiting if word == "internal"]
    if internal:
        roots = {root, *_modules_around(root, internal)}
        elsewhere = _names_elsewhere(roots, scanned, exclude_folders)
        for definition in internal:
            if elsewhere is None:
                _credit(definition)
            else:
                _credited(definition, elsewhere)


def _credited(definition, names) -> bool:
    if definition.simple_name not in names:
        return False
    _credit(definition)
    return True


def _credit(definition) -> None:
    definition.references += 1
    definition.heuristic_refs["kotlin_hidden_reference"] = 1.0


def _unmentioned(definitions: Iterable, root: Path) -> Iterator[tuple]:
    lines: dict[str, list[str]] = {}
    for definition in definitions:
        path = str(definition.filename)
        if (
            definition.references
            or definition.type == "import"
            or not path.endswith(_KOTLIN)
        ):
            continue
        if path not in lines:
            lines[path] = (_text(root, path) or "").split("\n")
        declared = "".join(lines[path][definition.line - 1 : definition.line])
        hidden = _HIDDEN_RE.search(declared)
        if hidden and (hidden.group(0) == "internal" or definition.type == "variable"):
            yield definition, hidden.group(0)


def _names_by_file(
    definitions: Iterable, references: Iterable[tuple[str, object]]
) -> dict[str, set[str]]:
    named: dict[str, set[str]] = {}
    for reference, path in references:
        if str(path).endswith(_KOTLIN):
            named.setdefault(str(path), set()).add(reference.rpartition(".")[2])
    for definition in definitions:
        path = str(definition.filename)
        if definition.type == "import" and path.endswith(_KOTLIN):
            named.setdefault(path, set()).add(definition.name.rpartition(".")[2])
    return named


def _modules_around(root: Path, definitions: Iterable) -> set[Path]:
    """The modules of the definitions that the project root does not hold."""
    folders = {Path(definition.filename).resolve().parent for definition in definitions}
    modules = {_module_of(folder) for folder in folders} - {None}
    return {module for module in modules if not module.is_relative_to(root)}


def _module_of(folder: Path) -> Path | None:
    """The nearest folder, upwards, with a build file."""
    for parent in (folder, *folder.parents):
        if any((parent / name).is_file() for name in _BUILD_FILES):
            return parent
    return None


def _names_elsewhere(
    roots: set[Path], scanned: Iterable[str | Path], exclude_folders
) -> set[str] | None:
    """Names in other files, or None when the search is incomplete.

    A scan of one file or folder leaves out Kotlin files that can see its
    ``internal`` code.
    """
    names: set[str] = set()
    known = {Path(path).resolve() for path in scanned}
    paths = [
        (root, path)
        for root in roots
        for path in (
            *discover_source_files(root, _SUFFIXES, exclude_folders=exclude_folders),
            *root.glob("**/META-INF/services/*"),
        )
        if path.suffix not in _KOTLIN or path.resolve() not in known
    ]
    if len(paths) > _MAX_FILES:
        return None
    for root, path in paths:
        source = _text(root, path)
        if source is None:
            return None
        words = _WORD_RE.findall(source)
        names.update(words)
        for accessor in filter(None, map(_ACCESSOR_RE.fullmatch, words)):
            names.add(accessor.group("first").lower() + accessor.group("rest"))
    return names


def _text(root: Path, path: str | Path) -> str | None:
    return read_project_text_no_symlink(
        root,
        Path(path),
        max_bytes=_MAX_FILE_BYTES,
        encoding="utf-8",
        errors="ignore",
    )
