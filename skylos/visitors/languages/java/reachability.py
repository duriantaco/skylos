"""Report public Java methods that nothing can call.

The public methods of a library stay: its callers are elsewhere. Nobody outside
can call those of an application, nor those of a class that is not public. Only
a scan of the whole project shows that nothing inside calls them either.
"""

from __future__ import annotations

import re
from pathlib import Path

from skylos.constants import DEFAULT_EXCLUDE_FOLDERS
from skylos.core.file_discovery import discover_source_files
from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.deadcode.java_methods import extended_classes

from .build_files import BUILD_FILES, is_application
from .public_methods import HIDDEN

_CONFIDENCE = 60
_MAX_TEXT_FILES = 20_000
_MAX_TEXT_BYTES = 8_000_000
# Files that can name a Java class, a bean or a method: configuration, pages,
# seed data of schedulers, and other languages of the JVM.
_NAMING_SUFFIXES = frozenset(
    """
    .bpmn .clj .conf .drl .drools .ftl .ftlh .fxml .gradle .graphql .graphqls .groovy
    .gsp .htm .html .json .jsp .jspf .jspx .kt .kts .mustache .peb .properties .rhtml
    .scala .sql .tag .thtml .tld .toml .twig .vm .wsdl .xhtml .xml .xsd .yaml .yml
    """.split()
)
_WORD = re.compile(r"\w+")
_STRING = re.compile(r'"""(?:\\.|[^\\])*?"""|"(?:\\.|[^"\\\n])*"', re.DOTALL)
# A class object can be handed to anything that looks for methods.
_CLASS_OBJECT = re.compile(r"(?<!getLogger\()(?<!getLog\()\b(\w+)\s*\.\s*class\b")


def demote_unreachable_public_methods(
    definitions,
    references,
    project_root: str | Path,
    *,
    analysis_scope: dict,
    analysis_errors,
    exclude_folders=None,
) -> None:
    if analysis_errors or not _covers_project(analysis_scope):
        return
    root = Path(project_root).resolve()
    candidates = _uncalled_methods(root, definitions, references)
    names = _names_outside_calls(root, exclude_folders) if candidates else None
    if names is None:
        return
    for definition in candidates:
        if names.isdisjoint(_spellings(definition)):
            definition.is_exported = False
            definition.confidence = min(definition.confidence, _CONFIDENCE)
            definition.why_unused.append(
                "no call in a complete scan, and no code outside can call it"
            )


def _uncalled_methods(root: Path, definitions, references) -> list:
    """Methods without a call that code outside the project cannot call."""
    uncalled = [
        definition
        for definition in definitions
        if getattr(definition, "java_public_reach", None)
        and definition.is_exported
        and not definition.references
    ]
    # What a class inherits can also be run through its own base types.
    extended = extended_classes(references) if uncalled else set()
    modules: dict[Path, bool] = {}
    return [
        definition
        for definition in uncalled
        if _owner(definition) not in extended
        and (
            definition.java_public_reach == HIDDEN
            or _is_in_application(root, Path(definition.filename), modules)
        )
    ]


def _covers_project(analysis_scope: dict) -> bool:
    return analysis_scope.get("kind") in {
        "repository_root",
        "repository_root_with_exclusions",
    } and set(analysis_scope.get("excluded_folders", ())).issubset(
        DEFAULT_EXCLUDE_FOLDERS
    )


def _is_in_application(root: Path, path: Path, modules: dict[Path, bool]) -> bool:
    """Whether the nearest build file above ``path`` builds an application."""
    folder = path.resolve().parent
    if folder not in modules:
        build_file = next(
            (folder / name for name in BUILD_FILES if (folder / name).is_file()), None
        )
        if build_file is not None:
            modules[folder] = is_application(root, build_file)
        elif folder == root or root not in folder.parents:
            modules[folder] = False
        else:
            modules[folder] = _is_in_application(root, folder, modules)
    return modules[folder]


def _owner(definition) -> str:
    return definition.name.rpartition(".")[0].rpartition(".")[2]


def _spellings(definition) -> set[str]:
    """The method, its class, and the bean name that Spring gives the class."""
    owner = _owner(definition)
    return {definition.simple_name, owner, owner[:1].lower() + owner[1:]}


def _names_outside_calls(root: Path, exclude_folders) -> set[str] | None:
    """Words that can select a class or method without naming it in Java code.

    ``None`` if one of the files cannot be read.
    """
    paths = discover_source_files(
        root, _NAMING_SUFFIXES | {".java"}, exclude_folders=exclude_folders
    )
    if len(paths) > _MAX_TEXT_FILES:
        return None
    names: set[str] = set()
    for path in paths:
        source = read_project_text_no_symlink(
            root, path, max_bytes=_MAX_TEXT_BYTES, encoding="utf-8", errors="ignore"
        )
        if source is None:
            return None
        if path.suffix.lower() != ".java":
            names.update(_WORD.findall(source))
            continue
        names.update(_CLASS_OBJECT.findall(source))
        for literal in _STRING.findall(source):
            names.update(_WORD.findall(literal))
    return names
