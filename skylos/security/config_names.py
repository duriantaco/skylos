"""Where a config file spells a name: a key or a dependency.

An invisible character left in a sentence changes nothing. In a name it makes a
second name that looks like the first, so it is judged apart from text."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator, Set as AbstractSet
from pathlib import Path

NameTest = Callable[[int, int], bool]

_JSON_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
_TOML_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"|\'([^\']*)\'')
_DEPENDENCY_KEY = re.compile(r"dependenc|^(?:build-)?requires?$|^requirements$", re.I)
_REQUIREMENTS_FILE = re.compile(r"(?:^|[-_.])(?:constraints|requirements)(?:[-_.]|$)")
_REQUIREMENT = re.compile(
    r"\s*@?[A-Za-z0-9][\w./-]*\s*(?:\[[^\]]*\]\s*)?(?:$|[;@=<>~!\\]|--hash)"
)


def config_name_test(
    source: str, path: Path, invisible: AbstractSet[str]
) -> NameTest:
    """Tells whether a line (from 1) and column (from 0) sit in a name."""
    lines = source.split("\n")
    suffix = path.suffix.lower()
    if suffix == ".json":
        names = _names(_parsed_json(source), invisible, keys=False)
        return lambda line, column: _in_json_name(lines[line - 1], column, names)
    if suffix == ".toml":
        names = _names(_parsed_toml(source), invisible, keys=True)
        return lambda line, column: _in_toml_name(lines[line - 1], column, names)
    if suffix in (".yaml", ".yml"):
        spans = list(_yaml_name_spans(source, invisible))
        return lambda line, column: any(
            start <= (line - 1, column) < end for start, end in spans
        )
    if suffix == ".txt" and _lists_requirements(path):
        return lambda line, column: _in_requirement(
            lines[line - 1], column, invisible
        )
    return lambda line, column: False


def _lists_requirements(path: Path) -> bool:
    return bool(
        _REQUIREMENTS_FILE.search(path.stem.lower())
        or path.parent.name.lower() == "requirements"
    )


def _in_requirement(line: str, column: int, invisible: AbstractSet[str]) -> bool:
    comment = re.search(r"(?:^|\s)#", line)
    if comment and column >= comment.start():
        return False
    return _is_requirement(line, invisible)


def _is_requirement(text: str, invisible: AbstractSet[str]) -> bool:
    shown = "".join(char for char in text if char not in invisible)
    return bool(_REQUIREMENT.match(shown.split(" #")[0].rstrip()))


def _in_json_name(line: str, column: int, names: set[str]) -> bool:
    for match in _JSON_STRING.finditer(line):
        if match.start() < column < match.end():
            return (
                line[match.end() :].lstrip().startswith(":") or match.group(1) in names
            )
    return False


def _in_toml_name(line: str, column: int, names: set[str]) -> bool:
    return any(
        match.start() < column < match.end()
        and (match.group(1) or match.group(2)) in names
        for match in _TOML_STRING.finditer(line)
    )


def _parsed_json(source: str):
    try:
        return json.loads(source.removeprefix("\ufeff"))
    except (ValueError, RecursionError):
        return None


def _parsed_toml(source: str):
    import tomllib

    try:
        return tomllib.loads(source)
    except (ValueError, RecursionError):
        return None


def _names(document, invisible: AbstractSet[str], *, keys: bool) -> set[str]:
    """The dependencies of a parsed document and, with ``keys``, its keys."""
    names: set[str] = set()
    pending = [(document, False)]
    while pending:
        value, listed = pending.pop()
        if isinstance(value, dict):
            names.update(value if keys else ())
            pending.extend(_children(value.items(), listed))
        elif isinstance(value, list):
            pending.extend((child, listed) for child in value)
        elif listed and isinstance(value, str) and _is_requirement(value, invisible):
            names.add(value)
    return names


def _children(entries, listed: bool) -> list[tuple]:
    """Each value, and whether it is inside a list of dependencies."""
    return [
        (child, listed or bool(_DEPENDENCY_KEY.search(key))) for key, child in entries
    ]


def _yaml_name_spans(source: str, invisible: AbstractSet[str]) -> Iterator[tuple]:
    import yaml

    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    seen: set[int] = set()
    try:
        for document in yaml.compose_all(source, Loader=loader):
            yield from _node_name_spans(document, invisible, seen)
    except (yaml.YAMLError, ValueError, RecursionError):
        return


def _node_name_spans(document, invisible, seen) -> Iterator[tuple]:
    pending = [(document, False)]
    while pending:
        node, listed = pending.pop()
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        if node.id == "mapping":
            keys = _scalar_keys(node)
            yield from (_span(key) for key, _ in keys)
            entries = [(key.value, value) for key, value in keys]
            pending.extend(_children(entries, listed))
        elif node.id == "sequence":
            pending.extend((child, listed) for child in node.value)
        elif listed and _is_requirement(node.value, invisible):
            yield _span(node)


def _scalar_keys(mapping) -> list[tuple]:
    return [(key, value) for key, value in mapping.value if key.id == "scalar"]


def _span(node) -> tuple[tuple[int, int], tuple[int, int]]:
    start, end = node.start_mark, node.end_mark
    return (start.line, start.column), (end.line, end.column)
