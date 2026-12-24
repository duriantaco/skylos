"""Optional offline consistency checks on links between repository documents."""

from __future__ import annotations

import posixpath
from collections.abc import Iterator
from urllib.parse import unquote, urlsplit

from markdown_it.token import Token

from skylos.core.document_paths import document_kind


def _target(path: str, destination: str) -> str | None:
    try:
        url = urlsplit(destination)
        relative = unquote(url.path, errors="strict")
    except ValueError:
        return None
    if (
        url.scheme
        or url.netloc
        or relative.startswith("/")
        or not document_kind(relative)
    ):
        return None
    target = posixpath.normpath(posixpath.join(posixpath.dirname(path), relative))
    if target.startswith("../") or "\\" in target or "\x00" in target:
        return None
    return target


def _destinations(tokens: list[Token]) -> Iterator[tuple[int, str]]:
    for block in tokens:
        if block.type != "inline" or not block.map:
            continue
        for child in block.children or ():
            key = {"link_open": "href", "image": "src"}.get(child.type)
            destination = child.attrGet(key) if key else None
            if isinstance(destination, str):
                yield block.map[0] + 1, destination


def document_links(tokens: list[Token], path: str, tracked: set[str]) -> dict:
    """Compare in memory. Never open a link or follow a symlink to test existence."""
    checked = set()
    missing = []
    for line, destination in _destinations(tokens):
        target = _target(path, destination)
        if target is None or target in checked:
            continue
        checked.add(target)
        if target not in tracked:
            missing.append({"target": target, "block_line": line})
    return {
        "checked": len(checked),
        "missing_count": len(missing),
        "missing": missing[:50],
    }
