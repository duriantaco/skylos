"""``XmlDocument`` objects that load outside data with a URL resolver."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ._lex import matching_brace
from .secret_flow import argument_codes, assignments, value_names

_XML = r"(?:System\s*\.\s*Xml\s*\.\s*)?"
_DECLARED_RE = re.compile(
    rf"\b(?:var|{_XML}XmlDocument)\s+(?P<name>@?[A-Za-z_]\w*)\s*=\s*"
    rf"new\b\s*(?P<type>{_XML}XmlDocument)?\s*(?:\([^()]*\))?\s*(?P<open>\{{)?"
)
_RESOLVER_RE = re.compile(
    rf"\bXmlResolver\s*=(?![=>])\s*(?P<opens>new\s+{_XML}XmlUrlResolver\b)?"
)
_READER_RE = re.compile(r"\bXml(?:Text|Node|Validating|Dictionary)?Reader\b")


def resolving_loads(body: str, params: dict[str, str]) -> Iterator[int]:
    """Offsets in ``body``, one method with comments and text blanked.
    ``params`` are its parameters with their types."""
    outside = _made_from(body, params)
    for declared in _DECLARED_RE.finditer(body):
        name = declared.group("name")
        if "XmlDocument" not in declared.group():
            continue
        reach = _resolver_reach(body, declared, re.escape(name))
        if reach is None:
            continue
        for load in re.finditer(
            rf"(?<![\w.]){re.escape(name)}\s*\.\s*Load(?:Xml)?\s*\(", body
        ):
            if reach[0] < load.start() < reach[1] and _is_outside_data(
                next(iter(argument_codes(body, load.end() - 1)), ""), outside
            ):
                yield load.start()


def _resolver_reach(
    body: str, declared: re.Match[str], name: str
) -> tuple[int, int] | None:
    """The part of ``body`` where the document has a URL resolver for certain."""
    if len(re.findall(rf"(?<![\w.]){name}\s*=(?![=>])", body)) != 1:
        return None
    created_end = matching_brace(body, declared.end() - 1) if declared["open"] else -1
    places = re.finditer(rf"(?<![\w.]){name}\s*\.\s*(?=XmlResolver\b)", body)
    starts = [place.end() for place in places]
    in_initializer = _RESOLVER_RE.finditer(body, declared.end(), max(created_end, 0))
    starts.extend(match.start() for match in in_initializer)
    if not starts or not all(_opens_links(body, start) for start in starts):
        return None
    first = min(starts)
    if first < created_end:
        first = declared.start()
    return first, _block_end(body, first)


def _opens_links(body: str, start: int) -> bool:
    resolver = _RESOLVER_RE.match(body, start)
    return resolver is not None and bool(resolver["opens"])


def _block_end(body: str, position: int) -> int:
    depth = 0
    for index in range(position, len(body)):
        if body[index] == "{":
            depth += 1
        elif body[index] == "}":
            if not depth:
                return index
            depth -= 1
    return len(body)


def _made_from(body: str, params: dict[str, str]) -> dict[str, bool]:
    """Parameters and what is made from them; True for an ``XmlReader``, which
    brings settings of its own."""
    known = {name: _READER_RE.search(kind) is not None for name, kind in params.items()}
    for statement in re.split(r"[;{}]", body):
        for assigned in assignments(statement):
            roots = [
                known[root] for root, _ in value_names(assigned.value) if root in known
            ]
            is_reader = _READER_RE.search(assigned.type + assigned.value) is not None
            if roots:
                known[assigned.name] = is_reader or any(roots)
    return known


def _is_outside_data(argument: str, outside: dict[str, bool]) -> bool:
    if _READER_RE.search(argument):
        return False
    roots = {root for root, _ in value_names(argument)} & outside.keys()
    return bool(roots) and not any(outside[root] for root in roots)
