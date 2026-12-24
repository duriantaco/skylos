"""Shared, bounded file review for terminal, Markdown, and the CI comment."""

from __future__ import annotations

from collections import Counter

from skylos.cicd.evidence import sanitize_untrusted_text

_FILE_LIMIT = 10
_SECTION_LIMIT = 5


def _text(value: str, markdown: bool) -> str:
    return sanitize_untrusted_text(value, max_length=160, markdown=markdown)


def _paths(coverage: dict, key: str) -> list[str]:
    items = coverage.get(key)
    if not isinstance(items, list):
        return []
    return [path for path in items if isinstance(path, str)]


def _sample(paths: list[str], markdown: bool) -> str:
    names = [_text(path, markdown) for path in paths[:3]]
    if len(paths) > 3:
        names.append(f"and {len(paths) - 3} more")
    return ", ".join(names)


def _source_counts(mapped: int, broken: int, symbols: object) -> list[str]:
    if not mapped and not broken:
        return []
    parts = [f"{mapped}/{mapped + broken} supported source files mapped"]
    if isinstance(symbols, list) and symbols:
        noun = "symbol" if len(symbols) == 1 else "symbols"
        parts.append(f"{len(symbols)} changed {noun}")
    return parts


def source_summary(change_map: dict, *, markdown: bool) -> list[str]:
    coverage = change_map.get("coverage")
    if not isinstance(coverage, dict) or not isinstance(coverage.get("mapped"), list):
        return []
    mapped = len(_paths(coverage, "mapped"))
    broken = _paths(coverage, "unparsed")
    other = _paths(coverage, "not_mapped")
    parts = _source_counts(mapped, len(broken), change_map.get("symbols"))
    excluded = _paths(coverage, "excluded")
    if excluded:
        parts.append(
            f"{len(excluded)} excluded by map scope · " + _sample(excluded, markdown)
        )
    if broken:
        parts.append("Could not parse " + _sample(broken, markdown))
    if other:
        noun = "path" if len(other) == 1 else "paths"
        parts.append(f"{len(other)} unmapped {noun} · " + _sample(other, markdown))
    if coverage.get("attribute_warning"):
        parts.append("Generated file attributes unavailable")
    return [" · ".join(parts)] if parts else []


def _section_key(item: dict) -> tuple:
    return item.get("level"), str(item.get("title") or "")


def _display_sections(sections: dict) -> list[tuple[str, dict]]:
    # Include edits visible only in the base (including whole-section deletions).
    # Matching equal heading text here only folds duplicate display rows.
    after = _section_rows(sections.get("after"))
    seen = Counter(_section_key(item) for item in after)
    edits = [("L", item) for item in after]
    for item in _section_rows(sections.get("before")):
        key = _section_key(item)
        if seen[key]:
            seen[key] -= 1
        else:
            edits.append(("base L", item))
    return edits


def _sections(row: dict, markdown: bool) -> list[str]:
    if row.get("warning"):
        return ["  - " + _text(str(row["warning"]), markdown)]
    sections = row.get("sections")
    if not isinstance(sections, dict):
        return []
    edits = _display_sections(sections)
    lines = []
    for prefix, item in edits[:_SECTION_LIMIT]:
        title = item["title"] or (
            "Untitled section" if item.get("level") else "Outside a heading"
        )
        lines.append(f"  - {prefix}{item['line']} · {_text(title, markdown)}")
    if len(edits) > _SECTION_LIMIT or sections.get("truncated"):
        lines.append("  - More sections changed")
    return lines


def _section_rows(value: object) -> list[dict]:
    if not isinstance(value, list):
        return []
    return [
        item
        for item in value
        if isinstance(item, dict)
        and type(item.get("line")) is int
        and "title" in item
        and isinstance(item["title"], (str, type(None)))
        and type(item.get("level")) is int
    ]


def _links(row: dict, markdown: bool) -> list[str]:
    links = row.get("links")
    if not isinstance(links, dict) or not isinstance(links.get("missing"), list):
        return []
    checked, missing = links.get("checked"), links.get("missing_count")
    if type(checked) is not int or type(missing) is not int or not checked:
        return []
    lines = [
        f"  - Local document and asset targets checked · {checked} · missing {missing}"
    ]
    for item in links["missing"][:3]:
        if isinstance(item, dict) and isinstance(item.get("target"), str):
            lines.append("    - Missing Git path · " + _text(item["target"], markdown))
    return lines


def _file_row(row: dict, generated: set[str], markdown: bool) -> list[str]:
    path = row["file"]
    name = _text(path, markdown)
    label = f"`{name}`" if markdown else name
    status = _text(str(row.get("status") or "changed"), markdown)
    if path in generated:
        status += " · marked generated"
    return [f"- {label} · {status}", *_sections(row, markdown), *_links(row, markdown)]


def _file_title(files: int, extra: int) -> str:
    parts = []
    if files:
        parts.append(f"Documentation and assets ({files})")
    if extra:
        parts.append(f"Other files marked generated ({extra})")
    return " · ".join(parts)


def _review_files(rows: list) -> list[dict]:
    return [
        row
        for row in rows
        if isinstance(row, dict) and isinstance(row.get("file"), str)
    ]


def _file_list(files: list[dict], generated: set[str], markdown: bool) -> list[str]:
    lines = []
    for row in files[:_FILE_LIMIT]:
        lines.extend(_file_row(row, generated, markdown))
    if len(files) > _FILE_LIMIT:
        lines.append(f"- {len(files) - _FILE_LIMIT} more files in the JSON map")
    return lines


def file_summary(change_map: dict, *, markdown: bool) -> list[str]:
    coverage = change_map.get("coverage")
    rows = change_map.get("file_review")
    if not isinstance(coverage, dict) or not isinstance(rows, list):
        return []
    files = _review_files(rows)
    generated = set(_paths(coverage, "generated"))
    extra = sorted(generated.difference(row["file"] for row in files))
    if not files and not extra:
        return []
    title = _file_title(len(files), len(extra))
    lines = [f"<details><summary>{title}</summary>", ""] if markdown else [title]
    lines.extend(_file_list(files, generated, markdown))
    if extra:
        lines.append("- Marked generated · " + _sample(extra, markdown))
    if markdown:
        lines.extend(["", "</details>"])
    return lines
