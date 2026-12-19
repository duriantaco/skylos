"""Test-only reachable ("zombie") production code and transitive cascade engine.

Separates production roots from test roots to find production helpers held
live by tests and summarize the statically observed cascade.
"""

from __future__ import annotations

from collections import defaultdict, deque
from pathlib import Path

from skylos.deadcode._zombie_common import (
    LANG_GO,
    LANG_PYTHON,
    LANG_RUST,
    LANG_TYPESCRIPT,
)
from skylos.deadcode._zombie_extract import (
    ExtractedProject,
    ProdSymbol,
    extract_project_for_zombies,
)

RULE_ID = "SKY-A137"
_STATUS_COMPLETE = "complete"
_LANG_BY_SUFFIX = {
    ".py": LANG_PYTHON,
    ".pyw": LANG_PYTHON,
    ".go": LANG_GO,
    ".ts": LANG_TYPESCRIPT,
    ".tsx": LANG_TYPESCRIPT,
    ".js": LANG_TYPESCRIPT,
    ".jsx": LANG_TYPESCRIPT,
    ".mts": LANG_TYPESCRIPT,
    ".cts": LANG_TYPESCRIPT,
    ".mjs": LANG_TYPESCRIPT,
    ".cjs": LANG_TYPESCRIPT,
    ".rs": LANG_RUST,
}


def _index_by_lang_name(
    symbols: dict[str, ProdSymbol],
) -> dict[tuple[str, str], list[str]]:
    by_lang_name: dict[tuple[str, str], list[str]] = defaultdict(list)
    for key, sym in symbols.items():
        by_lang_name[(sym.language, sym.simple_name)].append(key)
    return by_lang_name


def _add_top_level_roots(
    extracted: ExtractedProject,
    by_lang_name: dict[tuple[str, str], list[str]],
    prod_roots: set[str],
) -> None:
    for rel, tokens in extracted.prod_top_tokens.items():
        lang = _LANG_BY_SUFFIX.get(Path(rel).suffix.lower(), "")
        if not lang:
            continue
        for tok in tokens:
            prod_roots.update(by_lang_name.get((lang, tok), ()))


def _build_prod_graph(
    extracted: ExtractedProject,
) -> tuple[dict[str, set[str]], set[str]]:
    by_lang_name = _index_by_lang_name(extracted.symbols)
    edges: dict[str, set[str]] = defaultdict(set)
    prod_roots: set[str] = set()

    for key, sym in extracted.symbols.items():
        if sym.is_prod_root or sym.is_public_api:
            prod_roots.add(key)
        for tok in sym.body_tokens:
            targets = by_lang_name.get((sym.language, tok), ())
            edges[key].update(t for t in targets if t != key)

    _add_top_level_roots(extracted, by_lang_name, prod_roots)
    return edges, prod_roots


def _bfs_reachable(roots: set[str], edges: dict[str, set[str]]) -> set[str]:
    visited: set[str] = set(roots)
    queue: deque[str] = deque(roots)
    while queue:
        cur = queue.popleft()
        for nxt in edges.get(cur, ()):
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)
    return visited


def _direct_test_pins(extracted: ExtractedProject) -> dict[str, list[str]]:
    pins: dict[str, set[str]] = defaultdict(set)
    by_lang_name = _index_by_lang_name(extracted.symbols)
    for test_rel, tokens in extracted.test_file_tokens.items():
        lang = _LANG_BY_SUFFIX.get(Path(test_rel.split("#", 1)[0]).suffix.lower(), "")
        if not lang:
            continue
        for tok in tokens:
            matches = by_lang_name.get((lang, tok), ())
            if len(matches) == 1:
                pins[matches[0]].add(test_rel)
    return {k: sorted(v) for k, v in pins.items()}


def _compute_cascade(
    start: str,
    prod_live: set[str],
    edges: dict[str, set[str]],
    symbols: dict[str, ProdSymbol],
) -> tuple[list[str], int]:
    seen: set[str] = {start}
    queue: deque[str] = deque([start])
    while queue:
        cur = queue.popleft()
        for nxt in edges.get(cur, ()):
            if (
                nxt not in prod_live
                and nxt not in seen
                and not symbols[nxt].is_public_api
            ):
                seen.add(nxt)
                queue.append(nxt)
    return sorted({symbols[k].name for k in seen}), sum(symbols[k].loc for k in seen)


def _cascade_root_pins(
    key: str,
    direct_pins: dict[str, list[str]],
    rev_edges: dict[str, set[str]],
    prod_live: set[str],
) -> list[str]:
    if key in direct_pins:
        return direct_pins[key]
    tests: set[str] = set()
    seen: set[str] = {key}
    queue: deque[str] = deque([key])
    while queue:
        cur = queue.popleft()
        for caller in rev_edges.get(cur, ()):
            if caller in prod_live or caller in seen:
                continue
            seen.add(caller)
            if caller in direct_pins:
                tests.update(direct_pins[caller])
            queue.append(caller)
    return sorted(tests)


def _empty_summary(status: str = _STATUS_COMPLETE) -> dict:
    return {
        "status": status,
        "zombie_count": 0,
        "direct_zombie_count": 0,
        "reclaimable_loc": 0,
    }


def _build_zombie_finding(
    sym: ProdSymbol,
    *,
    is_direct: bool,
    pinning: list[str],
    cascade_names: list[str],
    cascade_loc: int,
) -> dict:
    pin_preview = ", ".join(pinning[:3])
    return {
        "rule_id": RULE_ID,
        "name": sym.name,
        "simple_name": sym.simple_name,
        "type": sym.kind,
        "language": sym.language,
        "file": sym.file,
        "line": sym.line,
        "end_line": sym.end_line,
        "loc": sym.loc,
        "direct_test_pinned": is_direct,
        "pinning_tests": pinning,
        "cascade_symbols": cascade_names,
        "cascade_count": len(cascade_names),
        "cascade_loc": cascade_loc,
        "severity": "LOW",
        "message": f"Only test references were found for {sym.kind} '{sym.name}' ({pin_preview}).",
    }


def _reverse_graph(edges: dict[str, set[str]]) -> dict[str, set[str]]:
    rev: dict[str, set[str]] = defaultdict(set)
    for src, targets in edges.items():
        for dst in targets:
            rev[dst].add(src)
    return rev


def _collect_zombie_findings(
    extracted: ExtractedProject,
    edges: dict[str, set[str]],
    prod_live: set[str],
    direct_pins: dict[str, list[str]],
    dead_locs: set[tuple[str, int]],
) -> tuple[list[dict], set[str]]:
    test_roots = {
        k
        for k in direct_pins.keys() - prod_live
        if extracted.symbols[k].language not in extracted.incomplete_languages
    }
    if not test_roots:
        return [], set()
    zombie_keys = _bfs_reachable(test_roots, edges) - prod_live
    rev_edges = _reverse_graph(edges)
    findings: list[dict] = []
    reclaimable: set[str] = set()
    for key in sorted(zombie_keys):
        sym = extracted.symbols[key]
        if (sym.file, sym.line) in dead_locs:
            continue
        pinning = _cascade_root_pins(key, direct_pins, rev_edges, prod_live)
        if not pinning:
            continue
        cascade_names, cascade_loc = _compute_cascade(
            key, prod_live, edges, extracted.symbols
        )
        reclaimable.add(key)
        findings.append(
            _build_zombie_finding(
                sym,
                is_direct=(key in direct_pins),
                pinning=pinning,
                cascade_names=cascade_names,
                cascade_loc=cascade_loc,
            )
        )
    return findings, reclaimable


def find_test_only_zombies(
    files: list[Path],
    project_root: Path,
    *,
    already_dead_locations: set[tuple[str, int]] | None = None,
    complete_scope: bool = True,
    rust_project=None,
) -> tuple[list[dict], dict]:
    """Find production symbols reachable solely from tests plus transitive cascades."""
    if not complete_scope:
        return [], _empty_summary("incomplete_scope")
    if not files:
        return [], _empty_summary("skipped")
    extracted = extract_project_for_zombies(
        files, project_root, rust_project=rust_project
    )
    status = "incomplete_scope" if extracted.incomplete_languages else _STATUS_COMPLETE
    if not extracted.symbols or not extracted.test_file_tokens:
        return [], _empty_summary(status)

    edges, prod_roots = _build_prod_graph(extracted)
    prod_live = _bfs_reachable(prod_roots, edges)
    findings, reclaimable = _collect_zombie_findings(
        extracted,
        edges,
        prod_live,
        _direct_test_pins(extracted),
        already_dead_locations or set(),
    )
    findings.sort(
        key=lambda row: (
            -row["cascade_loc"],
            -row["cascade_count"],
            row["file"],
            row["line"],
        )
    )
    summary = {
        "status": status,
        "zombie_count": len(findings),
        "direct_zombie_count": sum(1 for f in findings if f["direct_test_pinned"]),
        "reclaimable_loc": sum(extracted.symbols[k].loc for k in reclaimable),
    }
    return findings, summary
