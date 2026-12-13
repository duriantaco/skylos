"""Symbol-level Go SCA reachability backed by skylos-go VTA."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from skylos.engines.go_runner import GoEngineError, resolve_go_engine_bin

_MAX_CALL_SITES = 5
_TIMEOUT_SECONDS = 30


def _clean_symbol_list(raw: object) -> list[str]:
    if isinstance(raw, str):
        return [raw.strip()] if raw.strip() else []
    if not isinstance(raw, list):
        return []
    return [item.strip() for item in raw if isinstance(item, str) and item.strip()]


def _extract_import_targets(affected_imports: object, default_pkg: str) -> list[dict]:
    if not isinstance(affected_imports, list):
        return []
    targets: list[dict] = []
    for entry in affected_imports:
        if not isinstance(entry, dict):
            continue
        imp_path = str(entry.get("path") or default_pkg).strip()
        syms = _clean_symbol_list(entry.get("symbols"))
        if imp_path:
            targets.append({"package": imp_path, "symbols": syms})
    return targets


def extract_go_targets(finding: dict) -> list[dict]:
    """Extract [{package, symbols}] targets from a Go SCA finding's metadata."""
    meta = finding.get("metadata") or {}
    pkg = str(meta.get("package_name") or meta.get("package") or "").strip()
    targets = _extract_import_targets(meta.get("affected_imports"), pkg)
    if targets or not pkg:
        return targets
    raw_syms = (
        meta.get("affected_symbols")
        or meta.get("affected_functions")
        or meta.get("symbols")
        or []
    )
    syms = _clean_symbol_list(raw_syms)
    return [{"package": pkg, "symbols": syms}] if syms else []


def _run_skylos_go_reachability(repo_path: Path, targets: list[dict]) -> list[dict] | None:
    try:
        engine_bin = resolve_go_engine_bin()
    except GoEngineError:
        return None
    argv = [
        engine_bin,
        "reachability",
        "--root",
        str(repo_path.resolve()),
        "--targets",
        json.dumps(targets, separators=(",", ":")),
    ]
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    results = payload.get("results")
    if not isinstance(results, list) or not all(isinstance(row, dict) for row in results):
        return None
    return results


def _format_call_sites(raw_sites: object) -> list[str]:
    if not isinstance(raw_sites, list):
        return []
    sites: list[str] = []
    for entry in raw_sites:
        if not isinstance(entry, dict) or not entry.get("file"):
            continue
        loc = f"{entry['file']}:{entry['line']}" if entry.get("line") else str(entry["file"])
        sites.append(loc)
    return sites[:_MAX_CALL_SITES]


def _apply_used_row(meta: dict, row: dict) -> None:
    meta["reachability_verdict"] = "reachable"
    meta["reachability_tier"] = "used"
    meta["reachability_reason"] = str(
        row.get("reason") or "Go VTA call graph proves vulnerable symbol is reachable"
    )
    sites = _format_call_sites(row.get("call_sites"))
    if sites:
        meta["reachability_call_sites"] = sites
    chain = row.get("call_chain")
    if isinstance(chain, list) and chain:
        meta["reachability_call_chain"] = [str(x) for x in chain]


def _apply_inconclusive(meta: dict, reason: str) -> None:
    meta["reachability_verdict"] = "inconclusive"
    meta["reachability_tier"] = "unknown"
    meta["reachability_reason"] = reason
    meta.pop("reachability_call_sites", None)
    meta.pop("reachability_call_chain", None)


def _apply_vta_result(finding: dict, results: list[dict]) -> bool:
    """Apply aggregated VTA symbol reachability results to a Go SCA finding."""
    if not results:
        return False
    meta = finding.setdefault("metadata", {})
    used_row = next((row for row in results if row.get("tier") == "used"), None)
    if used_row is not None:
        _apply_used_row(meta, used_row)
        return True
    for row in results:
        if row.get("tier") != "unreachable":
            _apply_inconclusive(
                meta,
                str(row.get("reason") or "Incomplete Go symbol reachability evidence"),
            )
            return True
    meta["reachability_verdict"] = "unreachable_static"
    meta["reachability_tier"] = "unreachable"
    meta["reachability_reason"] = str(
        results[0].get("reason")
        or "Go VTA call graph proves affected symbols are unreachable from production entrypoints"
    )
    meta.pop("reachability_call_sites", None)
    meta.pop("reachability_call_chain", None)
    return True


def enrich_go_vta_reachability(go_findings: list[dict], repo_path: Path) -> set[int]:
    """Run Go VTA symbol-level reachability for Go SCA findings that list affected symbols."""
    if not go_findings or not (repo_path / "go.mod").is_file():
        return set()

    batch_targets: list[dict] = []
    finding_spans: list[tuple[int, int, int]] = []
    for idx, finding in enumerate(go_findings):
        targets = extract_go_targets(finding)
        if not targets:
            continue
        start = len(batch_targets)
        batch_targets.extend(targets)
        finding_spans.append((idx, start, len(batch_targets)))

    if not batch_targets:
        return set()
    results = _run_skylos_go_reachability(repo_path, batch_targets)
    if results is None or len(results) != len(batch_targets):
        for idx, _, _ in finding_spans:
            _apply_inconclusive(
                go_findings[idx].setdefault("metadata", {}),
                "Go symbol reachability analysis did not complete",
            )
        return {idx for idx, _, _ in finding_spans}
    return {
        idx
        for idx, start, end in finding_spans
        if _apply_vta_result(go_findings[idx], results[start:end])
    }
