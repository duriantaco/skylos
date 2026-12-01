"""Bridge between Skylos SCA findings and ca9 / polyglot reachability analysis."""

from __future__ import annotations

import logging
import re
from pathlib import Path

try:
    from ca9.engine import analyze as ca9_analyze
    from ca9.models import Verdict, VersionRange, Vulnerability
except ImportError:
    ca9_analyze = None
    Verdict = None
    VersionRange = None
    Vulnerability = None

from skylos.rules.sca.polyglot_reachability import (
    MAX_CALL_SITES,
    TIER_IMPORTED,
    TIER_NOT_IMPORTED,
    TIER_UNKNOWN,
    TIER_UNREACHABLE,
    TIER_USED,
    enrich_polyglot_reachability,
)

logger = logging.getLogger(__name__)


def finding_to_vulnerability(finding: dict):
    """Convert a Skylos SCA finding dict to a ca9 Vulnerability.

    Malicious packages are never converted: their install scripts run whether
    or not the code is imported, so a reachability verdict must not attach.
    """
    if Vulnerability is None:
        return None
    meta = finding.get("metadata") or {}
    if meta.get("malicious") is True:
        return None
    vuln_id = meta.get("vuln_id")
    pkg_name = meta.get("package_name")
    pkg_version = meta.get("package_version")
    if not (vuln_id and pkg_name and pkg_version):
        return None

    affected_ranges = _parse_affected_range(meta.get("affected_range", ""))
    refs = tuple(meta.get("references") or ())

    return Vulnerability(
        id=vuln_id,
        package_name=pkg_name,
        package_version=pkg_version,
        severity=(finding.get("severity") or "MEDIUM").upper(),
        title=finding.get("message") or f"Known vulnerability ({vuln_id})",
        affected_ranges=affected_ranges,
        references=refs,
    )


def _parse_affected_range(range_str: str) -> tuple:
    """Parse '>=1.0, <1.5; >=2.0' into ca9 VersionRange objects."""
    if VersionRange is None or not range_str or range_str == "unknown":
        return ()

    ranges = []
    for segment in range_str.split(";"):
        segment = segment.strip()
        if not segment:
            continue

        introduced = ""
        fixed = ""
        for part in segment.split(","):
            part = part.strip()
            m = re.match(r">=\s*(.+)", part)
            if m:
                introduced = m.group(1).strip()
                continue
            m = re.match(r"<\s*(.+)", part)
            if m:
                fixed = m.group(1).strip()

        if introduced or fixed:
            ranges.append(VersionRange(introduced=introduced, fixed=fixed))

    return tuple(ranges)


def reachability_tier(result) -> str:
    """What the evidence shows about use, whichever file a fix commit touched.

    A call to a listed vulnerable API counts as use even when ca9's verdict is
    inconclusive: whether GitHub answered changes that verdict, not the call.
    Only a declared direct dependency with a complete dependency graph and no
    sign of indirect use can read as not imported; anything else stays unknown,
    because a package's dependents and command-line tools use it without an
    import in your code.
    """
    evidence = result.evidence
    if evidence is None:
        if result.verdict == Verdict.REACHABLE:
            return TIER_USED
        return TIER_UNKNOWN
    if evidence.version_in_range is False:
        return TIER_UNREACHABLE
    if result.verdict == Verdict.REACHABLE or evidence.api_usage_hits:
        return TIER_USED
    if result.verdict in (Verdict.UNREACHABLE_STATIC, Verdict.UNREACHABLE_DYNAMIC):
        return TIER_UNREACHABLE
    if evidence.package_imported:
        return TIER_IMPORTED
    if (
        evidence.declared_direct_dependency
        and evidence.dependency_graph_available
        and not evidence.indirect_use_signals
        and not evidence.unproven_import_mappings
        and not evidence.dependency_graph_unresolved
    ):
        return TIER_NOT_IMPORTED
    return TIER_UNKNOWN


def _call_sites(evidence, repo_path: Path) -> list[dict]:
    if evidence is None:
        return []
    sites = []
    for hit in evidence.api_usage_hits[:MAX_CALL_SITES]:
        path = Path(hit.file_path)
        try:
            path = path.resolve().relative_to(repo_path.resolve())
        except (OSError, ValueError):
            pass
        sites.append({"file": path.as_posix(), "line": hit.line})
    return sites


def _discover_coverage(root: Path) -> Path | None:
    """Auto-discover coverage.json in common locations."""
    candidates = [
        root / "coverage.json",
        root / ".coverage" / "coverage.json",
        root / "htmlcov" / "coverage.json",
    ]
    for p in candidates:
        if p.is_file():
            return p
    return None


def _enrich_pypi_with_ca9(pypi_findings: list[dict], repo_path: Path) -> None:
    if not pypi_findings or ca9_analyze is None or Verdict is None:
        return
    vulns = []
    vuln_id_to_indices: dict[str, list[int]] = {}
    for idx, finding in enumerate(pypi_findings):
        vuln = finding_to_vulnerability(finding)
        if vuln is not None:
            vulns.append(vuln)
            vuln_id_to_indices.setdefault(vuln.id, []).append(idx)
    if not vulns:
        return

    coverage_path = _discover_coverage(repo_path)
    report = ca9_analyze(vulns, repo_path, coverage_path)

    verdict_map = {
        Verdict.REACHABLE: "reachable",
        Verdict.UNREACHABLE_STATIC: "unreachable_static",
        Verdict.UNREACHABLE_DYNAMIC: "unreachable_dynamic",
        Verdict.INCONCLUSIVE: "inconclusive",
    }

    for vr in report.results:
        indices = vuln_id_to_indices.get(vr.vulnerability.id, [])
        for idx in indices:
            meta = pypi_findings[idx].setdefault("metadata", {})
            meta["reachability_verdict"] = verdict_map.get(vr.verdict, "inconclusive")
            meta["reachability_reason"] = vr.reason
            meta["reachability_tier"] = reachability_tier(vr)
            call_sites = _call_sites(vr.evidence, repo_path)
            if call_sites:
                meta["reachability_call_sites"] = call_sites
            if vr.imported_as:
                meta["reachability_imported_as"] = vr.imported_as
            if vr.executed_files:
                meta["reachability_executed_files"] = vr.executed_files


def enrich_with_reachability(findings: list[dict], repo_path: Path) -> list[dict]:
    """Enrich SCA findings with static reachability verdicts across ecosystems.

    PyPI findings use ``ca9``; npm, Go, and Rust (crates.io) findings use
    bounded static import and call-site reachability.
    """
    if not findings:
        return findings

    pypi_findings = [
        f for f in findings if (f.get("metadata") or {}).get("ecosystem", "") == "PyPI"
    ]
    _enrich_pypi_with_ca9(pypi_findings, repo_path)
    enrich_polyglot_reachability(findings, repo_path)
    return findings
