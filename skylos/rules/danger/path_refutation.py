"""Deterministic CFG path-condition, sanitizer, and param-selective refutation.

Fail-closed: unknown or mutated state always keeps the finding. Refutes only
with a concrete local or closed-world proof that the sink path is unsatisfiable
or every variable reaching the sink is proven constant/allowlisted/sanitized.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from skylos.rules.danger._tito_guards import (
    TAINT_CMD,
    TAINT_CODE,
    TAINT_PATH,
    TAINT_SQL,
    TAINT_SSRF,
    TAINT_SSTI,
    TAINT_XSS,
)

if TYPE_CHECKING:
    from skylos.rules.danger.tito_summaries import ProjectTITOIndex

_REFUTABLE_RULES = {
    "SKY-D211": TAINT_SQL,
    "SKY-D212": TAINT_CMD,
    "SKY-D215": TAINT_PATH,
    "SKY-D216": TAINT_SSRF,
    "SKY-D226": TAINT_XSS,
    "SKY-D228": TAINT_XSS,
    "SKY-D230": TAINT_SSRF,
    "SKY-D234": TAINT_CODE,
    "SKY-D281": TAINT_SQL,
    "SKY-D349": TAINT_SSTI,
    "SKY-D389": TAINT_CODE,
    "SKY-G211": TAINT_SQL,
    "SKY-G212": TAINT_CMD,
    "SKY-G215": TAINT_PATH,
    "SKY-G216": TAINT_SSRF,
    "SKY-G220": TAINT_SSRF,
    "SKY-G226": TAINT_XSS,
    "SKY-G228": TAINT_XSS,
    "SKY-G349": TAINT_SSTI,
}
# Set by a rule that reports a sink on its shape and proved the argument fixed.
FIXED_ARGUMENT = "_fixed_argument"
_POLY_SUFFIXES = frozenset(
    {".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", ".cjs", ".go", ".rs"}
)


def _refute_single_finding(
    finding: dict,
    *,
    tito_index: ProjectTITOIndex | None,
    project_root: Path | None,
) -> str | None:
    rid = str(finding.get("rule_id") or "")
    req_bit = _REFUTABLE_RULES.get(rid, 0)
    file_str = finding.get("file") or ""
    line = int(finding.get("line") or 0)
    col = finding.get("col")
    col = col if type(col) is int else None
    if not req_bit or not file_str or line <= 0:
        return None
    fpath = Path(file_str)
    if fpath.suffix in {".py", ".pyw"}:
        from skylos.rules.danger._path_refute_py import python_path_refutes

        is_cross = (finding.get("security_evidence") or {}).get(
            "evidence_kind"
        ) == "python_cross_file_sink"
        return python_path_refutes(
            fpath,
            line,
            rid,
            req_bit,
            tito_index,
            is_cross_file_sink=is_cross,
            finding_col=col,
            sink_locations=(finding.get("metadata") or {}).get(
                "python_cross_file_sink_locations"
            )
            or (),
        )
    if fpath.suffix in _POLY_SUFFIXES:
        from skylos.rules.danger._path_refute_polyglot import polyglot_path_refutes

        return polyglot_path_refutes(
            fpath,
            line,
            req_bit,
            col=col,
            rule_id=rid,
            project_root=project_root,
        )
    return None


def refute_infeasible_path_findings(
    findings: list[dict],
    *,
    tito_index: ProjectTITOIndex | None = None,
    project_root: Path | None = None,
    suppressed: list[dict] | None = None,
) -> list[dict]:
    """Deterministically drop findings whose CFG path is infeasible or sanitized."""
    if not findings:
        return findings

    kept: list[dict] = []
    for finding in findings:
        proven_by_rule = finding.pop(FIXED_ARGUMENT, False)
        reason = _refute_single_finding(
            finding,
            tito_index=tito_index,
            project_root=project_root,
        ) or ("fixed_argument" if proven_by_rule else None)
        if reason:
            if suppressed is not None:
                suppressed.append(
                    {**finding, "suppression_reason": f"path_refutation:{reason}"}
                )
            continue
        kept.append(finding)
    return kept
