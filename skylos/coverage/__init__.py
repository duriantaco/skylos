"""Refactor-aware test coverage ingestion and New Code coverage gating."""

from skylos.coverage.evaluate import DEFAULT_MIN_NEW_LINES, evaluate_test_coverage
from skylos.coverage.models import FileCoverage, ParsedCoverage, RefactorExemptions
from skylos.coverage.parsers import parse_coverage_reports
from skylos.coverage.refactor import (
    REASON_FILE_RENAME,
    REASON_MOVED_BLOCK,
    REASON_SAME_LOGIC,
    REASON_SYMBOL_MOVED,
    detect_refactor_exemptions,
)

__all__ = [
    "DEFAULT_MIN_NEW_LINES",
    "REASON_FILE_RENAME",
    "REASON_MOVED_BLOCK",
    "REASON_SAME_LOGIC",
    "REASON_SYMBOL_MOVED",
    "FileCoverage",
    "ParsedCoverage",
    "RefactorExemptions",
    "detect_refactor_exemptions",
    "evaluate_test_coverage",
    "parse_coverage_reports",
]
