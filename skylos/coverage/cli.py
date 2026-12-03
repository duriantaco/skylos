"""CLI options, config resolution, and rendering for test coverage ingestion."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from skylos.coverage.evaluate import DEFAULT_MIN_NEW_LINES, evaluate_test_coverage

_MIN_COVERAGE_KEY = "min_coverage"
_MIN_NEW_COVERAGE_KEY = "min_new_coverage"


def _percentage(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("coverage threshold must be a number") from exc
    if not (0.0 <= parsed <= 100.0):
        raise argparse.ArgumentTypeError("coverage threshold must be between 0 and 100")
    return parsed


def _non_negative_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("min-new-lines must be an integer") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("min-new-lines must be 0 or greater")
    return parsed


def add_coverage_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--coverage-report",
        action="append",
        default=None,
        metavar="PATH",
        help=(
            "Ingest a test coverage report (LCOV, Cobertura XML, JaCoCo XML, "
            "Go coverprofile, or OpenCover XML). Repeatable."
        ),
    )
    parser.add_argument(
        "--min-new-coverage",
        type=_percentage,
        default=None,
        metavar="PERCENT",
        help="Minimum test coverage percentage required on new/changed lines (0-100)",
    )
    parser.add_argument(
        "--min-coverage",
        type=_percentage,
        default=None,
        metavar="PERCENT",
        help="Minimum overall test coverage percentage required (0-100)",
    )
    parser.add_argument(
        "--min-new-lines",
        type=_non_negative_int,
        default=None,
        metavar="N",
        help=(
            "Minimum new executable lines before --min-new-coverage applies "
            f"(default: {DEFAULT_MIN_NEW_LINES})"
        ),
    )
    parser.add_argument(
        "--no-refactor-aware-coverage",
        action="store_true",
        help="Count moved files, moved functions, and same-logic refactors as new code for coverage",
    )


def validate_coverage_args(parser: argparse.ArgumentParser, args) -> None:
    has_diff = any(getattr(args, name, None) for name in ("diff", "diff_base", "code_health_base"))
    if getattr(args, _MIN_NEW_COVERAGE_KEY, None) is not None and not has_diff:
        parser.error("--min-new-coverage requires --diff, --diff-base, or --code-health-base")
    if getattr(args, "coverage_report", None) and getattr(args, "stdin", False):
        parser.error("--coverage-report cannot be used with --stdin")


def _resolve_threshold(args, gate_cfg: dict[str, Any], key: str) -> float | None:
    cli_val = getattr(args, key, None)
    if cli_val is not None:
        return cli_val
    if key not in gate_cfg:
        return None
    value = gate_cfg[key]
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not 0 <= value <= 100
    ):
        from skylos.config import ConfigError

        raise ConfigError(f"gate.{key} must be a number between 0 and 100")
    return float(value)


def _resolve_min_new_lines(args, cov_cfg: dict[str, Any]) -> int:
    cli_val = getattr(args, "min_new_lines", None)
    if cli_val is not None:
        return cli_val
    cfg_val = cov_cfg.get("min_new_lines", DEFAULT_MIN_NEW_LINES)
    if isinstance(cfg_val, int) and not isinstance(cfg_val, bool) and cfg_val >= 0:
        return cfg_val
    return DEFAULT_MIN_NEW_LINES


def _should_run_coverage(
    args,
    *,
    cli_reports: list[str],
    cfg_reports: list[str],
    gate_cfg: dict[str, Any],
    diff_base: str | None,
    project_root: Path,
) -> bool:
    if cli_reports:
        return True
    if getattr(args, _MIN_COVERAGE_KEY, None) is not None:
        return True
    if getattr(args, _MIN_NEW_COVERAGE_KEY, None) is not None:
        return True
    if getattr(args, "gate", False) or getattr(args, "strict", False):
        return bool(
            cfg_reports
            or _MIN_COVERAGE_KEY in gate_cfg
            or (diff_base and _MIN_NEW_COVERAGE_KEY in gate_cfg)
        )
    return any((project_root / p).exists() for p in cfg_reports)


def _config_sections(
    config: dict[str, Any] | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    cfg = config if isinstance(config, dict) else {}
    cov = cfg.get("test_coverage")
    gate = cfg.get("gate")
    return (cov if isinstance(cov, dict) else {}), (
        gate if isinstance(gate, dict) else {}
    )


def _string_items(raw: Any, *, strip_nonempty: bool = False) -> list[str]:
    if not isinstance(raw, (list, tuple)):
        return []
    if strip_nonempty:
        return [item for item in raw if isinstance(item, str) and item.strip()]
    return [item for item in raw if isinstance(item, str)]


def attach_test_coverage(
    payload: dict[str, Any],
    args,
    *,
    config: dict[str, Any] | None,
    project_root: str | Path,
    diff_base: str | None = None,
    changed_ranges: list[dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Attach test coverage evaluation to scan results when requested or gated."""
    cov_cfg, gate_cfg = _config_sections(config)
    cli_reports = list(getattr(args, "coverage_report", None) or ())
    cfg_reports = _string_items(cov_cfg.get("reports"), strip_nonempty=True)
    root = Path(project_root).resolve()

    if not _should_run_coverage(
        args,
        cli_reports=cli_reports,
        cfg_reports=cfg_reports,
        gate_cfg=gate_cfg,
        diff_base=diff_base,
        project_root=root,
    ):
        return None

    refactor_aware = not getattr(args, "no_refactor_aware_coverage", False) and bool(
        cov_cfg.get("refactor_aware", True)
    )
    report = evaluate_test_coverage(
        cli_reports or cfg_reports,
        root,
        scan_paths=tuple(Path(path).resolve() for path in getattr(args, "path", ())),
        diff_base=diff_base,
        changed_ranges=changed_ranges,
        exclude=_string_items(cov_cfg.get("exclude")),
        min_coverage=_resolve_threshold(args, gate_cfg, _MIN_COVERAGE_KEY),
        min_new_coverage=(
            _resolve_threshold(args, gate_cfg, _MIN_NEW_COVERAGE_KEY)
            if diff_base
            else None
        ),
        min_new_lines=_resolve_min_new_lines(args, cov_cfg),
        refactor_aware=refactor_aware,
    )
    payload["test_coverage"] = report
    return report


def _render_uncovered_files(coverage: dict[str, Any], label: str) -> list[str]:
    out: list[str] = []
    for item in (coverage.get("uncovered_files") or ())[:5]:
        uncov = (item.get("uncovered_lines") or ())[:10]
        sample = ", ".join(str(n) for n in uncov)
        more = item.get("uncovered_count", 0) - len(uncov)
        suffix = f" (+{more} more)" if more > 0 else ""
        out.append(f"  {label}: {item['file']}: {sample}{suffix}")
    return out


def _render_new_code_lines(new_code: dict[str, Any]) -> list[str]:
    out: list[str] = []
    exempt = int(new_code.get("exempted_refactor_lines") or 0)
    if new_code.get("percent") is not None:
        detail = (
            f"  New code: {new_code['percent']:.1f}% "
            f"({new_code['covered']}/{new_code['total']} lines)"
        )
        if exempt > 0 and new_code.get("raw_percent") is not None:
            detail += (
                f" — {exempt} moved/refactor lines exempted "
                f"(raw would be {new_code['raw_percent']:.1f}%)"
            )
        if new_code.get("below_min_new_lines"):
            detail += f" [below {new_code['min_new_lines']}-line gate floor]"
        out.append(detail)
    elif exempt > 0:
        out.append(
            f"  New code: 0 new logic lines ({exempt} moved/refactor lines exempted)"
        )
    out.extend(_render_uncovered_files(new_code, "Uncovered new lines"))
    return out


def _render_overall_lines(overall: dict[str, Any], *, show_uncovered: bool) -> list[str]:
    lines = []
    if overall.get("percent") is not None:
        lines.append(
            f"  Overall: {overall['percent']:.1f}% "
            f"({overall['covered']}/{overall['total']} lines)"
        )
    if show_uncovered:
        lines.extend(_render_uncovered_files(overall, "Uncovered lines"))
    return lines


def render_test_coverage(report: dict[str, Any]) -> str:
    """Format a plain-text summary of test coverage results."""
    status = str(report.get("status") or "incomplete").upper()
    lines = [f"Test coverage: {status}"]
    if report.get("errors"):
        lines.extend(f"  Error: {err}" for err in report["errors"])
        return "\n".join(lines)

    lines.extend(
        _render_overall_lines(
            report.get("overall") or {},
            show_uncovered="overall" in (report.get("gate_failures") or {}),
        )
    )
    new_code = report.get("new_code")
    if isinstance(new_code, dict):
        lines.extend(_render_new_code_lines(new_code))
    lines.extend(f"  Gate: {reason}" for reason in (report.get("gate_reasons") or ()))
    return "\n".join(lines)
