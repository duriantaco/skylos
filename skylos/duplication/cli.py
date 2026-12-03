"""CLI options, config resolution, and rendering for multi-language duplication."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from skylos.constants import parse_exclude_folders
from skylos.duplication.discovery import DiscoveryOptions
from skylos.duplication.evaluate import (
    DEFAULT_MIN_LINES,
    DEFAULT_MIN_NEW_LINES,
    DEFAULT_MIN_TOKENS,
    DuplicationOptions,
    evaluate_duplication,
)

_DUPLICATION_KEY = "duplication"
_MAX_DUP_KEY = "max_duplication"
_MAX_NEW_DUP_KEY = "max_new_duplication"


def _percentage(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("duplication threshold must be a number") from exc
    if not (0.0 <= parsed <= 100.0):
        raise argparse.ArgumentTypeError("duplication threshold must be between 0 and 100")
    return parsed


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("value must be an integer") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("value must be 1 or greater")
    return parsed


def add_duplication_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--duplication",
        action="store_true",
        help="Run multi-language copy-paste duplication (CPD) analysis",
    )
    parser.add_argument(
        "--max-new-duplication",
        type=_percentage,
        default=None,
        metavar="PERCENT",
        help="Maximum allowed duplicated line percentage on new/changed code (0-100)",
    )
    parser.add_argument(
        "--max-duplication",
        type=_percentage,
        default=None,
        metavar="PERCENT",
        help="Maximum allowed overall duplicated line percentage (0-100)",
    )
    parser.add_argument(
        "--duplication-min-lines",
        type=_positive_int,
        default=None,
        metavar="N",
        help=f"Minimum meaningful lines per duplicated block (default: {DEFAULT_MIN_LINES})",
    )
    parser.add_argument(
        "--duplication-min-tokens",
        type=_positive_int,
        default=None,
        metavar="N",
        help=f"Minimum tokens per duplicated block (default: {DEFAULT_MIN_TOKENS})",
    )
    parser.add_argument(
        "--no-refactor-aware-duplication",
        action="store_true",
        help="Count moved files, moved functions, and same-logic refactors as new code for duplication",
    )


def validate_duplication_args(parser: argparse.ArgumentParser, args) -> None:
    has_diff = any(getattr(args, name, None) for name in ("diff", "diff_base", "code_health_base"))
    if getattr(args, _MAX_NEW_DUP_KEY, None) is not None and not has_diff:
        parser.error("--max-new-duplication requires --diff, --diff-base, or --code-health-base")
    if getattr(args, "stdin", False) and (
        getattr(args, _DUPLICATION_KEY, False)
        or getattr(args, _MAX_DUP_KEY, None) is not None
        or getattr(args, _MAX_NEW_DUP_KEY, None) is not None
    ):
        parser.error("--duplication options cannot be used with --stdin")


def _config_sections(
    config: dict[str, Any] | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    cfg = config if isinstance(config, dict) else {}
    dup = cfg.get(_DUPLICATION_KEY)
    gate = cfg.get("gate")
    return (dup if isinstance(dup, dict) else {}), (gate if isinstance(gate, dict) else {})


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


def _should_run_duplication(
    args,
    *,
    dup_cfg: dict[str, Any],
    gate_cfg: dict[str, Any],
    diff_base: str | None,
) -> bool:
    if getattr(args, _DUPLICATION_KEY, False) or bool(dup_cfg.get("enabled", False)):
        return True
    if getattr(args, _MAX_DUP_KEY, None) is not None:
        return True
    if getattr(args, _MAX_NEW_DUP_KEY, None) is not None:
        return True
    if getattr(args, "gate", False) or getattr(args, "strict", False):
        return bool(
            _MAX_DUP_KEY in gate_cfg
            or (diff_base and _MAX_NEW_DUP_KEY in gate_cfg)
        )
    return False


def _string_items(raw: Any) -> list[str]:
    if not isinstance(raw, (list, tuple)):
        return []
    return [item for item in raw if isinstance(item, str)]


def _int_setting(cli_val: int | None, dup_cfg: dict[str, Any], key: str, default: int, minimum: int) -> int:
    if cli_val is not None:
        return cli_val
    raw = dup_cfg.get(key, default)
    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= minimum:
        return raw
    return default


def _discovery_options(args, config: dict[str, Any]) -> DiscoveryOptions:
    include_folders = _string_items(getattr(args, "include_folders", None))
    exclude_folders = parse_exclude_folders(
        user_exclude_folders=getattr(args, "exclude_folders", None),
        config_exclude_folders=_string_items(config.get("exclude")),
        use_defaults=not getattr(args, "no_default_excludes", False),
        include_folders=include_folders,
    )
    return DiscoveryOptions(tuple(sorted(exclude_folders)), tuple(include_folders))


def _build_options(args, dup_cfg: dict[str, Any], config: dict[str, Any]) -> DuplicationOptions:
    return DuplicationOptions(
        include_tests=bool(dup_cfg.get("include_tests", False)),
        min_lines=_int_setting(
            getattr(args, "duplication_min_lines", None),
            dup_cfg,
            "min_lines",
            DEFAULT_MIN_LINES,
            1,
        ),
        min_tokens=_int_setting(
            getattr(args, "duplication_min_tokens", None),
            dup_cfg,
            "min_tokens",
            DEFAULT_MIN_TOKENS,
            1,
        ),
        min_new_lines=_int_setting(
            getattr(args, "min_new_lines", None),
            dup_cfg,
            "min_new_lines",
            DEFAULT_MIN_NEW_LINES,
            0,
        ),
        ignore_identifiers=bool(dup_cfg.get("ignore_identifiers", False)),
        ignore_literals=bool(dup_cfg.get("ignore_literals", False)),
        refactor_aware=not getattr(args, "no_refactor_aware_duplication", False)
        and bool(dup_cfg.get("refactor_aware", True)),
        discovery=_discovery_options(args, config),
    )


def attach_duplication(
    payload: dict[str, Any],
    args,
    *,
    config: dict[str, Any] | None,
    project_root: str | Path,
    diff_base: str | None = None,
    changed_ranges: list[dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Attach multi-language duplication evaluation when requested or gated."""
    dup_cfg, gate_cfg = _config_sections(config)
    if not _should_run_duplication(
        args, dup_cfg=dup_cfg, gate_cfg=gate_cfg, diff_base=diff_base
    ):
        return None

    cfg = config if isinstance(config, dict) else {}
    report = evaluate_duplication(
        project_root,
        scan_paths=tuple(Path(path).resolve() for path in getattr(args, "path", ())),
        diff_base=diff_base,
        changed_ranges=changed_ranges,
        exclude=_string_items(dup_cfg.get("exclude")),
        max_duplication=_resolve_threshold(args, gate_cfg, _MAX_DUP_KEY),
        max_new_duplication=(
            _resolve_threshold(args, gate_cfg, _MAX_NEW_DUP_KEY)
            if diff_base
            else None
        ),
        options=_build_options(args, dup_cfg, cfg),
    )
    payload[_DUPLICATION_KEY] = report
    return report


def _render_blocks(blocks: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []
    for block in blocks[:5]:
        out.append(
            f"  Duplicate ({block['lines']} lines): "
            f"{block['file_a']}:{block['start_a']}-{block['end_a']} <-> "
            f"{block['file_b']}:{block['start_b']}-{block['end_b']}"
        )
    return out


def _render_new_code(new_code: dict[str, Any]) -> list[str]:
    out: list[str] = []
    exempt = int(new_code.get("exempted_refactor_lines") or 0)
    if new_code.get("percent") is not None:
        detail = (
            f"  New code: {new_code['percent']:.1f}% "
            f"({new_code['duplicated_lines']}/{new_code['total_lines']} lines)"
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
    out.extend(_render_blocks(new_code.get("blocks") or ()))
    return out


def render_duplication(report: dict[str, Any]) -> str:
    """Format a plain-text summary of code duplication results."""
    status = str(report.get("status") or "incomplete").upper()
    lines = [f"Code duplication: {status}"]
    if report.get("errors"):
        lines.extend(f"  Error: {err}" for err in report["errors"])
        return "\n".join(lines)

    overall = report.get("overall") or {}
    if overall.get("percent") is not None:
        lines.append(
            f"  Overall: {overall['percent']:.1f}% "
            f"({overall['duplicated_lines']}/{overall['total_lines']} lines, "
            f"{report.get('total_blocks', 0)} block(s))"
        )
    new_code = report.get("new_code")
    if isinstance(new_code, dict):
        lines.extend(_render_new_code(new_code))
    else:
        lines.extend(_render_blocks(report.get("blocks") or ()))
    lines.extend(f"  Gate: {reason}" for reason in (report.get("gate_reasons") or ()))
    return "\n".join(lines)
