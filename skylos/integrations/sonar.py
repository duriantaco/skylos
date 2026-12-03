from __future__ import annotations

import json
import shlex
from pathlib import Path
from typing import Any

from skylos.integrations._sonar_migration import (
    SONAR_COVERAGE_REPORT_KEYS,
    extract_sonar_triage_decisions,
    map_sonar_quality_gate,
)

EXCLUSION_KEYS = ("sonar.exclusions",)
SCOPED_EXCLUSION_KEYS = (
    ("coverage_exclusions", "sonar.coverage.exclusions"),
    ("test_exclusions", "sonar.test.exclusions"),
    ("cpd_exclusions", "sonar.cpd.exclusions"),
)


def parse_sonar_properties(path: str | Path) -> dict[str, str]:
    props_path = Path(path)
    lines = props_path.read_text(
        encoding="utf-8"
    ).splitlines()  # skylos: ignore[SKY-D215] user-selected Sonar properties file
    logical_lines: list[str] = []
    pending = ""

    for raw in lines:
        stripped = raw.strip()
        if not pending and (not stripped or stripped.startswith(("#", "!"))):
            continue

        continued = stripped.endswith("\\") and not stripped.endswith("\\\\")
        chunk = stripped[:-1].rstrip() if continued else stripped
        pending = f"{pending}{chunk}" if pending else chunk
        if continued:
            continue
        if pending:
            logical_lines.append(pending)
        pending = ""

    if pending:
        logical_lines.append(pending)

    properties: dict[str, str] = {}
    for line in logical_lines:
        parsed = _parse_property_line(line)
        if parsed is None:
            continue
        key, value = parsed
        if key:
            properties[key] = value
    return properties


def _parse_property_line(line: str) -> tuple[str, str] | None:
    escaped = False
    for idx, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char in {"=", ":"}:
            return _clean_key_value(line[:idx], line[idx + 1 :])

    parts = line.split(None, 1)
    if len(parts) == 2:
        return _clean_key_value(parts[0], parts[1])
    return None


def _clean_key_value(key: str, value: str) -> tuple[str, str]:
    return key.strip(), _unescape_property(value.strip())


def _unescape_property(value: str) -> str:
    return (
        value.replace("\\:", ":")
        .replace("\\=", "=")
        .replace("\\,", ",")
        .replace("\\ ", " ")
        .replace("\\\\", "\\")
    )


def split_sonar_list(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def _dedupe_list(items: list[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        result.append(item)
    return result


def _collect_coverage_reports(properties: dict[str, str]) -> list[str]:
    return _dedupe_list(
        [
            item
            for key in SONAR_COVERAGE_REPORT_KEYS
            for item in split_sonar_list(properties.get(key))
        ]
    )


def _build_recommended_command(
    sources_arg: str,
    coverage_reports: list[str],
    cli_gate: dict[str, Any],
) -> str:
    parts = [f"skylos {sources_arg} --danger --quality --ai-defects"]
    for report in coverage_reports:
        parts.append(f"--coverage-report {shlex.quote(report)}")
    if "max_duplication" in cli_gate or "max_new_duplication" in cli_gate:
        parts.append("--duplication")
    parts.append("--upload")
    return " ".join(parts)


def _build_manual_review_notes(
    *,
    scoped_exclusions: dict[str, list[str]],
    test_paths: list[str],
    gate_mapping: dict[str, Any] | None,
    triage_summary: dict[str, Any] | None,
) -> list[str]:
    notes = [
        "Review Sonar quality profiles manually; Skylos does not import Sonar rule activation yet.",
    ]
    if gate_mapping is None:
        notes.append(
            "Pass --quality-gate sonar-gate.json (from Sonar /api/qualitygates/show) to import coverage, duplication, and issue thresholds into [tool.skylos.gate], then run skylos cicd init to gate pull requests."
        )
    elif gate_mapping["unmapped_conditions"]:
        names = ", ".join(
            str(item["metric"]) for item in gate_mapping["unmapped_conditions"][:8]
        )
        notes.append(
            f"Unmapped Sonar quality gate metrics need manual review: {names}."
        )
    non_empty_scoped = [
        prop_key
        for field, prop_key in SCOPED_EXCLUSION_KEYS
        if scoped_exclusions[field]
    ]
    if non_empty_scoped:
        notes.append(
            f"Scoped exclusions ({', '.join(non_empty_scoped)}) were kept out of global exclude so security and secrets checks stay active on those paths."
        )
    if test_paths:
        notes.append(
            "Sonar test paths are preserved in the report for review, not scanned as a separate Skylos family."
        )
    if triage_summary and triage_summary["total_reviewed_decisions"] > 0:
        notes.append(
            f"Exported {triage_summary['total_reviewed_decisions']} reviewed Sonar triage decision(s) for human confirmation; Skylos never auto-suppresses findings without review."
        )
    return notes


def _build_skylos_config(
    exclusions: list[str],
    scoped_exclusions: dict[str, list[str]],
    coverage_reports: list[str],
    cli_gate: dict[str, Any],
) -> dict[str, Any]:
    config: dict[str, Any] = {"exclude": exclusions}
    test_coverage_cfg: dict[str, Any] = {}
    if coverage_reports:
        test_coverage_cfg["reports"] = coverage_reports
    if scoped_exclusions["coverage_exclusions"]:
        test_coverage_cfg["exclude"] = scoped_exclusions["coverage_exclusions"]
    if test_coverage_cfg:
        config["test_coverage"] = test_coverage_cfg
    if scoped_exclusions["cpd_exclusions"]:
        config["duplication"] = {"exclude": scoped_exclusions["cpd_exclusions"]}
    if cli_gate:
        config["gate"] = dict(cli_gate)
    return config


def _collect_exclusions(
    properties: dict[str, str],
) -> tuple[list[str], dict[str, list[str]]]:
    exclusions = _dedupe_list(
        [
            item
            for key in EXCLUSION_KEYS
            for item in split_sonar_list(properties.get(key))
        ]
    )
    scoped = {
        field: _dedupe_list(split_sonar_list(properties.get(prop_key)))
        for field, prop_key in SCOPED_EXCLUSION_KEYS
    }
    return exclusions, scoped


def _build_cloud_policy(
    exclusions: list[str], gate_mapping: dict[str, Any] | None
) -> dict[str, Any]:
    return {
        "exclude_paths": exclusions,
        "gate": (
            dict(gate_mapping["cloud_gate"])
            if gate_mapping is not None
            else {"enabled": True, "mode": "zero-new"}
        ),
    }


def build_sonar_migration_plan(
    properties: dict[str, str],
    *,
    quality_gate: dict[str, Any] | None = None,
    issues: dict[str, Any] | None = None,
) -> dict[str, Any]:
    source_paths = split_sonar_list(properties.get("sonar.sources")) or ["."]
    test_paths = split_sonar_list(properties.get("sonar.tests"))
    exclusions, scoped_exclusions = _collect_exclusions(properties)
    coverage_reports = _collect_coverage_reports(properties)
    gate_mapping = (
        map_sonar_quality_gate(quality_gate) if quality_gate is not None else None
    )
    triage_summary = (
        extract_sonar_triage_decisions(issues) if issues is not None else None
    )
    cli_gate = gate_mapping["cli_gate"] if gate_mapping else {}
    sources_arg = shlex.join(source_paths)
    suite_target = source_paths[0] if len(source_paths) == 1 else "."
    plan: dict[str, Any] = {
        "schema_version": 1,
        "sonar": {
            "project_key": properties.get("sonar.projectKey"),
            "project_name": properties.get("sonar.projectName"),
            "sources": source_paths,
            "tests": test_paths,
            "exclusions": exclusions,
            "coverage_reports": coverage_reports,
            **scoped_exclusions,
        },
        "skylos": {
            "recommended_command": _build_recommended_command(
                sources_arg, coverage_reports, cli_gate
            ),
            "suite_command": f"skylos suite {shlex.quote(suite_target)} --upload",
            "config": _build_skylos_config(
                exclusions, scoped_exclusions, coverage_reports, cli_gate
            ),
            "cloud_policy": _build_cloud_policy(exclusions, gate_mapping),
        },
        "manual_review": _build_manual_review_notes(
            scoped_exclusions=scoped_exclusions,
            test_paths=test_paths,
            gate_mapping=gate_mapping,
            triage_summary=triage_summary,
        ),
    }
    if gate_mapping is not None:
        plan["quality_gate"] = {
            "name": gate_mapping["name"],
            "mapped_conditions": gate_mapping["mapped_conditions"],
            "unmapped_conditions": gate_mapping["unmapped_conditions"],
        }
    if triage_summary is not None:
        plan["triage_decisions"] = triage_summary
    return plan


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, list):
        items = ", ".join(_toml_value(item) for item in value)
        return f"[{items}]"
    return json.dumps(str(value), ensure_ascii=False).replace("\x7f", "\\u007f")


def _format_toml_section(
    section: str, values: dict[str, Any]
) -> tuple[list[str], dict[str, Any]]:
    section_lines = ["", f"[{section}]"]
    section_expected: dict[str, Any] = {}
    for key, raw in values.items():
        if not isinstance(key, str) or not key.isidentifier():
            continue
        if isinstance(raw, list):
            clean = [str(item) for item in raw]
            section_expected[key] = clean
            section_lines.append(f"{key} = {_toml_value(clean)}")
        elif isinstance(raw, (bool, int, float)):
            section_expected[key] = raw
            section_lines.append(f"{key} = {_toml_value(raw)}")
    return section_lines, section_expected


def skylos_toml_text(config: dict[str, Any]) -> str:
    """The mapped settings as TOML keys for skylos.toml or [tool.skylos]."""
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib

    expected: dict[str, Any] = {
        "exclude": [str(item) for item in config.get("exclude", [])]
    }
    lines = [f"exclude = {_toml_value(expected['exclude'])}"]

    for section in ("test_coverage", "duplication", "gate"):
        values = config.get(section)
        if not isinstance(values, dict) or not values:
            continue
        section_lines, section_expected = _format_toml_section(section, values)
        if section_expected:
            lines.extend(section_lines)
            expected[section] = section_expected

    text = "\n".join(lines) + "\n"
    if tomllib.loads(text) != expected:
        raise ValueError("Could not write the Sonar migration settings as TOML")
    return text


def existing_skylos_config(folder: str | Path) -> Path | None:
    """The nearest Skylos config file in ``folder`` or above it.

    A new skylos.toml there would hide a pyproject.toml in the same folder
    and replace the exclude list of the files above it.
    """
    from skylos.config import CONFIG_FILE_NAMES, describe_config_sources

    for source in describe_config_sources(Path(folder).resolve()):
        if source["kind"] in CONFIG_FILE_NAMES:
            return Path(source["path"])
    return None


def write_skylos_toml_config(path: str | Path, config: dict[str, Any]) -> Path:
    output_path = Path(path)
    text = skylos_toml_text(config)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(  # skylos: ignore[SKY-D215] user-selected migration output path
        output_path, "x", encoding="utf-8"
    ) as handle:
        handle.write(text)
    return output_path


def format_migration_plan_json(plan: dict[str, Any]) -> str:
    return json.dumps(plan, indent=2)
