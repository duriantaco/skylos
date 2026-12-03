import json
from pathlib import Path

from rich.console import Console

from skylos.commands.sonar_cmd import run_sonar_command
from skylos.config import dependency_baseline_policy_locked, load_config
from skylos.integrations.sonar import (
    build_sonar_migration_plan,
    parse_sonar_properties,
    skylos_toml_text,
    split_sonar_list,
)

try:
    import tomllib
except ImportError:
    import tomli as tomllib


def test_parse_sonar_properties_handles_comments_and_lists(tmp_path: Path):
    props = tmp_path / "sonar-project.properties"
    props.write_text(
        "# comment\n"
        "sonar.projectKey = acme-api\n"
        "sonar.sources=src,apps/api\n"
        "sonar.exclusions=**/generated/**, dist/**\n",
        encoding="utf-8",
    )

    parsed = parse_sonar_properties(props)

    assert parsed["sonar.projectKey"] == "acme-api"
    assert parsed["sonar.sources"] == "src,apps/api"
    assert split_sonar_list(parsed["sonar.exclusions"]) == [
        "**/generated/**",
        "dist/**",
    ]


def test_build_sonar_migration_plan_maps_sources_and_exclusions():
    plan = build_sonar_migration_plan(
        {
            "sonar.projectKey": "acme-api",
            "sonar.projectName": "Acme API",
            "sonar.sources": "apps/api",
            "sonar.tests": "apps/api/tests",
            "sonar.exclusions": "**/generated/**",
            "sonar.coverage.exclusions": "**/migrations/**",
        }
    )

    assert plan["sonar"]["project_key"] == "acme-api"
    assert (
        plan["skylos"]["recommended_command"]
        == "skylos apps/api --danger --quality --ai-defects --upload"
    )
    assert plan["skylos"]["suite_command"] == "skylos suite apps/api --upload"
    assert plan["skylos"]["config"]["exclude"] == ["**/generated/**"]
    assert plan["skylos"]["config"]["test_coverage"] == {
        "exclude": ["**/migrations/**"]
    }
    assert plan["sonar"]["exclusions"] == ["**/generated/**"]
    assert plan["sonar"]["coverage_exclusions"] == ["**/migrations/**"]
    assert any(
        "sonar.coverage.exclusions" in note for note in plan["manual_review"]
    )


def test_build_sonar_migration_plan_preserves_multiple_sources_and_scoped_exclusions():
    plan = build_sonar_migration_plan(
        {
            "sonar.sources": "src,apps/api",
            "sonar.exclusions": "**/generated/**",
            "sonar.coverage.exclusions": "**/migrations/**",
            "sonar.cpd.exclusions": "**/proto/**",
            "sonar.test.exclusions": "**/fixtures/**",
        }
    )

    assert (
        plan["skylos"]["recommended_command"]
        == "skylos src apps/api --danger --quality --ai-defects --upload"
    )
    assert plan["skylos"]["suite_command"] == "skylos suite . --upload"
    assert plan["skylos"]["config"]["exclude"] == ["**/generated/**"]
    assert plan["sonar"]["coverage_exclusions"] == ["**/migrations/**"]
    assert plan["sonar"]["cpd_exclusions"] == ["**/proto/**"]
    assert plan["sonar"]["test_exclusions"] == ["**/fixtures/**"]


PROPERTIES = (
    "sonar.projectKey=acme\n"
    "sonar.sources=src\n"
    "sonar.exclusions=**/generated/**\n"
    "sonar.coverage.exclusions=**/migrations/**\n"
)
LOCAL_POLICY = (
    "[tool.skylos]\n"
    'exclude = ["legacy"]\n\n'
    "[tool.skylos.gate]\n"
    "max_high = 0\n"
    "max_quality = 2\n"
)


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".git").mkdir()
    (root / "sonar-project.properties").write_text(PROPERTIES, encoding="utf-8")
    return root


def _run(root: Path, *args: str, capsys) -> tuple[int, str]:
    code = run_sonar_command(
        ["import", str(root / "sonar-project.properties"), *args],
        console_factory=lambda: Console(width=100),
    )
    return code, capsys.readouterr().out


def test_write_config_never_replaces_local_gate_or_excludes(tmp_path, capsys):
    root = _repo(tmp_path)
    (root / "pyproject.toml").write_text(LOCAL_POLICY, encoding="utf-8")
    before = load_config(root)

    code, out = _run(root, "--write-config", capsys=capsys)
    after = load_config(root)

    assert code == 1
    assert not (root / ".skylos").exists()
    assert not (root / "skylos.toml").exists()
    assert after["gate"] == before["gate"] == {"max_high": 0, "max_quality": 2}
    assert after["exclude"] == ["legacy"]
    assert dependency_baseline_policy_locked(after) is False
    assert "Not written: Skylos settings already apply here" in out
    assert 'exclude = ["**/generated/**"]' in out


def test_parent_settings_also_block_a_nearer_file(tmp_path, capsys):
    root = _repo(tmp_path)
    (root / "skylos.toml").write_text('exclude = ["legacy"]\n', encoding="utf-8")
    nested = root / "services" / "api"
    nested.mkdir(parents=True)
    (nested / "sonar-project.properties").write_text(PROPERTIES, encoding="utf-8")

    code, _ = _run(nested, "--write-config", capsys=capsys)

    assert code == 1
    assert not (nested / "skylos.toml").exists()
    assert load_config(nested)["exclude"] == ["legacy"]


def test_write_config_creates_a_local_skylos_toml_when_none_applies(tmp_path, capsys):
    root = _repo(tmp_path)

    code, out = _run(root, "--write-config", capsys=capsys)
    config = load_config(root)

    assert code == 0
    assert (root / "skylos.toml").read_text(encoding="utf-8") == (
        'exclude = ["**/generated/**"]\n\n'
        "[test_coverage]\n"
        'exclude = ["**/migrations/**"]\n'
    )
    assert not (root / ".skylos").exists()
    assert config["exclude"] == ["**/generated/**"]
    assert config["test_coverage"]["exclude"] == ["**/migrations/**"]
    assert dependency_baseline_policy_locked(config) is False
    report = json.loads(out[: out.rindex("}") + 1])
    assert report["skylos"]["config"] == {
        "exclude": ["**/generated/**"],
        "test_coverage": {"exclude": ["**/migrations/**"]},
    }
    assert any("--quality-gate" in note for note in report["manual_review"])


def test_config_output_must_be_a_new_toml_file(tmp_path, capsys):
    root = _repo(tmp_path)
    existing = root / "custom.toml"
    existing.write_text("keep = true\n", encoding="utf-8")

    yaml_code, _ = _run(
        root,
        "--write-config",
        "--config-output",
        str(root / ".skylos/config.yaml"),
        capsys=capsys,
    )
    exists_code, _ = _run(
        root, "--write-config", "--config-output", str(existing), capsys=capsys
    )
    new_code, _ = _run(
        root,
        "--write-config",
        "--config-output",
        str(root / "sonar.toml"),
        capsys=capsys,
    )

    assert yaml_code == 2
    assert not (root / ".skylos").exists()
    assert exists_code == 1
    assert existing.read_text(encoding="utf-8") == "keep = true\n"
    assert new_code == 0
    assert (root / "sonar.toml").exists()


def test_toml_text_round_trips_awkward_patterns():
    patterns = ['a "quoted"\\dir/**', "tab\there", "del\x7fchar", "emoji-\U0001f600/**"]

    text = skylos_toml_text({"exclude": patterns})

    assert tomllib.loads(text) == {"exclude": patterns}


def test_sonar_import_maps_quality_gate_coverage_reports_and_triage(tmp_path, capsys):
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".git").mkdir()
    (root / "sonar-project.properties").write_text(
        "sonar.projectKey=acme-core\n"
        "sonar.projectName=Acme Core\n"
        "sonar.sources=src\n"
        "sonar.exclusions=**/generated/**\n"
        "sonar.coverage.exclusions=**/migrations/**\n"
        "sonar.cpd.exclusions=**/proto/**\n"
        "sonar.python.coverage.reportPaths=coverage.xml\n"
        "sonar.javascript.lcov.reportPaths=web/lcov.info\n",
        encoding="utf-8",
    )
    gate_file = root / "sonar-gate.json"
    gate_file.write_text(
        json.dumps(
            {
                "name": "Acme Strict",
                "conditions": [
                    {"metric": "new_coverage", "op": "LT", "error": "85"},
                    {"metric": "coverage", "op": "LT", "error": "70.5"},
                    {"metric": "new_duplicated_lines_density", "op": "GT", "error": "3"},
                    {"metric": "duplicated_lines_density", "op": "GT", "error": "5"},
                    {"metric": "new_vulnerabilities", "op": "GT", "error": "0"},
                    {"metric": "new_blocker_violations", "op": "GT", "error": "0"},
                    {"metric": "new_maintainability_rating", "op": "GT", "error": "1"},
                ],
            }
        ),
        encoding="utf-8",
    )
    issues_file = root / "sonar-issues.json"
    issues_file.write_text(
        json.dumps(
            {
                "issues": [
                    {
                        "key": "AX1",
                        "rule": "python:S1234",
                        "component": "acme-core:src/auth.py",
                        "line": 42,
                        "status": "RESOLVED",
                        "resolution": "FALSE-POSITIVE",
                        "message": "Checked safe input",
                        "comments": [{"markdown": "Validated upstream"}],
                        "updateDate": "2026-10-01T12:00:00+0000",
                    },
                    {
                        "key": "AX2",
                        "rule": "python:S5678",
                        "component": "acme-core:src/legacy.py",
                        "textRange": {"startLine": 19},
                        "issueStatus": "ACCEPTED",
                        "message": "Legacy code scheduled for removal",
                    },
                    {
                        "key": "AX3",
                        "rule": "python:S9999",
                        "component": "acme-core:src/open.py",
                        "line": 7,
                        "status": "OPEN",
                        "message": "Still open",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    code, out = _run(
        root,
        "--quality-gate",
        str(gate_file),
        "--issues",
        str(issues_file),
        "--write-config",
        capsys=capsys,
    )

    assert code == 0
    report = json.loads(out[: out.rindex("}") + 1])
    assert report["schema_version"] == 1
    assert report["sonar"]["coverage_reports"] == ["coverage.xml", "web/lcov.info"]
    assert "--coverage-report coverage.xml" in report["skylos"]["recommended_command"]
    assert "--duplication" in report["skylos"]["recommended_command"]

    cloud_gate = report["skylos"]["cloud_policy"]["gate"]
    assert cloud_gate["min_new_coverage"] == 85.0
    assert cloud_gate["min_coverage"] == 70.5
    assert cloud_gate["max_new_duplication"] == 3.0
    assert cloud_gate["max_duplication"] == 5.0
    assert cloud_gate["mode"] == "both"
    assert cloud_gate["by_category"] == {"SECURITY": 0}
    assert cloud_gate["by_severity"] == {"CRITICAL": 0}

    assert report["quality_gate"]["name"] == "Acme Strict"
    assert [item["metric"] for item in report["quality_gate"]["unmapped_conditions"]] == [
        "new_maintainability_rating"
    ]

    triage = report["triage_decisions"]
    assert triage["total_issues_scanned"] == 3
    assert triage["total_reviewed_decisions"] == 2
    assert triage["by_disposition"] == {"false_positive": 1, "risk_accepted": 1}
    assert triage["decisions"][0]["file"] == "src/auth.py"
    assert triage["decisions"][0]["comment"] == "Validated upstream"
    assert triage["decisions"][1]["line"] == 19

    loaded = load_config(root)
    assert loaded["exclude"] == ["**/generated/**"]
    assert loaded["test_coverage"]["reports"] == ["coverage.xml", "web/lcov.info"]
    assert loaded["test_coverage"]["exclude"] == ["**/migrations/**"]
    assert loaded["duplication"]["exclude"] == ["**/proto/**"]
    assert loaded["gate"]["min_new_coverage"] == 85.0
    assert loaded["gate"]["max_new_duplication"] == 3.0


def test_sonar_import_rejects_invalid_quality_gate_json(tmp_path, capsys):
    root = _repo(tmp_path)
    bad_gate = root / "bad-gate.json"
    bad_gate.write_text('{"name":"Broken"}', encoding="utf-8")

    code, out = _run(root, "--quality-gate", str(bad_gate), capsys=capsys)

    assert code == 2
    assert "Sonar import failed" in out
