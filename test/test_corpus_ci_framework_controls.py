"""Paired framework liveness and real dead-code corpus contracts."""

import copy
import json
import shutil
from io import StringIO
from pathlib import Path

import pytest
import tomllib
from rich.console import Console
from rich.theme import Theme

from skylos.benchmarks import corpus_ci
from skylos.commands.whitelist_cmd import run_whitelist_command
from skylos.ui.config_hints import suggest_config_rules, terminal_config_tip
from skylos.ui.rich_report import _render_finding_table

MANIFEST = Path(__file__).resolve().parents[1] / "corpus" / "manifest.json"

# These source-backed controls are unregistered callbacks or ordinary
# class/field/parameter siblings of the retained framework declarations.
CONTROLS = {
    "flask-route-handler": {"unused_functions": ["catalogue"]},
    "fastapi-depends-route": {"unused_functions": ["read_status"]},
    "celery-task": {"unused_functions": ["multiply"]},
    "pluggy-hookimpl": {"unused_functions": ["render_report"]},
    "pytest-plugin-hooks": {
        "unused_functions": ["serialize_comparison"],
        "unused_parameters": ["render_style"],
    },
    "typer-callback": {"unused_functions": ["configure_display"]},
    "starlette-add-route": {"unused_functions": ["status_page"]},
    "sanic-register-listener": {"unused_functions": ["after_boot"]},
    "django-urlpatterns": {"unused_functions": ["status"]},
    "django-error-handlers": {"unused_variables": ["fallback_callback"]},
    "django-path-converter": {
        "unused_functions": ["DateParser.decode_date", "DateParser.encode_date"],
        "unused_variables": ["date_pattern"],
        "unused_classes": ["DateCodec"],
    },
    "gunicorn-config": {
        "unused_functions": ["on_message"],
        "unused_variables": ["worker_hint"],
    },
    "gunicorn-worker-class": {"unused_classes": ["SpareWorker"]},
    "django-private-form-field": {"unused_variables": ["heading"]},
    "gunicorn-worker-selection": {
        "unused_classes": [
            "app.workers.CustomWorker",
            "app.workers.OldLogger",
            "app.workers.UnrelatedWorker",
        ],
        "unused_variables": ["settings.worker_class"],
    },
    "gunicorn-worker-alias": {"unused_classes": ["workers.VerboseLogger"]},
    "gunicorn-worker-override": {
        "unused_classes": ["workers.LocalSyncWorker", "workers.LocalLogger"]
    },
    "gunicorn-worker-condition": {
        "unused_classes": [
            "workers.CustomWorker",
            "workers.LocalSyncWorker",
            "workers.JsonLogger",
        ]
    },
    "django-field-lookalike": {
        "unused_variables": [
            "records.ReportForm.heading",
            "records.ReportForm.caption",
            "records.Record.stale",
            "records.Record.unregistered",
        ]
    },
    "django-field-binding": {
        "unused_variables": [
            "reports.ReportForm.title",
            "reports.ReportForm.description",
        ]
    },
    "django-field-factory": {"unused_variables": ["stale", "label"]},
    "django-model-lookup": {"unused_functions": ["shop.models.never_called"]},
    "django-registered-mixin": {
        "unused_functions": [
            "middleware.Bypass.process_request",
            "middleware.Deferred.process_request",
            "middleware.Deferred.process_response",
        ],
        "unused_classes": ["middleware.Unlisted"],
    },
    "drf-router-action": {"unused_functions": ["views.never_called"]},
    "celery-app-imports": {
        "unused_variables": [
            "proj.backup",
            "proj.celery.app",
            "proj.jobs.celery",
            "timetable.spare",
        ]
    },
    "fastapi-dependency-alias": {"unused_parameters": ["main.update_item.unused_flag"]},
    "fastapi-router-loop": {"unused_functions": ["admin.panel", "admin.summary"]},
    "django-class-based-view": {
        "unused_functions": ["PageRenderer.format_page"],
        "unused_classes": ["PageFormatter"],
    },
    "drf-viewset": {
        "unused_functions": ["ActionPreview.preview"],
        "unused_classes": ["PreviewActions"],
    },
    "drf-serializer": {
        "unused_functions": ["ContactFormatter.normalize_address"],
        "unused_classes": ["ContactRecord"],
        "unused_variables": ["address"],
    },
    "sqlalchemy-model": {
        "unused_classes": ["AuditRow"],
        "unused_variables": ["row_id", "title"],
    },
    "fastapi-pydantic-model": {
        "unused_functions": ["PayloadCleaner.clean_contact", "preview_user"],
        "unused_classes": ["DraftPayload"],
    },
    "pydantic-settings-model": {"unused_classes": ["SettingsSnapshot"]},
    "aiohttp-routes": {
        "unused_functions": ["metadata"],
        "unused_parameters": ["format_style"],
    },
    "attrs-define-fields": {"unused_variables": ["account_id", "display_name"]},
    "marshmallow-schema": {
        "unused_functions": ["ItemLoader.parse_item"],
        "unused_classes": ["PayloadParser"],
    },
    "sqlalchemy-event-listener": {
        "unused_functions": ["connection_closed"],
        "unused_parameters": ["label_style"],
    },
    "flask-add-url-rule": {"unused_functions": ["create_report"]},
}

GROUPED_METHODS = {
    "django-class-based-view": ["PageFormatter.format_page"],
    "django-path-converter": ["DateCodec.decode_date", "DateCodec.encode_date"],
    "drf-serializer": ["ContactRecord.normalize_address"],
    "drf-viewset": ["PreviewActions.preview"],
    "fastapi-pydantic-model": ["DraftPayload.clean_contact"],
    "marshmallow-schema": ["PayloadParser.parse_item"],
}


@pytest.mark.parametrize("nested", [False, True])
def test_celery_launch_follows_imports_in_lookup_order(tmp_path, nested):
    fixture = MANIFEST.parent / "fixtures" / "celery_app_imports"
    service = shutil.copytree(fixture, tmp_path / "service")
    root, prefix = (tmp_path, "service.") if nested else (service, "")
    report = corpus_ci._scan_case(root, {"grep_verify": False})
    assert not report.get("analysis_errors")
    assert {item["full_name"] for item in report["unused_variables"]} == {
        f"{prefix}proj.backup",
        f"{prefix}proj.celery.app",
        f"{prefix}proj.jobs.celery",
        f"{prefix}timetable.spare",
    }
    assert report["unused_imports"] == []
    selected = {
        symbol["qualified_name"]
        for symbol in report["dead_code_evidence"]["symbols"]
        if any(e["reason"] == "celery_app_launch" for e in symbol["evidence"])
    }
    assert selected == {f"{prefix}proj.jobs.app", f"{prefix}settings.active"}


def test_celery_launch_in_nested_service(tmp_path):
    fixture = MANIFEST.parent / "fixtures" / "celery_app_launch"
    shutil.copytree(fixture, tmp_path / "service")
    report = corpus_ci._scan_case(tmp_path, {"grep_verify": False})
    assert not report.get("analysis_errors")
    unused = {item["full_name"] for item in report["unused_variables"]}
    assert "service.queueing.celery.app" not in unused
    assert "service.queueing.celery.spare" in unused
    assert not any(item.get("entrypoint_hint") for item in report["unused_variables"])
    selected = {
        symbol["qualified_name"]
        for symbol in report["dead_code_evidence"]["symbols"]
        if any(e["reason"] == "celery_app_launch" for e in symbol["evidence"])
    }
    assert selected == {
        "service.queueing.celery.app",
        "service.clock.scheduler",
        "service.outbox.primary",
    }


def test_named_dockerfile_needs_a_build_and_respects_overrides(tmp_path):
    fixture = MANIFEST.parent / "fixtures" / "celery_app_launch"
    shutil.copy2(fixture / "clock.py", tmp_path)
    shutil.copy2(fixture / "Dockerfile", tmp_path / "Dockerfile.jobs")

    def unused():
        report = corpus_ci._scan_case(tmp_path, {"grep_verify": False})
        assert not report.get("analysis_errors")
        return {item["full_name"] for item in report["unused_variables"]}

    assert unused() == {"clock.app", "clock.scheduler"}
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    workflow = workflows / "build.yml"
    shutil.copy2(fixture / "build.yml", workflow)
    assert unused() == {"clock.app"}
    workflow.unlink()
    shutil.copy2(fixture / "compose.jobs.yaml", tmp_path / "compose.yaml")
    assert unused() == {"clock.scheduler"}


def test_procfile_environment_prefix_selects_only_the_worker(tmp_path):
    fixture = MANIFEST.parent / "fixtures" / "celery_app_launch"
    shutil.copy2(fixture / "clock.py", tmp_path)
    shutil.copy2(fixture / "Procfile.jobs", tmp_path / "Procfile")
    report = corpus_ci._scan_case(tmp_path, {"grep_verify": False})
    assert not report.get("analysis_errors")
    assert {v["full_name"] for v in report["unused_variables"]} == {"clock.scheduler"}


@pytest.mark.parametrize("filename", ["pyproject.toml", "skylos.toml", ".skylos.toml"])
def test_external_celery_app_hint_round_trip(tmp_path, monkeypatch, capsys, filename):
    fixture = MANIFEST.parent / "fixtures" / "celery_app_launch"
    shutil.copy2(fixture / "legacy.py", tmp_path)
    monkeypatch.chdir(tmp_path)
    config = tmp_path / filename
    standalone = filename != "pyproject.toml"
    if standalone:
        config.touch()
    report = corpus_ci._scan_case(tmp_path, {"grep_verify": False})
    assert not report.get("analysis_errors")
    (app,) = report["unused_variables"]
    assert (app["full_name"], app["entrypoint_hint"]) == ("legacy.app", "celery")
    assert terminal_config_tip(report, project_root=tmp_path) is None
    (rule,) = suggest_config_rules(report, project_root=tmp_path, standalone=standalone)
    block = rule["toml"]
    parsed = tomllib.loads(block)
    settings = parsed if standalone else parsed["tool"]["skylos"]
    (entry,) = settings["dead_code"]["entrypoints"]
    assert entry["type"] == "variable" and entry["full_name"] == "legacy.app"

    output = StringIO()
    console = Console(file=output, width=44, theme=Theme({"muted": "dim"}))
    _render_finding_table(console, tmp_path, 10, "Variables", [app], "unused_variables")
    assert run_whitelist_command(["--suggest", "."]) == 0
    scan, suggestions = output.getvalue(), capsys.readouterr().out
    assert f"Add to {filename}" in scan
    assert "Check which app celery -A loads" in suggestions
    for text in (scan, suggestions):
        assert filename in text
        assert block in "\n".join(line.strip() for line in text.splitlines())
    assert not config.exists() or not config.read_text()
    config.write_text(block, encoding="utf-8")
    after = corpus_ci._scan_case(tmp_path, {"grep_verify": False})
    assert not after.get("analysis_errors")
    assert after["unused_variables"] == []
    assert suggest_config_rules(after, project_root=tmp_path) == []


def _with_controls(case):
    case = copy.deepcopy(case)
    present = case["expect"].setdefault("present", {})
    for category, symbols in CONTROLS[case["id"]].items():
        present[category] = sorted(set(present.get(category, [])) | set(symbols))
    absent = case["expect"].setdefault("absent", {})
    grouped = GROUPED_METHODS.get(case["id"], [])
    if grouped:
        absent["unused_functions"] = sorted(
            set(absent.get("unused_functions", [])) | set(grouped)
        )
    return case


@pytest.mark.parametrize("case_id", sorted(CONTROLS))
def test_framework_controls_report_real_findings_and_detect_dropped_results(
    monkeypatch, case_id
):
    case = next(
        case
        for case in corpus_ci.load_manifest(MANIFEST)["cases"]
        if case["id"] == case_id
    )
    case = _with_controls(case)
    original = corpus_ci._scan_case
    captured = []

    def capture(path, scan=None):
        report = original(path, scan=scan)
        captured.append(report)
        return report

    monkeypatch.setattr(corpus_ci, "_scan_case", capture)
    result = corpus_ci.run_case(case, MANIFEST)
    assert len(captured) == 1
    report = captured[0]
    assert report["analysis_summary"]["total_files"] > 0
    assert not report.get("analysis_errors")
    assert result.get("scored", True) is True
    assert result["failures"] == [], json.dumps(result, indent=2)

    # A scanner that silently drops these real findings must fail the same
    # contract even while every existing false-positive guard remains quiet.
    erased = copy.deepcopy(report)
    controls = CONTROLS[case_id]
    for category, symbols in controls.items():
        erased[category] = [
            finding
            for finding in erased.get(category, [])
            if not (corpus_ci._finding_tokens(finding) & set(symbols))
        ]
    monkeypatch.setattr(corpus_ci, "_scan_case", lambda *args, **kwargs: erased)
    broken = corpus_ci.run_case(case, MANIFEST)
    assert {
        (failure["category"], failure["mode"], failure["expected"])
        for failure in broken["failures"]
    } == {
        (category, "present", symbol)
        for category, symbols in controls.items()
        for symbol in symbols
    }


def test_framework_controls_are_part_of_checked_in_manifest():
    cases = {case["id"]: case for case in corpus_ci.load_manifest(MANIFEST)["cases"]}
    for case_id, categories in CONTROLS.items():
        present = cases[case_id]["expect"]["present"]
        for category, symbols in categories.items():
            assert set(symbols) <= set(present.get(category, [])), (case_id, category)
    for case_id, symbols in GROUPED_METHODS.items():
        absent = cases[case_id]["expect"]["absent"]
        assert set(symbols) <= set(absent.get("unused_functions", [])), case_id


def test_compose_command_replaces_standard_dockerfile_cmd(tmp_path):
    fixture = MANIFEST.parent / "fixtures" / "celery_app_launch"
    shutil.copy2(fixture / "clock.py", tmp_path)
    shutil.copy2(fixture / "Dockerfile", tmp_path)
    shutil.copy2(fixture / "compose.worker.yaml", tmp_path / "compose.yaml")
    report = corpus_ci._scan_case(tmp_path, {"grep_verify": False})
    assert not report.get("analysis_errors")
    assert {v["full_name"] for v in report["unused_variables"]} == {"clock.scheduler"}


def test_compose_override_replaces_service_command_and_keeps_build(tmp_path):
    fixture = MANIFEST.parent / "fixtures" / "celery_app_launch"
    shutil.copy2(fixture / "clock.py", tmp_path)
    shutil.copy2(fixture / "Dockerfile", tmp_path / "Dockerfile.jobs")
    shutil.copy2(fixture / "compose.jobs.yaml", tmp_path / "compose.yaml")
    shutil.copy2(fixture / "compose.beat.yaml", tmp_path / "compose.override.yaml")
    report = corpus_ci._scan_case(tmp_path, {"grep_verify": False})
    assert not report.get("analysis_errors")
    assert {v["full_name"] for v in report["unused_variables"]} == {"clock.app"}
