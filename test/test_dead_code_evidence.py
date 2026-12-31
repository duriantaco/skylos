import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace

import pytest

from skylos.analyzer import analyze
from skylos.deadcode.collect import collect_dead_code_findings
from skylos.deadcode.finding_evidence import attach_dead_code_validation
from skylos.deadcode.evidence import (
    CandidateClassification,
    EvidenceEvent,
    EvidenceKind,
    EvidenceLedger,
    SymbolKey,
    build_dead_code_evidence,
)
from skylos.reporting.dead_code_result import dead_code_candidate_decisions
from skylos.visitors.base import Definition


def _entries_by_name(result):
    return {
        entry["qualified_name"]: entry
        for entry in result["dead_code_evidence"]["symbols"]
    }


def _event_kinds(entry):
    return {event["kind"] for event in entry["evidence"]}


def _event_roles(entry):
    return {event["role"] for event in entry["evidence"]}


def _unused_full_names(result, bucket):
    return {
        item.get("full_name") or item.get("name")
        for item in result.get(bucket, [])
    }


def test_evidence_serialization_resolves_each_filename_once(monkeypatch, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    source = project / "app.py"
    source.write_text("pass\n", encoding="utf-8")
    ledger = EvidenceLedger()
    for name in ("app.first", "app.second"):
        ledger.events_by_symbol[SymbolKey(str(source), name, "function", 1)] = []

    original_resolve = Path.resolve
    resolved = []

    def record_resolve(path, *args, **kwargs):
        resolved.append(path)
        return original_resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", record_resolve)

    payload = ledger.to_dict(project)

    assert [entry["file"] for entry in payload["symbols"]] == ["app.py", "app.py"]
    assert resolved.count(project) == 1
    assert resolved.count(source) == 1


def test_evidence_serialization_cache_does_not_outlive_call(monkeypatch, tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    ledger = EvidenceLedger()
    ledger.events_by_symbol[SymbolKey("app.py", "app.work", "function", 1)] = []

    monkeypatch.chdir(first)
    assert ledger.to_dict(tmp_path)["symbols"][0]["file"] == "first/app.py"
    monkeypatch.chdir(second)
    assert ledger.to_dict(tmp_path)["symbols"][0]["file"] == "second/app.py"


def test_evidence_serialization_does_not_cache_resolution_failure(
    monkeypatch, tmp_path
):
    source = tmp_path / "app.py"
    source.write_text("pass\n", encoding="utf-8")
    ledger = EvidenceLedger()
    for name in ("app.first", "app.second"):
        ledger.events_by_symbol[SymbolKey(str(source), name, "function", 1)] = []
    original_resolve = Path.resolve
    source_attempts = 0

    def fail_first_source_resolution(path, *args, **kwargs):
        nonlocal source_attempts
        if path == source:
            source_attempts += 1
            if source_attempts == 1:
                raise OSError("temporarily unavailable")
        return original_resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", fail_first_source_resolution)

    payload = ledger.to_dict(tmp_path)

    assert [entry["file"] for entry in payload["symbols"]] == [
        source.as_posix(),
        "app.py",
    ]
    assert source_attempts == 2


def test_evidence_serialization_without_root_keeps_raw_path(monkeypatch):
    ledger = EvidenceLedger()
    raw_path = "pkg/./module.py"
    ledger.events_by_symbol[SymbolKey(raw_path, "pkg.work", "function", 1)] = []

    def unexpected_resolve(*args, **kwargs):
        raise AssertionError("root=None must not resolve symbol paths")

    monkeypatch.setattr(Path, "resolve", unexpected_resolve)

    assert ledger.to_dict()["symbols"][0]["file"] == raw_path


def test_evidence_serialization_preserves_path_fallbacks(monkeypatch, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    outside = tmp_path / "outside.py"
    broken = project / "broken.py"
    ledger = EvidenceLedger()
    ledger.events_by_symbol[SymbolKey(str(outside), "outside.work", "function", 1)] = []
    ledger.events_by_symbol[SymbolKey(str(broken), "broken.work", "function", 1)] = []
    original_resolve = Path.resolve

    def fail_one_path(path, *args, **kwargs):
        if path == broken:
            raise OSError("unavailable")
        return original_resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", fail_one_path)

    payload = ledger.to_dict(project)
    files = {entry["qualified_name"]: entry["file"] for entry in payload["symbols"]}

    assert files == {
        "broken.work": broken.as_posix(),
        "outside.work": outside.as_posix(),
    }
    assert {
        entry["qualified_name"]: entry["file"] for entry in ledger.to_dict()["symbols"]
    } == {
        "broken.work": str(broken),
        "outside.work": str(outside),
    }


def test_evidence_ledger_uses_paper_classification_precedence():
    symbol = SymbolKey(
        file="app.py",
        qualified_name="app.unused",
        kind="function",
        line=1,
    )
    ledger = EvidenceLedger()

    assert ledger.classify(symbol) == CandidateClassification.LIKELY_DEAD

    ledger.add(
        symbol,
        EvidenceEvent(
            kind=EvidenceKind.UNCERTAINTY,
            reason="weak helper shape",
            source="test",
        ),
    )
    assert ledger.classify(symbol) == CandidateClassification.UNCERTAIN

    ledger.add(
        symbol,
        EvidenceEvent(
            kind=EvidenceKind.STATIC_REFERENCE,
            reason="referenced by another symbol",
            source="test",
        ),
    )
    assert ledger.classify(symbol) == CandidateClassification.ALIVE

    ledger.add(
        symbol,
        EvidenceEvent(
            kind=EvidenceKind.VALIDATION_FAIL,
            reason="validator found a real use",
            source="test",
        ),
    )
    assert ledger.classify(symbol) == CandidateClassification.ALIVE

    ledger.add(
        symbol,
        EvidenceEvent(
            kind=EvidenceKind.VALIDATION_PASS,
            reason="validator confirmed no use",
            source="test",
        ),
    )
    assert ledger.classify(symbol) == CandidateClassification.VALIDATED_DEAD


def test_validation_outcomes_update_finding_classification_and_evidence():
    base = {
        "name": "old_helper",
        "dead_code_classification": "likely_dead",
        "dead_code_evidence": [],
    }

    validated = attach_dead_code_validation(
        dict(base),
        "validated_dead",
        reason="verification found no live use",
        source="test_validator",
    )
    assert validated["dead_code_classification"] == "validated_dead"
    assert validated["dead_code_disposition"] == "reported"
    assert validated["dead_code_evidence"][-1]["kind"] == "validation_pass"

    alive = attach_dead_code_validation(
        dict(base),
        "alive",
        reason="verification found a caller",
        source="test_validator",
    )
    assert alive["dead_code_classification"] == "alive"
    assert alive["dead_code_disposition"] == "rescued"
    assert alive["dead_code_evidence"][-1]["kind"] == "validation_fail"

    uncertain = attach_dead_code_validation(
        dict(base),
        "uncertain",
        reason="verification was inconclusive",
        source="test_validator",
    )
    assert uncertain["dead_code_classification"] == "uncertain"
    assert uncertain["dead_code_disposition"] == "abstained"
    assert uncertain["dead_code_evidence"][-1]["kind"] == "uncertainty"


def test_analyzer_uses_dead_code_evidence_for_final_findings(tmp_path):
    module = tmp_path / "app.py"
    module.write_text(
        "\n".join(
            [
                "def used():",
                "    return 1",
                "",
                "def unused():",
                "    return 2",
                "",
                "value = used()",
                "",
            ]
        ),
        encoding="utf-8",
    )

    result = json.loads(
        analyze(str(tmp_path), conf=0, grep_verify=False, trace_file=False)
    )

    unused_names = {item["name"] for item in result["unused_functions"]}
    assert "unused" in unused_names
    assert "used" not in unused_names
    assert result["analysis_summary"]["dead_code_evidence"]["candidate_decisions"] == {
        "reported": 2,
        "rescued": 0,
        "abstained": 0,
    }

    by_name = _entries_by_name(result)

    assert by_name["app.used"]["classification"] == "alive"
    assert _event_kinds(by_name["app.used"]) >= {"top_level_execution"}
    assert "reachable_from_root" not in _event_kinds(by_name["app.used"])
    assert "supports_dead" not in _event_roles(by_name["app.used"])

    assert by_name["app.unused"]["classification"] == "likely_dead"
    assert _event_kinds(by_name["app.unused"]) >= {
        "no_static_references",
        "not_exported",
        "no_entrypoint",
    }
    assert _event_roles(by_name["app.unused"]) >= {"supports_dead"}
    assert by_name["app.unused"]["decision"]["reason_tags"][:3] == [
        "no_refs",
        "not_exported",
        "no_entrypoint",
    ]

    unused_finding = next(
        item for item in result["unused_functions"] if item["name"] == "unused"
    )
    assert unused_finding["dead_code_classification"] == "likely_dead"
    assert unused_finding["dead_code_reason_tags"][:3] == [
        "no_refs",
        "not_exported",
        "no_entrypoint",
    ]
    assert unused_finding["dead_code_reason"].startswith("No static references")
    assert {event["role"] for event in unused_finding["dead_code_evidence"]} >= {
        "supports_dead"
    }

    collected = collect_dead_code_findings(result)
    collected_unused = next(item for item in collected if item["name"] == "unused")
    assert collected_unused["dead_code_classification"] == "likely_dead"
    assert collected_unused["dead_code_reason_tags"][:3] == [
        "no_refs",
        "not_exported",
        "no_entrypoint",
    ]


def test_uncertain_dead_code_candidate_is_abstained_not_reported(tmp_path):
    module = tmp_path / "app.py"
    module.write_text(  # skylos: ignore[SKY-D324] pytest tmp_path fixture
        "\n".join(
            [
                "def format_admin_status():",
                "    return 'ok'",
                "",
            ]
        ),
        encoding="utf-8",
    )

    result = json.loads(
        analyze(str(tmp_path), conf=0, grep_verify=False, trace_file=False)
    )

    assert "format_admin_status" not in {
        item["name"] for item in result["unused_functions"]
    }
    finding = next(
        item
        for item in result["dead_code_abstentions"]
        if item["name"] == "format_admin_status"
    )
    assert finding["dead_code_classification"] == "uncertain"
    assert finding["dead_code_disposition"] == "abstained"
    assert finding["dead_code_reason_tags"][0] == "uncertainty"
    assert finding["dead_code_reason"].startswith("Uncertainty evidence present")
    assert result["analysis_summary"]["dead_code_evidence"]["candidate_decisions"][
        "abstained"
    ] == 1


def test_pyproject_entrypoint_is_reported_as_package_evidence(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        "\n".join(
            [
                "[project]",
                'name = "demo"',
                'version = "0.1.0"',
                "",
                "[project.scripts]",
                'demo = "app:main"',
                "",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "\n".join(
            [
                "def main():",
                "    return 0",
                "",
                "def unused():",
                "    return 1",
                "",
            ]
        ),
        encoding="utf-8",
    )

    result = json.loads(
        analyze(str(tmp_path), conf=0, grep_verify=False, trace_file=False)
    )
    by_name = _entries_by_name(result)

    assert by_name["app.main"]["classification"] == "alive"
    assert _event_kinds(by_name["app.main"]) >= {"package_entrypoint"}


def test_receiver_pattern_does_not_imply_module_function_liveness(tmp_path):
    (tmp_path / "app.py").write_text(
        "\n".join(
            [
                "class Box:",
                "    pass",
                "",
                "def handle_login():",
                "    return 1",
                "",
                "def configure(name):",
                "    attr = f'handle_{name}'",
                "    return getattr(Box(), attr, None)",
                "",
            ]
        ),
        encoding="utf-8",
    )

    result = json.loads(
        analyze(str(tmp_path), conf=0, grep_verify=False, trace_file=False)
    )
    by_name = _entries_by_name(result)

    # Box has no handle_login member. Its lookup cannot call this unrelated
    # module-level function merely because the attribute spelling matches.
    assert by_name["app.handle_login"]["classification"] == "likely_dead"
    assert "dynamic_pattern" not in _event_kinds(by_name["app.handle_login"])
    assert "reachable_from_root" not in _event_kinds(by_name["app.handle_login"])
    assert "app.handle_login" in _unused_full_names(result, "unused_functions")


def test_unverified_attribute_name_match_is_context_not_liveness(tmp_path):
    definition = Definition(
        "app.Factory.build",
        "method",
        tmp_path / "app.py",
        3,
    )
    definition.confidence = 90
    definition.references = 0
    definition.heuristic_refs["same_pkg_attr"] = 0.2946
    analyzer = SimpleNamespace(defs={"app.Factory.build": definition})
    ledger = build_dead_code_evidence(
        analyzer.defs,
        project_root=tmp_path,
        threshold=0,
    )
    payload = ledger.to_dict(
        tmp_path,
        definitions=analyzer.defs,
        threshold=0,
    )
    reported, rescued, abstained = dead_code_candidate_decisions(
        analyzer,
        0,
        payload,
    )

    assert len(reported) == 1
    finding = reported[0]
    assert finding["dead_code_classification"] == "likely_dead"
    attribute_event = next(
        event
        for event in finding["dead_code_evidence"]
        if event["kind"] == "attribute_name_match"
    )
    assert attribute_event["role"] == "context"
    assert attribute_event["details"]["bucket"] == "same_pkg_attr"
    assert rescued == []
    assert abstained == []


def test_evidence_identity_does_not_cross_files_or_symbol_kinds(tmp_path):
    source = Definition(
        "constants.PLAIN_UNUSED",
        "variable",
        tmp_path / "constants.py",
        1,
    )
    source.references = 1
    imported = Definition(
        "constants.PLAIN_UNUSED",
        "import",
        tmp_path / "facade.py",
        1,
    )
    imported.references = 0
    analyzer = SimpleNamespace(defs={"source": source, "imported": imported})
    ledger = build_dead_code_evidence(
        analyzer.defs,
        project_root=tmp_path,
        threshold=0,
    )
    payload = ledger.to_dict(
        tmp_path,
        definitions=analyzer.defs,
        threshold=0,
    )

    reported, rescued, abstained = dead_code_candidate_decisions(
        analyzer,
        0,
        payload,
    )

    assert [(item["type"], item["file"]) for item in reported] == [
        ("import", str(tmp_path / "facade.py"))
    ]
    assert rescued == []
    assert abstained == []


def test_gunicorn_config_settings_and_hooks_are_not_reported_dead(tmp_path):
    gunicorn_project = tmp_path / "gunicorn_project"
    ordinary_project = tmp_path / "ordinary_project"
    gunicorn_project.mkdir()
    ordinary_project.mkdir()

    (gunicorn_project / "gunicorn_config.py").write_text(
        "\n".join(
            [
                'bind = "0.0.0.0:80"',
                'forwarded_allow_ips = "*"',
                "workers = 4",
                "preload_app = True",
                "control_socket_disable = True",
                "",
                "def worker_exit(server, worker):",
                "    server.log.info('worker %s exiting', worker.pid)",
                "",
            ]
        ),
        encoding="utf-8",
    )
    (ordinary_project / "ordinary.py").write_text(
        "\n".join(
            [
                'bind = "127.0.0.1:8000"',
                "",
                "def worker_exit(server, worker):",
                "    return server, worker",
                "",
            ]
        ),
        encoding="utf-8",
    )

    result = json.loads(
        analyze(str(gunicorn_project), conf=60, grep_verify=False, trace_file=False)
    )

    unused_functions = _unused_full_names(result, "unused_functions")
    unused_variables = _unused_full_names(result, "unused_variables")

    assert "gunicorn_config.worker_exit" not in unused_functions
    assert "gunicorn_config.bind" not in unused_variables
    assert "gunicorn_config.forwarded_allow_ips" not in unused_variables
    assert "gunicorn_config.workers" not in unused_variables
    assert "gunicorn_config.preload_app" not in unused_variables
    assert "gunicorn_config.control_socket_disable" not in unused_variables

    by_name = _entries_by_name(result)
    gunicorn_bind = by_name["gunicorn_config.bind"]
    assert gunicorn_bind["classification"] == "uncertain"
    assert any(
        event["reason"] == "Gunicorn config setting"
        for event in gunicorn_bind["evidence"]
    )

    ordinary_result = json.loads(
        analyze(str(ordinary_project), conf=60, grep_verify=False, trace_file=False)
    )
    assert "ordinary.worker_exit" in _unused_full_names(
        ordinary_result,
        "unused_functions",
    )
    assert "ordinary.bind" in _unused_full_names(ordinary_result, "unused_variables")


@pytest.mark.parametrize(
    ("config", "source", "unused"),
    [
        ("gunicorn_conf.py", 'worker_class = "app.workers.First"', {"Second"}),
        ("src/gunicorn_conf.py", 'worker_class = "app.workers.First"', {"Second"}),
        ("service/gunicorn_conf.py", 'worker_class = "app.workers.First"', {"Second"}),
        ("deploy/gunicorn.conf.py", 'logger_class = "app.workers.First"', {"Second"}),
        (
            "gunicorn_conf.py",
            'worker_class = "app.workers.First"\nworker_class = "app.workers.Second"',
            {"First"},
        ),
        (
            "gunicorn_conf.py",
            (
                'worker_class = "app.workers.First"\n'
                'if DEBUG:\n    worker_class = "app.workers.Second"'
            ),
            set(),
        ),
        (
            "gunicorn_conf.py",
            'def on_starting(server):\n    worker_class = "app.workers.First"',
            {"First", "Second"},
        ),
        ("gunicorn_conf.py", 'worker_class = "sync"', {"First", "Second"}),
        ("gunicorn_conf.py", 'wsgi_app = "app.workers.First"', {"First", "Second"}),
        ("settings.py", 'worker_class = "app.workers.First"', {"First", "Second"}),
    ],
)
def test_gunicorn_config_keeps_the_classes_it_names(tmp_path, config, source, unused):
    config_path = tmp_path / config
    config_path.parent.mkdir(exist_ok=True)
    package = tmp_path / "app"
    if config.startswith(("src/", "service/")):
        package = config_path.parent / "app"
    package.mkdir()
    (package / "__init__.py").touch()
    (package / "workers.py").write_text(
        "class First:\n    pass\n\n\nclass Second:\n    pass\n"
    )
    config_path.write_text(source + "\n")

    result = json.loads(
        analyze(str(tmp_path), conf=60, grep_verify=False, trace_file=False)
    )

    assert {entry["simple_name"] for entry in result["unused_classes"]} == unused


def test_gunicorn_class_path_is_kept_from_each_possible_working_directory(tmp_path):
    for project in (tmp_path, tmp_path / "deploy"):
        (project / "app").mkdir(parents=True)
        (project / "app" / "__init__.py").touch()
        (project / "app" / "workers.py").write_text(
            "class First:\n    pass\n\n\nclass Second:\n    pass\n"
        )
    (tmp_path / "deploy" / "gunicorn_conf.py").write_text(
        'worker_class = "app.workers.First"\n'
    )

    result = json.loads(
        analyze(str(tmp_path), conf=60, grep_verify=False, trace_file=False)
    )

    assert _unused_full_names(result, "unused_classes") == {
        "app.workers.Second",
        "deploy.app.workers.Second",
    }


def test_django_urlconf_error_handler_aliases_are_not_reported_dead(tmp_path):
    django_project = tmp_path / "django_project"
    plain_project = tmp_path / "plain_project"
    django_project.mkdir()
    plain_project.mkdir()

    (django_project / "urls.py").write_text(
        "\n".join(
            [
                "from django.http import HttpResponseBadRequest, HttpResponseNotFound",
                "",
                "def _bad_request(request, exception):",
                '    return HttpResponseBadRequest("Bad request")',
                "",
                "def _not_found(request, exception):",
                '    return HttpResponseNotFound("Not found")',
                "",
                "handler400 = _bad_request",
                "handler404 = _not_found",
                "urlpatterns = []",
                "",
            ]
        ),
        encoding="utf-8",
    )
    (plain_project / "plain.py").write_text(
        "\n".join(
            [
                "def fallback():",
                "    return 404",
                "",
                "handler404 = fallback",
                "",
            ]
        ),
        encoding="utf-8",
    )

    result = json.loads(
        analyze(str(django_project), conf=60, grep_verify=False, trace_file=False)
    )

    unused_variables = _unused_full_names(result, "unused_variables")

    assert "urls.handler400" not in unused_variables
    assert "urls.handler404" not in unused_variables

    by_name = _entries_by_name(result)
    handler = by_name["urls.handler404"]
    assert handler["classification"] == "uncertain"
    assert any(
        event["reason"] == "Django URLconf error handler"
        for event in handler["evidence"]
    )

    plain_result = json.loads(
        analyze(str(plain_project), conf=60, grep_verify=False, trace_file=False)
    )
    assert "plain.handler404" in _unused_full_names(
        plain_result,
        "unused_variables",
    )


def test_django_registered_path_converter_protocol_is_not_reported_dead(tmp_path):
    django_project = tmp_path / "django_project"
    ordinary_project = tmp_path / "ordinary_project"
    wrapped_project = tmp_path / "wrapped_project"
    django_project.mkdir()
    ordinary_project.mkdir()
    wrapped_project.mkdir()

    (django_project / "converters.py").write_text(
        "\n".join(
            [
                "class FourDigitYearConverter:",
                '    regex = "[0-9]{4}"',
                "",
                "    def to_python(self, value):",
                "        return int(value)",
                "",
                "    def to_url(self, value):",
                '        return "%04d" % value',
                "",
            ]
        ),
        encoding="utf-8",
    )
    (django_project / "urls.py").write_text(
        "\n".join(
            [
                "import converters",
                "from django.urls import path, register_converter",
                "",
                'register_converter(converters.FourDigitYearConverter, "yyyy")',
                "urlpatterns = []",
                "",
            ]
        ),
        encoding="utf-8",
    )

    (ordinary_project / "converters.py").write_text(
        "\n".join(
            [
                "class FourDigitYearConverter:",
                '    regex = "[0-9]{4}"',
                "",
                "    def to_python(self, value):",
                "        return int(value)",
                "",
                "    def to_url(self, value):",
                '        return "%04d" % value',
                "",
                "converter = FourDigitYearConverter()",
                "",
            ]
        ),
        encoding="utf-8",
    )
    (wrapped_project / "converters.py").write_text(
        "\n".join(
            [
                "class FourDigitYearConverter:",
                '    regex = "[0-9]{4}"',
                "",
                "    def to_python(self, value):",
                "        return int(value)",
                "",
                "    def to_url(self, value):",
                '        return "%04d" % value',
                "",
                "converter = FourDigitYearConverter()",
                "",
            ]
        ),
        encoding="utf-8",
    )
    (wrapped_project / "urls.py").write_text(
        "\n".join(
            [
                "import converters",
                "from django.urls import register_converter",
                "",
                "def configure_converters():",
                '    register_converter(converters.FourDigitYearConverter, "yyyy")',
                "",
            ]
        ),
        encoding="utf-8",
    )

    result = json.loads(
        analyze(str(django_project), conf=60, grep_verify=False, trace_file=False)
    )
    unused_functions = _unused_full_names(result, "unused_functions")
    unused_variables = _unused_full_names(result, "unused_variables")

    assert "converters.FourDigitYearConverter.to_python" not in unused_functions
    assert "converters.FourDigitYearConverter.to_url" not in unused_functions
    assert "converters.FourDigitYearConverter.regex" not in unused_variables

    by_name = _entries_by_name(result)
    regex = by_name["converters.FourDigitYearConverter.regex"]
    assert regex["classification"] == "uncertain"
    assert any(
        event["reason"] == "Django path converter regex"
        for event in regex["evidence"]
    )

    ordinary_result = json.loads(
        analyze(str(ordinary_project), conf=60, grep_verify=False, trace_file=False)
    )
    assert "converters.FourDigitYearConverter.to_python" in _unused_full_names(
        ordinary_result,
        "unused_functions",
    )
    assert "converters.FourDigitYearConverter.to_url" in _unused_full_names(
        ordinary_result,
        "unused_functions",
    )
    assert "converters.FourDigitYearConverter.regex" in _unused_full_names(
        ordinary_result,
        "unused_variables",
    )

    wrapped_result = json.loads(
        analyze(str(wrapped_project), conf=60, grep_verify=False, trace_file=False)
    )
    assert "converters.FourDigitYearConverter.to_python" in _unused_full_names(
        wrapped_result,
        "unused_functions",
    )
    assert "converters.FourDigitYearConverter.to_url" in _unused_full_names(
        wrapped_result,
        "unused_functions",
    )
    assert "converters.FourDigitYearConverter.regex" in _unused_full_names(
        wrapped_result,
        "unused_variables",
    )


def test_trace_and_coverage_evidence_are_reported_from_analyzer(tmp_path):
    module = tmp_path / "app.py"
    module.write_text(
        "def traced():\n    return 1\n\ndef covered():\n    return 2\n",
        encoding="utf-8",
    )
    (tmp_path / ".skylos_trace").write_text(
        json.dumps(
            {
                "version": 1,
                "calls": [
                    {
                        "file": str(module),
                        "function": "traced",
                        "line": 1,
                        "count": 1,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    conn = sqlite3.connect(tmp_path / ".coverage")
    cur = conn.cursor()
    cur.execute("CREATE TABLE file (id INTEGER PRIMARY KEY, path TEXT)")
    cur.execute("CREATE TABLE line_bits (file_id INTEGER, numbits BLOB)")
    cur.execute("INSERT INTO file VALUES (1, ?)", (str(module),))
    cur.execute("INSERT INTO line_bits VALUES (1, ?)", (bytes([16]),))
    conn.commit()
    conn.close()

    result = json.loads(analyze(str(tmp_path), conf=0, grep_verify=False))
    by_name = _entries_by_name(result)

    assert _event_kinds(by_name["app.traced"]) >= {"trace_hit"}
    assert _event_kinds(by_name["app.covered"]) >= {"coverage_hit"}


def test_framework_and_test_roots_are_reported_as_roots(tmp_path):
    (tmp_path / "app.py").write_text(
        "\n".join(
            [
                "from flask import Flask",
                "app = Flask(__name__)",
                "",
                "@app.route('/')",
                "def home():",
                "    return 'ok'",
                "",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "conftest.py").write_text(
        "\n".join(
            [
                "import pytest",
                "",
                "@pytest.fixture",
                "def client():",
                "    return object()",
                "",
            ]
        ),
        encoding="utf-8",
    )

    result = json.loads(
        analyze(str(tmp_path), conf=0, grep_verify=False, trace_file=False)
    )
    by_name = _entries_by_name(result)

    assert by_name["app.home"]["classification"] == "alive"
    assert _event_kinds(by_name["app.home"]) >= {"framework_root"}
    assert by_name["conftest.client"]["classification"] == "alive"
    assert _event_kinds(by_name["conftest.client"]) >= {"test_entrypoint"}


def test_reference_safe_policy_marks_weak_dead_candidates_uncertain(tmp_path):
    (tmp_path / "app.py").write_text(
        "\n".join(
            [
                "def format_name(value):",
                "    return value.strip()",
                "",
                "class Widget:",
                "    def __init__(self):",
                "        self.ready = True",
                "",
            ]
        ),
        encoding="utf-8",
    )

    result = json.loads(
        analyze(str(tmp_path), conf=0, grep_verify=False, trace_file=False)
    )
    by_name = _entries_by_name(result)

    assert by_name["app.format_name"]["classification"] == "uncertain"
    assert _event_kinds(by_name["app.format_name"]) >= {"uncertainty"}
    assert by_name["app.Widget.__init__"]["classification"] == "uncertain"
    assert _event_kinds(by_name["app.Widget.__init__"]) >= {"uncertainty"}
