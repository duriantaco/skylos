"""Regression tests for TypeScript/JavaScript liveness and shared scanner gaps."""

from __future__ import annotations

import json
from pathlib import Path

from skylos.analyzer import analyze
from skylos.security.injection_scanner import scan_file as scan_injection_file


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _scan_project(root: Path, *, enable_secrets=False, conf=0):
    return json.loads(
        analyze(
            str(root),
            conf=conf,
            grep_verify=False,
            enable_danger=False,
            enable_quality=False,
            enable_secrets=enable_secrets,
            enable_dependency_hallucinations=False,
        )
    )


def _secrets_findings(tmp_path: Path, code: str, filename: str) -> list[dict]:
    _write(tmp_path / filename, code)
    return _scan_project(tmp_path, enable_secrets=True).get("secrets", [])


def _rule(findings, rule_id):
    return [item for item in findings if item.get("rule_id") == rule_id]


def test_short_percent_escape_not_incomplete_while_real_3_layer_token_is(tmp_path):
    benign = "// %25252540 -> %40\nconst p = '/%25252540admin/x';\n"
    benign_findings = _secrets_findings(tmp_path / "b", benign, "scope.ts")
    assert _rule(benign_findings, "SKY-ANALYSIS-INCOMPLETE") == []

    token = "ghp_" + "A7bC9dE2fG4hJ6kL8mN0pQ1rS3tU5vW7xY9z"
    triple = token
    for _ in range(3):
        triple = "".join(f"%{b:02X}" for b in triple.encode("utf-8"))
    deep_findings = _secrets_findings(tmp_path / "d", f'const k = "{triple}";\n', "secret.ts")
    assert _rule(deep_findings, "SKY-ANALYSIS-INCOMPLETE")


def test_short_decoded_layer_still_reports_a_provider_signature(tmp_path):
    token = "ghp_" + "A7bC9dE2fG4hJ6kL8mN0pQ1rS3tU5vW7xY9z"
    double = token
    for _ in range(2):
        double = "".join(f"%{b:02X}" for b in double.encode("utf-8"))
    findings = _secrets_findings(tmp_path, f'const k = "{double}";\n', "secret.ts")
    assert any(item.get("rule_id") != "SKY-ANALYSIS-INCOMPLETE" for item in findings)


def test_every_decoded_provider_signature_is_longer_than_the_short_layer_cutoff():
    from re import _parser as regex_parser

    from skylos.rules import secrets

    shortest = min(
        regex_parser.parse(pattern.pattern, pattern.flags).getwidth()[0]
        for _, pattern in secrets.PROVIDER_PATTERNS
    )
    assert shortest > secrets._MIN_DECODED_SIGNATURE_CHARS
