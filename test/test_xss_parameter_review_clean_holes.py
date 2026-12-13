"""HTML a function builds from its own parameters, with no request data shown
to reach it, is a non-blocking review item. A hole that is already safe in
every spot (a number format, ``int(...)``, a constant) cannot carry markup,
so it must not turn that review item into a blocking finding."""

import ast
import textwrap

import pytest

import skylos.rules.danger.danger_web.xss_flow as xss


def _d228(source: str) -> list[tuple[int, str, dict | None]]:
    findings = []
    xss.scan(ast.parse(textwrap.dedent(source)), "app.py", findings)
    return [
        (f["line"], f["severity"], f.get("review_item"))
        for f in findings
        if f["rule_id"] == "SKY-D228"
    ]


REVIEW = {"kind": "unproven_source", "blocking": False}


@pytest.mark.parametrize(
    "clean_hole",
    ["{int(steps)}", "{len(steps)}", "{steps:d}", "{LABEL}", "{3}"],
)
def test_clean_hole_next_to_a_parameter_keeps_the_review_item(clean_hole):
    source = f"""
        LABEL = "steps"


        def meta(gaussians, steps):
            return f'<div class="meta"><span>{{gaussians}} · {clean_hole}</span></div>'
    """
    assert _d228(source) == [(6, "MEDIUM", REVIEW)]


def test_parameter_only_html_is_still_a_review_item():
    source = """
        def meta(gaussians, steps):
            return f'<div><span>{gaussians} · {steps}</span></div>'
    """
    assert _d228(source) == [(3, "MEDIUM", REVIEW)]


@pytest.mark.parametrize(
    "other_hole",
    [
        "{label}",
        "{html.escape(steps)}",
        "{steps.title()}",
    ],
)
def test_unsafe_non_parameter_hole_stays_blocking(other_hole):
    source = f"""
        import html


        def meta(gaussians, steps):
            label = steps.upper()
            return f'<div title="{{gaussians}}"><span>{other_hole}</span></div>'
    """
    rows = _d228(source)
    assert rows and all(severity == "HIGH" for _, severity, _ in rows)


def test_request_data_in_a_clean_hole_does_not_hide_a_request_source():
    source = """
        from flask import request


        def meta(gaussians):
            return f'<div><span>{gaussians} · {int(request.args["n"])}</span></div>'
    """
    rows = _d228(source)
    assert rows and all(severity == "HIGH" for _, severity, _ in rows)


def test_rebound_parameter_stays_blocking():
    source = """
        def meta(gaussians, steps):
            gaussians = gaussians.strip()
            return f'<div><span>{gaussians} · {int(steps)}</span></div>'
    """
    assert [severity for _, severity, _ in _d228(source)] == ["HIGH"]
