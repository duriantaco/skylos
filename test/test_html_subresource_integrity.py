"""SKY-D422: a pinned public-CDN script or stylesheet with no integrity hash.

Only exact versions on CDNs that never change a version's files are judged,
so the fix (a fixed hash) always works. Ranges, ``latest``, font and tag
services, first-party URLs, templates, generated pages and tests stay quiet.
"""

import pytest

from skylos.core.gate_incomplete import analysis_coverage
from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.rules.config import scan_config_files
from skylos.rules.config.web import scan_subresource_integrity, subresource_integrity

HASH = 'integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"'


def _write(root, relative, text):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    assert write_text_no_symlink(path, text.lstrip("\n"), encoding="utf-8")
    return path


def _page(*tags, head="", body=""):
    return (
        "<!doctype html>\n<html>\n<head>\n"
        f"{head}" + "".join(f"  {tag}\n" for tag in tags) + "</head>\n<body>\n"
        f"{body}"
        "</body>\n</html>\n"
    )


def _found(root, **kwargs):
    return [
        (item["file"].removeprefix(str(root)), item["line"], item["value"])
        for item in scan_subresource_integrity(root, **kwargs)
    ]


@pytest.mark.parametrize(
    "tag",
    [
        '<script src="https://cdnjs.cloudflare.com/ajax/libs/gsap/3.12.5/gsap.min.js"></script>',
        '<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>',
        '<script src="https://cdn.jsdelivr.net/npm/@popperjs/core@2.11.8/dist/umd/popper.min.js"></script>',
        '<script src="https://unpkg.com/react@18.2.0/umd/react.production.min.js"></script>',
        '<script src="https://unpkg.com/@lit/reactive-element@2.0.4/reactive-element.js" type="module"></script>',
        '<script src="https://code.jquery.com/jquery-3.7.1.min.js"></script>',
        '<script src="https://code.jquery.com/ui/1.13.2/jquery-ui.min.js"></script>',
        '<script src="https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js"></script>',
        '<link rel="stylesheet" href="https://stackpath.bootstrapcdn.com/bootstrap/4.5.2/css/bootstrap.min.css">',
        '<link href="https://maxcdn.bootstrapcdn.com/font-awesome/4.7.0/css/font-awesome.min.css" rel="stylesheet" />',
        '<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css" crossorigin="anonymous">',
        '<script src="https://cdn.jsdelivr.net/npm/alpinejs@3.13.3/dist/cdn.min.js" defer></script>',
    ],
)
def test_pinned_cdn_file_without_integrity_is_reported(tmp_path, tag):
    _write(tmp_path, "site/index.html", _page(tag))

    findings = scan_subresource_integrity(tmp_path)

    assert [(item["line"], item["rule_id"], item["severity"]) for item in findings] == [
        (4, "SKY-D422", "LOW")
    ]
    assert findings[0]["value"] in tag


@pytest.mark.parametrize(
    "tag",
    [
        f'<script src="https://cdnjs.cloudflare.com/ajax/libs/gsap/3.12.5/gsap.min.js" {HASH} crossorigin="anonymous"></script>',
        f'<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" {HASH} crossorigin="anonymous">',
        '<script src="https://cdn.jsdelivr.net/npm/vue@3/dist/vue.global.js"></script>',
        '<script src="https://cdn.jsdelivr.net/npm/vue@3.4/dist/vue.global.js"></script>',
        '<script src="https://cdn.jsdelivr.net/npm/vue@latest/dist/vue.global.js"></script>',
        '<script src="https://cdn.jsdelivr.net/npm/vue@^3.4.0/dist/vue.global.js"></script>',
        '<script src="https://cdn.jsdelivr.net/npm/vue/dist/vue.global.js"></script>',
        '<script src="https://unpkg.com/htmx.org"></script>',
        '<script src="https://unpkg.com/lit@3.1.0/index.js?module" type="module"></script>',
        '<script type="module" src="https://cdn.jsdelivr.net/npm/lit@3.1.0/+esm"></script>',
        '<script src="https://cdn.jsdelivr.net/gh/user/repo@1.0.0/dist/app.js"></script>',
        '<script src="https://cdn.jsdelivr.net/combine/npm/a@1.0.0,npm/b@2.0.0"></script>',
        '<script src="https://code.jquery.com/jquery-latest.min.js"></script>',
        '<script src="https://code.jquery.com/jquery-git.js"></script>',
        '<script src="https://ajax.googleapis.com/ajax/libs/jquery/1/jquery.min.js"></script>',
        '<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;700&display=swap" rel="stylesheet">',
        '<script async src="https://www.googletagmanager.com/gtag/js?id=G-XXXXXXX"></script>',
        '<script src="https://www.google-analytics.com/analytics.js"></script>',
        '<script src="https://js.stripe.com/v3/"></script>',
        '<script src="https://static.cloudflareinsights.com/beacon.min.js" defer></script>',
        '<script src="http://cdnjs.cloudflare.com/ajax/libs/gsap/3.12.5/gsap.min.js"></script>',
        '<script src="//cdnjs.cloudflare.com/ajax/libs/gsap/3.12.5/gsap.min.js"></script>',
        '<script src="/static/js/app.js"></script>',
        '<script src="vendor/jquery-3.7.1.min.js"></script>',
        '<script src="https://example.com/ajax/libs/gsap/3.12.5/gsap.min.js"></script>',
        '<script src="https://cdnjs.cloudflare.com:8443/ajax/libs/gsap/3.12.5/gsap.min.js"></script>',
        '<script>console.log("<script src=https://unpkg.com/react@18.2.0/umd/react.js>")</script>',
        '<script type="text/template" src="https://unpkg.com/react@18.2.0/umd/react.js"></script>',
        '<link rel="preload" as="script" href="https://unpkg.com/react@18.2.0/umd/react.js">',
        '<link rel="icon" href="https://unpkg.com/some-icons@1.0.0/favicon.ico">',
        '<!-- <script src="https://unpkg.com/react@18.2.0/umd/react.js"></script> -->',
        '<!--[if lt IE 9]><script src="https://cdnjs.cloudflare.com/ajax/libs/html5shiv/3.7.3/html5shiv.min.js"></script><![endif]-->',
        '<template><script src="https://unpkg.com/react@18.2.0/umd/react.js"></script></template>',
        '<noscript><link rel="stylesheet" href="https://unpkg.com/a@1.0.0/a.css"></noscript>',
        '<script :src="cdn" src="https://unpkg.com/react@18.2.0/umd/react.js"></script>',
        '<script src="https://unpkg.com/react@18.2.0/umd/react.js" :integrity="sri"></script>',
        '<script src="https://unpkg.com/react@${version}/umd/react.js"></script>',
    ],
)
def test_lookalikes_are_not_reported(tmp_path, tag):
    _write(tmp_path, "site/index.html", _page(tag))

    assert _found(tmp_path) == []


@pytest.mark.parametrize(
    "page",
    [
        _page(
            '<script src="https://unpkg.com/react@18.2.0/umd/react.js"></script>',
            body="<p>{{ user.name }}</p>\n",
        ),
        _page(
            '<script src="https://unpkg.com/react@18.2.0/umd/react.js"></script>',
            body="{% block content %}{% endblock %}\n",
        ),
        _page(
            '<script src="https://unpkg.com/react@18.2.0/umd/react.js"></script>',
            body="<% if (user) { %><p>hi</p><% } %>\n",
        ),
        _page(
            '<script src="https://unpkg.com/react@18.2.0/umd/react.js"></script>',
            body="<?php echo $title; ?>\n",
        ),
        _page(
            '<script src="https://unpkg.com/react@18.2.0/umd/react.js"></script>',
            body='<p th:text="${name}">x</p>\n',
        ),
        _page(
            '<script src="https://unpkg.com/react@18.2.0/umd/react.js"></script>',
            head='  <meta name="generator" content="Hugo 0.121.0">\n',
        ),
        _page(
            '<script src="https://unpkg.com/react@18.2.0/umd/react.js"></script>',
            head="  <!-- Generated by javadoc (17) -->\n",
        ),
        _page(
            '<script src="https://cdnjs.cloudflare.com/ajax/libs/require.js/2.1.10/require.min.js"></script>',
            body='<div class="jp-Notebook">\n</div>\n',
        ),
        "<html><head>"
        + '<script src="https://unpkg.com/react@18.2.0/umd/react.js"></script>'
        + "x" * 5000
        + "</head></html>",
        '<div class="card">\n  <script src="https://unpkg.com/react@18.2.0/umd/react.js"></script>\n</div>\n',
        '<link rel="stylesheet" href="https://unpkg.com/a@1.0.0/a.css">\n<section>hi</section>\n',
    ],
)
def test_templates_and_generated_pages_are_not_reported(tmp_path, page):
    _write(tmp_path, "site/index.html", page)

    assert _found(tmp_path) == []


def test_visible_text_about_generation_does_not_hide_a_hand_written_page(tmp_path):
    _write(
        tmp_path,
        "index.html",
        _page(
            '<script src="https://unpkg.com/react@18.2.0/umd/react.js"></script>',
            body="<p>Every image here was generated by our engine.</p>\n",
        ),
    )

    assert [line for _file, line, _value in _found(tmp_path)] == [4]


@pytest.mark.parametrize(
    "relative",
    [
        "test/index.html",
        "tests/runner.html",
        "src/__tests__/page.html",
        "spec/SpecRunner.html",
        "testdata/page.html",
        "fixtures/page.html",
        "vendor/swagger/index.html",
        "third_party/lib/demo.html",
        "bower_components/lib/index.html",
        "dist/index.html",
        "build/index.html",
        "_site/index.html",
        "docs/_build/html/index.html",
        "htmlcov/index.html",
        "coverage/lcov-report/index.html",
        "site/test.html",
        "site/page.test.html",
        "site/SpecRunner.html",
        "templates/base.tmpl.html",
        "templates/page.jinja.html",
    ],
)
def test_tests_vendored_output_and_template_files_are_not_reported(tmp_path, relative):
    _write(
        tmp_path,
        relative,
        _page('<script src="https://unpkg.com/react@18.2.0/umd/react.js"></script>'),
    )

    assert _found(tmp_path) == []


def test_each_tag_is_reported_at_its_own_line(tmp_path):
    _write(
        tmp_path,
        "index.html",
        _page(
            '<link rel="stylesheet"\n'
            '        href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css">',
            '<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>',
            '<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>',
        ),
    )

    assert [line for _file, line, _value in _found(tmp_path)] == [4, 6, 7]


def test_inline_and_project_ignores_apply(tmp_path):
    _write(
        tmp_path,
        "index.html",
        _page(
            "<!-- skylos: ignore[SKY-D422] the page is only served on the intranet -->",
            '<script src="https://unpkg.com/react@18.2.0/umd/react.js"></script>',
            '<script src="https://unpkg.com/react-dom@18.2.0/umd/react-dom.js"></script> <!-- skylos: ignore[SKY-D422] -->',
            '<script src="https://unpkg.com/scheduler@0.23.0/umd/scheduler.js"></script>',
        ),
    )

    assert [line for _file, line, _value in _found(tmp_path)] == [7]
    assert _found(tmp_path, ignore={"SKY-D422"}) == []


def test_changed_files_and_selected_paths_limit_the_scan(tmp_path):
    tag = '<script src="https://unpkg.com/react@18.2.0/umd/react.js"></script>'
    _write(tmp_path, "a/index.html", _page(tag))
    _write(tmp_path, "b/index.html", _page(tag))

    assert [
        file for file, _line, _value in _found(tmp_path, changed_files={"b/index.html"})
    ] == ["/b/index.html"]
    assert [
        file
        for file, _line, _value in _found(tmp_path, scan_paths=[str(tmp_path / "a")])
    ] == ["/a/index.html"]


def test_config_scan_reports_the_rule(tmp_path):
    _write(
        tmp_path,
        "index.html",
        _page('<script src="https://unpkg.com/react@18.2.0/umd/react.js"></script>'),
    )

    assert [item["rule_id"] for item in scan_config_files(tmp_path)] == ["SKY-D422"]


@pytest.mark.parametrize("scope", ["diff", "directory", "excluded"])
def test_file_budget_counts_only_eligible_paths(tmp_path, monkeypatch, scope):
    _write(tmp_path, "a/index.html", _page())
    _write(tmp_path, "a/test/page.html", _page())
    selected = _write(
        tmp_path,
        "b/index.html",
        _page('<script src="https://unpkg.com/react@18.2.0/umd/react.js"></script>'),
    )
    # Known fixture paths never use the budget, including in a full scan.
    _write(tmp_path, "aa/fixtures/page.html", _page())
    monkeypatch.setattr(subresource_integrity, "MAX_FILES", 1)
    scopes = {
        "diff": {"changed_files": {"b/index.html"}},
        "directory": {"scan_paths": [str(tmp_path / "b")]},
        "excluded": {"exclude_folders": ["a"]},
    }
    errors = []
    coverage = {}
    findings = scan_config_files(
        tmp_path,
        required_rules=["SKY-D422"],
        analysis_errors=errors,
        configuration_coverage=coverage,
        **scopes[scope],
    )

    assert [finding["file"] for finding in findings] == [str(selected)]
    assert errors == []
    assert coverage["html_sri"]["status"] == "complete"
    assert coverage["html_sri"]["files_read"] == 1


@pytest.mark.parametrize(
    ("required", "skipped_by", "kind"),
    [
        ("SKY-D422", "file budget", "html_sri_file_budget"),
        ("SKY-D409", "file budget", "html_sri_file_budget"),
        ("SKY-D422", "byte budget", "html_sri_read_error"),
    ],
)
def test_scan_records_unchecked_files_for_the_scoped_rule(
    tmp_path, monkeypatch, required, skipped_by, kind
):
    _write(tmp_path, "a/index.html", _page())
    _write(tmp_path, "b/index.html", _page(body="A page with more content."))
    limit = "MAX_FILES" if skipped_by == "file budget" else "MAX_FILE_BYTES"
    monkeypatch.setattr(
        subresource_integrity, limit, 1 if skipped_by == "file budget" else len(_page())
    )
    errors = []
    coverage = {}

    assert scan_config_files(
        tmp_path,
        required_rules=[required],
        analysis_errors=errors,
        configuration_coverage=coverage,
    ) == []
    assert coverage["html_sri"]["status"] == "incomplete"
    assert [row["kind"] for row in coverage["html_sri"]["discovery_errors"]] == [kind]
    assert [row["required_rule"] for row in errors] == (
        ["SKY-D422"] if required == "SKY-D422" else []
    )
    if required == "SKY-D409":
        summary = {"configuration_coverage": coverage}
        result = {"analysis_summary": summary, "analysis_errors": errors}
        assert analysis_coverage(result).status == "partial"
        assert analysis_coverage(result, require_complete=True).status == "incomplete"
        summary["selected_rules"] = [required]
        assert analysis_coverage(result, strict=True).status == "complete"


def test_html_parser_failure_records_incomplete_coverage(tmp_path, monkeypatch):
    _write(tmp_path, "index.html", _page())

    def cannot_parse(_parser, _source):
        raise ValueError("parser failure")

    monkeypatch.setattr(subresource_integrity._ResourceTags, "feed", cannot_parse)
    coverage = {}
    assert scan_subresource_integrity(tmp_path, configuration_coverage=coverage) == []
    assert coverage["html_sri"]["status"] == "incomplete"
    assert [row["kind"] for row in coverage["html_sri"]["discovery_errors"]] == [
        "html_sri_parse_error"
    ]
