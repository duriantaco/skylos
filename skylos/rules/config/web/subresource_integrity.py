"""SKY-D422: a public-CDN script or stylesheet loaded without an integrity hash.

Only a URL that names one exact package version on a CDN that serves each
version's files unchanged is reported, so a hash written today keeps
matching. Font and tag-manager services, ranges such as ``@3``, ``latest``,
query strings and relative or first-party URLs are never reported.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from skylos.core.file_discovery import discover_source_files
from skylos.core.inline_directives import directive_ignores
from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.reporting.listing import normalize_rule_ids
from skylos.rules.config.findings import config_finding

RULE = "SKY-D422"
NAME = "Third-party resource without Subresource Integrity"
MAX_FILE_BYTES = 2_000_000
MAX_FILES = 5_000
_SUFFIXES = (".html", ".htm")

_VERSION = r"\d+\.\d+\.\d+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?(?:\+[0-9A-Za-z.-]+)?"
_PACKAGE = r"(?:@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*"
_FILE = r"(?:[^/?#+]+/)*[^/?#+]*[^/?#+.]"
_BOOTSTRAP_PATH = re.compile(rf"/[a-z0-9-]+/{_VERSION}/{_FILE}")
_GOOGLE_PATH = re.compile(rf"/ajax/libs/[A-Za-z0-9._-]+/{_VERSION}/{_FILE}")
# Each path names one published version; npm never lets a version's files
# change, and cdnjs, Google Hosted Libraries, code.jquery.com and
# BootstrapCDN serve released versions only and publish SRI hashes for them.
_IMMUTABLE_CDN_PATHS = {
    "cdnjs.cloudflare.com": _GOOGLE_PATH,
    "ajax.googleapis.com": _GOOGLE_PATH,
    "cdn.jsdelivr.net": re.compile(rf"/npm/{_PACKAGE}@{_VERSION}/{_FILE}"),
    "unpkg.com": re.compile(rf"/{_PACKAGE}@{_VERSION}/{_FILE}"),
    "code.jquery.com": re.compile(
        rf"/(?:jquery-{_VERSION}(?:\.slim)?(?:\.min)?\.js"
        rf"|(?:ui|mobile)/{_VERSION}/{_FILE}"
        rf"|qunit/qunit-{_VERSION}\.(?:js|css)"
        rf"|color/jquery\.color-{_VERSION}(?:\.min)?\.js)"
    ),
    "maxcdn.bootstrapcdn.com": _BOOTSTRAP_PATH,
    "stackpath.bootstrapcdn.com": _BOOTSTRAP_PATH,
    "netdna.bootstrapcdn.com": _BOOTSTRAP_PATH,
}
_SCRIPT = "script"
# Children of these are not loaded with the page.
_INERT_TAGS = frozenset({"template", "noscript"})
_SCRIPT_TYPES = frozenset(
    {
        "",
        "module",
        "text/javascript",
        "application/javascript",
        "text/ecmascript",
        "application/ecmascript",
    }
)
_SKIPPED_DIRS = frozenset(
    {
        "__fixtures__",
        "__tests__",
        "_build",
        "_site",
        "bower_components",
        "build",
        "coverage",
        "dist",
        "external",
        "externals",
        "fixtures",
        "htmlcov",
        "jspm_packages",
        "lcov-report",
        "node_modules",
        "out",
        "playwright-report",
        "spec",
        "storybook-static",
        "target",
        "test",
        "test-results",
        "testdata",
        "tests",
        "third-party",
        "third_party",
        "thirdparty",
        "vendor",
        "vendors",
    }
)
_TEMPLATE_SUFFIXES = frozenset(
    {
        ".ejs",
        ".erb",
        ".handlebars",
        ".hbs",
        ".j2",
        ".jinja",
        ".jinja2",
        ".liquid",
        ".mako",
        ".mustache",
        ".njk",
        ".template",
        ".tmpl",
        ".tpl",
        ".twig",
    }
)
_TEST_NAME = re.compile(r"(?:^|[._-])(?:tests?|spec|specrunner)$|^(?:tests?|spec)[._-]")
# Server-side and build-time template syntax: the served tag may differ.
_TEMPLATE_TEXT = re.compile(
    r"\{\{|\{%|\{#|<%|<\?(?:php|=)|<#(?:if|list|include|import|assign|macro)\b"
    r"|#(?:set|parse|include|foreach)\s*\(|\sth:[a-zA-Z-]+\s*="
)
_TAG_TEMPLATE_TEXT = re.compile(r"\{\{|\{%|<%|<\?|\$\{|#\{|@\{")
# Output of documentation generators, notebooks and plotting libraries: a
# generator meta tag, a generated-file note in a comment, or an export marker.
_GENERATED_TEXT = re.compile(
    r"<meta\b[^>]*\bname\s*=\s*[\"']?generator\b"
    r"|\bjp-Notebook\b|\bnbconvert\b|\bL_NO_TOUCH\b|\bmpld3\b",
    re.IGNORECASE,
)
_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
# A whole page. A fragment may be a framework component template, where
# script tags are dropped, or a partial whose host page is not visible.
_DOCUMENT = re.compile(r"<!doctype\s+html\b|<html[\s>]|<head[\s>]", re.IGNORECASE)
_GENERATED_NOTE = re.compile(
    r"generated\s+by\b|@generated\b|do\s+not\s+edit\b|auto-?generated\b"
    r"|automatically\s+generated\b",
    re.IGNORECASE,
)


def _plain_path(parts) -> bool:
    """No port, credentials, query, fragment, escapes or dot segments."""
    return (
        parts.netloc.lower() == (parts.hostname or "").lower()
        and not parts.query
        and not parts.fragment
        and "%" not in parts.path
        and not any(segment in (".", "..") for segment in parts.path.split("/"))
    )


def _pinned_cdn_url(value: str) -> str | None:
    """The CDN host when ``value`` is an exact-version file on it, else None."""
    url = value.strip()
    if not url.startswith("https://"):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    pattern = _IMMUTABLE_CDN_PATHS.get(host)
    if pattern is None or not _plain_path(parts):
        return None
    return host if pattern.fullmatch(parts.path) else None


def _is_skipped_file(path: Path, root: Path) -> bool:
    try:
        relative = path.relative_to(root)
    except ValueError:
        relative = Path(path.name)
    if any(part.lower() in _SKIPPED_DIRS for part in relative.parts[:-1]):
        return True
    inner = [suffix.lower() for suffix in path.suffixes[:-1]]
    if any(suffix in _TEMPLATE_SUFFIXES for suffix in inner):
        return True
    stem = path.name[: -len(path.suffix)].lower()
    return bool(_TEST_NAME.search(stem))


def _is_hand_written_html(text: str) -> bool:
    if (
        not _DOCUMENT.search(text)
        or _TEMPLATE_TEXT.search(text)
        or _GENERATED_TEXT.search(text)
    ):
        return False
    if any(_GENERATED_NOTE.search(note) for note in _COMMENT.findall(text)):
        return False
    # A large page on one or two lines is minified build output.
    return not (len(text) > 4096 and text.count("\n") < 3)


class _ResourceTags(HTMLParser):
    """Start tags that load a script or stylesheet, outside comments,
    ``<template>`` and ``<noscript>``; HTML comments are kept for ignores."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[int, str, dict[str, str], str]] = []
        self.comments: list[tuple[int, str]] = []
        self._inert = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _INERT_TAGS:
            self._inert += 1
            return
        if self._inert or tag not in (_SCRIPT, "link"):
            return
        names = [name for name, _value in attrs]
        values = {name: value or "" for name, value in attrs}
        if len(set(names)) != len(names):
            return
        self.tags.append(
            (self.getpos()[0], tag, values, self.get_starttag_text() or "")
        )

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag not in _INERT_TAGS:
            self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag in _INERT_TAGS and self._inert:
            self._inert -= 1

    def handle_comment(self, data: str) -> None:
        if "\n" not in data:
            self.comments.append((self.getpos()[0], "#" + data))


def _resource(tag: str, attrs: dict[str, str], raw: str) -> tuple[str, str] | None:
    """``(kind, url)`` for a tag that loads a pinned CDN file with no hash."""
    if _TAG_TEMPLATE_TEXT.search(raw) or any(
        "integrity" in name or not re.fullmatch(r"[a-z][a-z0-9_-]*", name)
        for name in attrs
    ):
        return None
    if tag == _SCRIPT:
        kind, url = _SCRIPT, attrs.get("src", "")
        if attrs.get("type", "").strip().lower() not in _SCRIPT_TYPES:
            return None
    else:
        kind, url = "stylesheet", attrs.get("href", "")
        if "stylesheet" not in attrs.get("rel", "").lower().split():
            return None
    if not url or _pinned_cdn_url(url) is None:
        return None
    return kind, url.strip()


def _is_ignored(line, blanket, by_line, lines) -> bool:
    """A marker on the tag's line, or alone on the line directly above."""
    if line in blanket or RULE in by_line.get(line, ()):
        return True
    above = lines[line - 2].strip() if 2 <= line <= len(lines) + 1 else ""
    return (
        RULE in by_line.get(line - 1, ())
        and above.startswith("<!--")
        and above.endswith("-->")
    )


def _file_findings(path: Path, text: str) -> list[dict[str, Any]] | None:
    parser = _ResourceTags()
    try:
        parser.feed(text)
        parser.close()
    except (AssertionError, ValueError):
        return None
    blanket, by_line = directive_ignores(parser.comments, text.count("\n") + 1)
    lines = text.splitlines()
    findings = []
    for line, tag, attrs, raw in parser.tags:
        found = _resource(tag, attrs, raw)
        if found is None or _is_ignored(line, blanket, by_line, lines):
            continue
        kind, url = found
        host = _pinned_cdn_url(url)
        effect = (
            "the page runs the changed code with full access to it"
            if kind == _SCRIPT
            else "the changed styles can hide, overlay or restyle the page"
        )
        findings.append(
            config_finding(
                rule_id=RULE,
                domain="web",
                provider="html",
                name=NAME,
                message=(
                    f"This {kind} is loaded from {host} at a fixed version without "
                    f"an integrity hash. If that copy is ever altered, {effect}. "
                    'Add integrity="sha384-..." and crossorigin="anonymous".'
                ),
                file=path,
                line=line,
                severity="LOW",
                value=url,
                finding_type="review",
            )
        )
    return findings


def _selected(path: Path, changed, selected_files, selected_dirs) -> bool:
    if changed is not None and path not in changed:
        return False
    if selected_files is None:
        return True
    return path in selected_files or any(
        path.is_relative_to(directory) for directory in selected_dirs
    )


def _selection(scan_paths) -> tuple[set[Path] | None, set[Path]]:
    if scan_paths is None:
        return None, set()
    files: set[Path] = set()
    dirs: set[Path] = set()
    for entry in scan_paths:
        candidate = Path(entry).expanduser()
        if candidate.is_symlink():
            continue
        try:
            candidate = candidate.resolve()
        except (OSError, RuntimeError):
            continue
        if candidate.is_dir():
            dirs.add(candidate)
        elif candidate.is_file():
            files.add(candidate)
    return files, dirs


def _changed_paths(project: Path, changed_files) -> set[Path] | None:
    if changed_files is None:
        return None
    return {
        (Path(p) if Path(p).is_absolute() else project / p).resolve()
        for p in changed_files
    }


def _coverage_gap(path, reason, message):
    return {"file": str(path), "kind": reason, "message": message, "line": 1}


def _report_coverage(
    *, checked, gaps, required, configuration_coverage, analysis_errors
):
    if configuration_coverage is not None:
        configuration_coverage["html_sri"] = {
            "status": "incomplete" if gaps else "complete",
            "evaluation_status": (
                "partial" if gaps else "complete" if checked else "not_applicable"
            ),
            "supported_rules": [RULE],
            "files_read": checked,
            "discovery_errors": gaps,
        }
    if gaps and required and analysis_errors is not None:
        analysis_errors.append(
            {
                **gaps[0],
                "kind": "html_sri_evaluation_incomplete",
                "rule_id": "SKY-ANALYSIS-INCOMPLETE",
                "error_type": "HtmlIntegrityPolicyUnresolved",
                "severity": "HIGH",
                "column": 1,
                "message": f"Required HTML integrity policy {RULE} could not be fully evaluated. "
                f"{gaps[0]['message']}",
                "required_rule": RULE,
            }
        )


def _scan_pages(target, project, changed, selection, exclude_folders):
    candidates = discover_source_files(target, _SUFFIXES, exclude_folders)
    eligible = (
        path
        for path in candidates
        if _selected(path, changed, *selection) and not _is_skipped_file(path, project)
    )
    checked = 0
    findings: list[dict[str, Any]] = []
    gaps = []
    for index, path in enumerate(eligible):
        if index >= MAX_FILES:
            gaps.append(
                _coverage_gap(
                    path,
                    "html_sri_file_budget",
                    f"HTML integrity scan reached its {MAX_FILES:,} file limit",
                )
            )
            break
        source = read_project_text_no_symlink(
            project, path, max_bytes=MAX_FILE_BYTES, encoding="utf-8"
        )
        if source is None:
            gaps.append(
                _coverage_gap(
                    path,
                    "html_sri_read_error",
                    f"HTML could not be read as UTF-8 within the {MAX_FILE_BYTES:,} byte limit",
                )
            )
            continue
        checked += 1
        if not _is_hand_written_html(source):
            continue
        page_findings = _file_findings(path, source)
        if page_findings is None:
            gaps.append(
                _coverage_gap(path, "html_sri_parse_error", "HTML could not be parsed")
            )
        else:
            findings.extend(page_findings)
    return findings, checked, gaps


def scan_subresource_integrity(
    root,
    *,
    changed_files=None,
    ignore=None,
    scan_paths=None,
    exclude_folders=None,
    required_rules=None,
    analysis_errors=None,
    configuration_coverage=None,
) -> list[dict[str, Any]]:
    required = RULE in normalize_rule_ids(required_rules)
    target = Path(root)
    if RULE in (ignore or ()):
        if required:
            _report_coverage(
                checked=0,
                gaps=[_coverage_gap(target, "html_sri_rule_ignored", f"{RULE} is ignored")],
                required=required,
                configuration_coverage=configuration_coverage,
                analysis_errors=analysis_errors,
            )
        return []
    project = (target.parent if target.is_file() else target).resolve()
    findings, checked, gaps = _scan_pages(
        target,
        project,
        _changed_paths(project, changed_files),
        _selection(scan_paths),
        exclude_folders,
    )
    _report_coverage(
        checked=checked,
        gaps=gaps,
        required=required,
        configuration_coverage=configuration_coverage,
        analysis_errors=analysis_errors,
    )
    return findings
