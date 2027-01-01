"""Shared coverage helpers for package-registry dependency checks."""

from __future__ import annotations

import urllib.error
import urllib.request
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlsplit

DEPENDENCY_REGISTRY_CHECK_ID = "dependency_registry_verification"
DEPENDENCY_REGISTRY_RULE_IDS = frozenset({"SKY-D222", "SKY-D223", "SKY-D225"})
REGISTRY_UNREACHABLE_KEY = "registry_unreachable"
_ORIG_URLOPEN = urllib.request.urlopen
REGISTRY_LABELS = {
    "pypi": "PyPI",
    "npm": "npm",
    "go": "Go module proxy",
}
_REGISTRY_LANGUAGES = {
    "pypi": "python",
    "npm": "javascript",
    "go": "go",
}
_MAX_LISTED_ITEMS = 25


def _non_empty_strings(values: Any) -> list[str]:
    if not isinstance(values, (list, tuple, set, frozenset)):
        return []
    return [str(item) for item in values if isinstance(item, str) and item]


def _positive_count(value: Any, fallback: int) -> int:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return fallback


def _allowed_https_host(url: str, allowed_hosts: frozenset[str]) -> str | None:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if (
        parsed.scheme != "https"
        or parsed.hostname not in allowed_hosts
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
    ):
        return None
    return parsed.hostname


def _is_stdlib_urlopen(fn: Any) -> bool:
    return (
        fn is _ORIG_URLOPEN
        and getattr(fn, "__module__", None) == "urllib.request"
        and getattr(fn, "__qualname__", None) == "urlopen"
    )


class _RegistryRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_hosts: frozenset[str]):
        super().__init__()
        self._allowed_hosts = allowed_hosts

    def redirect_request(self, req, *args, **kwargs):
        newurl = kwargs.get("newurl")
        if newurl is None and len(args) >= 5:
            newurl = args[4]
        expected_host = _allowed_https_host(req.full_url, self._allowed_hosts)
        if (
            expected_host is None
            or not isinstance(newurl, str)
            or _allowed_https_host(newurl, self._allowed_hosts) != expected_host
        ):
            raise urllib.error.URLError("registry redirect changed host")
        return super().redirect_request(req, *args, **kwargs)


def open_registry_url(
    http_request: urllib.request.Request,
    *,
    allowed_hosts: frozenset[str],
    timeout: int = 5,
):
    """Open an HTTPS registry URL while rejecting cross-host redirects."""
    expected_host = _allowed_https_host(http_request.full_url, allowed_hosts)
    if expected_host is None:
        raise ValueError("Registry URL host is not allowed")
    opener_fn = urllib.request.urlopen
    if _is_stdlib_urlopen(opener_fn):
        response = urllib.request.build_opener(  # skylos: ignore[SKY-D324,SKY-D325] OpenerDirector.open performs HTTPS I/O (not filesystem I/O); redirects stay on allowed_hosts
            _RegistryRedirectHandler(allowed_hosts)
        ).open(http_request, timeout=timeout)
    else:
        response = opener_fn(  # skylos: ignore[SKY-D216] host validated against allowed_hosts
            http_request, timeout=timeout
        )
    final_url = getattr(response, "geturl", None)
    landed = final_url() if callable(final_url) else None
    if (
        isinstance(landed, str)
        and landed
        and _allowed_https_host(landed, allowed_hosts) != expected_host
    ):
        close = getattr(response, "close", None)
        if callable(close):
            close()
        raise urllib.error.URLError("registry redirect landed on untrusted host")
    return response


def response_http_status(response: Any) -> int:
    """Return an HTTP response's integer status code, defaulting to 200."""
    status = getattr(response, "status", None)
    if isinstance(status, int) and not isinstance(status, bool):
        return status
    getcode = getattr(response, "getcode", None)
    code = getcode() if callable(getcode) else None
    if isinstance(code, int) and not isinstance(code, bool):
        return code
    return 200


def dependency_registry_error_check(
    *,
    languages: Iterable[str] = (),
    applicable_files: int = 0,
) -> dict[str, Any]:
    """Build an incomplete ``ai_verification`` check when the scanner crashes."""
    return {
        "id": DEPENDENCY_REGISTRY_CHECK_ID,
        "status": "skipped",
        "outcome": "incomplete",
        "scope": "public_package_registry",
        "languages": sorted({str(lang) for lang in languages if lang}),
        "applicable_files": max(0, int(applicable_files)),
        "raw_imports": 0,
        "references": 0,
        "checked_references": 0,
        "verified_references": 0,
        "skipped_references": 1,
        "finding_count": 0,
        "reasons": [{"code": "detector_error", "count": 1}],
    }


def format_registry_names(registries: Iterable[str]) -> str:
    """Render registry identifiers as human-readable names."""
    labels: list[str] = []
    for item in registries:
        key = str(item or "").strip().lower()
        if not key:
            continue
        label = REGISTRY_LABELS.get(key, key)
        if label not in labels:
            labels.append(label)
    if not labels:
        return "the package registry"
    if len(labels) == 1:
        return labels[0]
    if len(labels) == 2:
        return f"{labels[0]} and {labels[1]}"
    return ", ".join(labels[:-1]) + f", and {labels[-1]}"


def dependency_registry_summary_text(
    registries: Iterable[str],
    unverified_count: int = 0,
) -> str:
    """Short plain-language reason for a failed registry lookup."""
    registry_text = format_registry_names(registries)
    count = _positive_count(unverified_count, 0)
    if not count:
        return f"could not reach {registry_text}"
    noun = "package" if count == 1 else "packages"
    return f"could not reach {registry_text} to verify {count} {noun}"


def _manifest_unverified_label(entry: Mapping[str, Any]) -> str:
    name = str(entry.get("name") or "").strip()
    version = str(entry.get("version") or "").strip()
    if name and version:
        return f"{name}=={version}"
    return name


def _collect_python_registry_notes(
    dep_findings: Any,
    project_ignore: frozenset[str] | set[str],
) -> tuple[set[str], set[str], set[str], bool]:
    unverified: set[str] = set()
    registries: set[str] = set()
    registry_unverified: set[str] = set()
    if dep_findings is None:
        return unverified, registries, registry_unverified, False

    raw_unverified = getattr(dep_findings, "unverified_imports", None)
    if isinstance(raw_unverified, Mapping):
        unverified.update(str(name) for name in raw_unverified if name)

    unreachable = bool(
        getattr(dep_findings, REGISTRY_UNREACHABLE_KEY, False)
        and "SKY-D222" not in project_ignore
    )
    if unreachable:
        registries.add("pypi")
        for name in _non_empty_strings(getattr(dep_findings, "registry_unverified", ())):
            registry_unverified.add(name)
            unverified.add(name)
    return unverified, registries, registry_unverified, unreachable


def _collect_manifest_registry_notes(
    manifest_findings: Any,
    project_ignore: frozenset[str] | set[str],
) -> tuple[set[str], set[str], bool]:
    if (
        manifest_findings is None
        or {"SKY-D222", "SKY-D225"} <= set(project_ignore)
        or not getattr(manifest_findings, REGISTRY_UNREACHABLE_KEY, False)
    ):
        return set(), set(), False

    registries = {
        item.lower()
        for item in _non_empty_strings(
            getattr(manifest_findings, "registries_unreachable", ())
        )
    }
    raw_entries = getattr(manifest_findings, "unverified_dependencies", ()) or ()
    labels = {
        label
        for entry in raw_entries
        if isinstance(entry, Mapping)
        for label in (_manifest_unverified_label(entry),)
        if label
    }
    return registries, labels, True


def build_dependency_import_notes(
    dep_findings: Any = None,
    manifest_findings: Any = None,
    *,
    project_ignore: frozenset[str] | set[str] = frozenset(),
) -> dict[str, Any] | None:
    """Build ``analysis_summary.dependency_imports`` from import and manifest scans."""
    unverified, registries, registry_unverified, py_unreachable = (
        _collect_python_registry_notes(dep_findings, project_ignore)
    )
    m_registries, m_unverified, manifest_unreachable = (
        _collect_manifest_registry_notes(manifest_findings, project_ignore)
    )
    registries |= m_registries
    registry_unverified |= m_unverified
    unverified |= m_unverified
    unreachable = py_unreachable or manifest_unreachable

    if not unverified and not unreachable:
        return None

    notes: dict[str, Any] = {
        "unverified_import_count": len(unverified),
        "unverified_imports": sorted(unverified)[:_MAX_LISTED_ITEMS],
    }
    if unreachable:
        notes[REGISTRY_UNREACHABLE_KEY] = True
        notes["registries_unreachable"] = sorted(registries)
        notes["registry_unverified_count"] = len(registry_unverified)
        notes["registry_unverified"] = sorted(registry_unverified)[:_MAX_LISTED_ITEMS]
    return notes


def _languages_for_registries(registries: Iterable[str]) -> list[str]:
    return sorted(
        {
            _REGISTRY_LANGUAGES[reg.lower()]
            for reg in registries
            if reg.lower() in _REGISTRY_LANGUAGES
        }
    )


def dependency_registry_verification_check(
    notes: Mapping[str, Any] | None,
    *,
    applicable_files: int = 0,
) -> dict[str, Any] | None:
    """Build an ``ai_verification`` check record when registry lookup failed."""
    if (
        not isinstance(notes, Mapping)
        or notes.get(REGISTRY_UNREACHABLE_KEY) is not True
    ):
        return None
    registries = _non_empty_strings(notes.get("registries_unreachable"))
    unverified = _non_empty_strings(notes.get("registry_unverified"))
    count = _positive_count(
        notes.get("registry_unverified_count"), max(1, len(unverified))
    )
    return {
        "id": DEPENDENCY_REGISTRY_CHECK_ID,
        "status": "skipped",
        "outcome": "incomplete",
        "scope": "public_package_registry",
        "languages": _languages_for_registries(registries),
        "applicable_files": max(0, int(applicable_files)),
        "raw_imports": count,
        "references": count,
        "checked_references": 0,
        "verified_references": 0,
        "skipped_references": count,
        "finding_count": 0,
        "registries_unreachable": registries,
        "unverified_packages": unverified[:_MAX_LISTED_ITEMS],
        "reasons": [{"code": REGISTRY_UNREACHABLE_KEY, "count": count}],
    }
