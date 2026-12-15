"""SKY-S101: a site-verification code is published in the page's HTML so a
search engine can confirm who owns the site. It stays a finding and a gate
failure, with evidence that keeps it off the default list, in both the
secrets scanner and the TS/JS literal check."""

import base64
import hashlib

import pytest

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.reporting.listing import is_demoted_secret
from skylos.rules.secrets import scan_ctx
from skylos.visitors.languages.typescript import scan_typescript_file

CODE = (
    base64.urlsafe_b64encode(
        hashlib.sha256(b"public site verification fixture").digest()
    )
    .decode()
    .rstrip("=")
)


def _secret_findings(source, path="app/layout.tsx"):
    return [
        finding
        for finding in scan_ctx(
            {"relpath": path, "lines": source.splitlines(True), "tree": None},
            ignore_tests=False,
        )
        if finding["rule_id"] == "SKY-S101"
    ]


def _literal_findings(tmp_path, source):
    write_text_no_symlink(tmp_path / "package.json", "{}\n", encoding="utf-8")
    path = tmp_path / "app" / "layout.tsx"
    path.parent.mkdir(parents=True, exist_ok=True)
    assert write_text_no_symlink(path, source, encoding="utf-8")
    return [
        finding
        for finding in scan_typescript_file(str(path))[7]
        if finding["rule_id"] == "SKY-S101"
    ]


_METADATA = (
    "export const metadata = {\n"
    "  title: 'Site',\n"
    "  verification: {\n"
    f"    google: '{CODE}',\n"
    "  },\n"
    "};\n"
)


def test_metadata_verification_code_is_kept_off_the_list(tmp_path):
    (finding,) = _secret_findings(_METADATA)
    assert is_demoted_secret(finding)
    (literal,) = _literal_findings(tmp_path, _METADATA)
    assert is_demoted_secret(literal)


@pytest.mark.parametrize(
    "name",
    ["google-site-verification", "facebook-domain-verification", "msvalidate.01"],
)
def test_named_verification_code_is_kept_off_the_list(name):
    (finding,) = _secret_findings(f'  "{name}": "{CODE}"\n', "config/site.json")
    assert is_demoted_secret(finding)


@pytest.mark.parametrize(
    "source",
    [
        (
            "export const config = {\n  verification: {\n"
            f"    secret: '{CODE}',\n  }},\n}};\n"
        ),
        f"export const config = {{\n  google: '{CODE}',\n}};\n",
        (
            "export const config = {\n  verification: { google: 'a' },\n"
            f"  upstream: '{CODE}',\n}};\n"
        ),
    ],
    ids=["credential_name", "no_verification_object", "after_closed_object"],
)
def test_other_values_stay_listed(tmp_path, source):
    findings = _secret_findings(source) + _literal_findings(tmp_path, source)
    assert findings
    assert not any(is_demoted_secret(finding) for finding in findings)


@pytest.mark.parametrize(
    "source",
    [
        f"const config = {{ verification: {{ google: '{CODE}' }} }};",
        f"/* google-site-verification */ const serviceCredentialValue = '{CODE}';",
        f"const details = {{ not_google_site_verification: '{CODE}' }};",
        f"export const metadata = {{ verification: {{ custom: '{CODE}' }} }};",
        (
            "export const metadata = {\n"
            '  title: ", verification: {",\n'
            f"  google: '{CODE}',\n"
            "};\n"
        ),
        (
            "export const metadata = {\n"
            "  /*, verification: { */\n"
            f"  google: '{CODE}',\n"
            "};\n"
        ),
        f'const apiKey = {{ "google-site-verification": "{CODE}" }};\n',
    ],
)
def test_nearby_verification_text_is_not_evidence(tmp_path, source):
    findings = _secret_findings(source) + _literal_findings(tmp_path, source)
    assert findings
    assert not any(is_demoted_secret(finding) for finding in findings)
