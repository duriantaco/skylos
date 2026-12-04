"""Generic high-entropy secrets: public digests, URLs and paths are not keys.

Each "not reported" case was a CRITICAL SKY-S101 finding before this change
(mozilla/pontoon: CSP script hashes in settings, a schema URL in an XML
header). The "still reported" cases pin the same shapes when they do carry a
credential.
"""

import pytest

from skylos.rules import secret_shapes
from skylos.rules.secrets import scan_ctx

TOKEN = "8k2Lm9-Qp4Rs7Tv1Wx6Ya3Bc5De0Fg2HzQx_7Nw"
GITHUB_TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
CSP_SHA256 = "sha256-fDsgbzHC0sNuBdM4W91nXVccgFLwIDkl197QEca/Cl4="
SRI_SHA384 = "sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"
SRI_SHA512 = (
    "sha512-qpw27gry1OuFb8xBSLkubCN12fvvzX68xMU+3hvGeOqMWyL3Pi0jEDWMSkyZBYyvIG"
    "0Bgx5Cg2BN1exHl33tIA=="
)
SCHEMA_URL = (
    "https://raw.githubusercontent.com/LTAC-Global/TBX-Basic_dialect/master/"
    "DCA/TBXcoreStructV03_TBX-Basic_integrated.rng"
)


def _scan(source: str, relpath: str):
    return list(
        scan_ctx({"relpath": relpath, "lines": source.splitlines(True), "tree": None})
    )


def _secrets(source: str, relpath: str = "app.py"):
    return [
        finding
        for finding in _scan(source, relpath)
        if finding["rule_id"] in {"SKY-S101", "SKY-S102"}
    ]


@pytest.mark.parametrize(
    ("relpath", "source"),
    [
        # CSP source hashes in a Django settings tuple (pontoon).
        ("settings.py", f"    \"'{CSP_SHA256}'\",\n"),
        ("app.py", f"CSP = \"script-src 'self' '{SRI_SHA384}'\"\n"),
        # Subresource integrity, quoted or not, as a value or an attribute.
        ("deploy.yaml", f"integrity: {SRI_SHA512}\n"),
        ("src/app.js", f'const integrity = "{SRI_SHA384}";\n'),
        ("src/App.tsx", f'<script src="/x.js" integrity="{SRI_SHA384}" />\n'),
        ("config.json", '{"integrity": "' + SRI_SHA512 + '"}\n'),
    ],
)
def test_csp_and_sri_hashes_are_not_secrets(relpath, source):
    assert _secrets(source, relpath) == []


@pytest.mark.parametrize(
    ("relpath", "source"),
    [
        # An XML schema URL whose last path segment is high-entropy (pontoon).
        ("utils.py", f'yield f"""<?xml-model href="{SCHEMA_URL}" type="x"?>\n'),
        ("app.py", f'u = "https://cdn.acme.io/app.js?v={TOKEN}"\n'),
        ("app.py", f'u = "https://{TOKEN}.cdn.acme.io/app.js"\n'),
        ("app.py", f'p = "/srv/data/{TOKEN}/out.txt"\n'),
        ("app.py", f'p = "templates/emails/{TOKEN}.html"\n'),
        ("app.py", f'p = "C:\\\\data\\\\{TOKEN}\\\\model.bin"\n'),
        # A file path or a credential-free URL assigned to a secret-sounding name.
        (
            "app.py",
            (
                "GOOGLE_APPLICATION_CREDENTIALS = "
                '"/home/ci/.config/gcloud/application_default_credentials.json"\n'
            ),
        ),
        (
            "app.py",
            'ACCESS_TOKEN = "https://login.acme.io/oauth2/v1/token/introspect-path"\n',
        ),
        # Go test files hold fixture tokens, like Python and JS tests.
        ("pkg/client_test.go", f'const token = "{TOKEN}"\n'),
    ],
)
def test_urls_and_file_paths_are_not_secrets(relpath, source):
    assert _secrets(source, relpath) == []


@pytest.mark.parametrize(
    ("relpath", "source"),
    [
        ("settings.py", f'SECRET_KEY = "{TOKEN}"\n'),
        ("app.py", f'DB = "postgres://admin:{TOKEN}@db.acme.io:5432/app"\n'),
        ("app.py", f'U = "https://deploy:{TOKEN}@git.acme.io/repo.git"\n'),
        # Signed URLs: the signature parameter is the credential.
        (
            "app.py",
            f'u = "https://acct.blob.core.windows.net/c/f?sv=2020-08-04&sig={TOKEN}"\n',
        ),
        (
            "app.py",
            (
                'u = "https://b.s3.amazonaws.com/f?X-Amz-Expires=60'
                f'&X-Amz-Signature={TOKEN}"\n'
            ),
        ),
        ("app.py", f'u = "https://api.acme.io/v1/items?api_key={TOKEN}"\n'),
        ("app.py", f'r = "https://app.acme.io/cb#access_token={TOKEN}"\n'),
        # Tokens carried in a webhook or bot path.
        ("app.py", f'u = "https://discord.com/api/webhooks/1234567/{TOKEN}"\n'),
        ("app.py", f'u = "https://api.telegram.org/bot123456:{TOKEN}/sendMessage"\n'),
        # A secret-named capability link, and a digest-shaped session value.
        ("app.py", f'SHARE_SECRET = "https://files.acme.io/s/{TOKEN}"\n'),
        ("app.py", f'session_id = "{SRI_SHA512}"\n'),
        # Lookalikes: slashes without a path shape, malformed digests.
        ("app.py", f'blob = "ab/{TOKEN}"\n'),
        ("app.py", f'blob = "/{TOKEN}"\n'),
        ("app.py", 'h = "sha512-AbCdEfGh1234567890AbCdEfGh1234567890AABB"\n'),
    ],
)
def test_real_secrets_in_the_same_shapes_are_still_found(relpath, source):
    findings = _secrets(source, relpath)
    assert [finding["provider"] for finding in findings] == ["generic"], findings


@pytest.mark.parametrize(
    ("relpath", "source"),
    [
        ("app.py", f'u = "https://x.acme.io/hooks/{GITHUB_TOKEN}"\n'),
        ("app.py", f'p = "/srv/keys/{GITHUB_TOKEN}.txt"\n'),
        ("pkg/client_test.go", f'const key = "{GITHUB_TOKEN}"\n'),
    ],
)
def test_provider_secrets_in_urls_paths_and_go_tests_are_unchanged(relpath, source):
    assert [finding["provider"] for finding in _secrets(source, relpath)] == ["github"]


def test_url_credential_in_url_with_password_keeps_its_own_finding():
    source = 'DSN = "postgres://admin:hunter2-but-longer@db.acme.io/app"\n'
    providers = {finding["provider"] for finding in _secrets(source)}
    assert "url_credentials" in providers


@pytest.mark.parametrize(
    ("source", "severity"),
    [
        # Named secrets stay CRITICAL.
        (f'SECRET_KEY = "{TOKEN}"\n', "CRITICAL"),
        (f"api_key: {TOKEN}\n", "CRITICAL"),
        (f'headers = {{"Authorization": "{TOKEN}"}}\n', "CRITICAL"),
        (f'u = "https://acct.blob.core.windows.net/c/f?sig={TOKEN}"\n', "CRITICAL"),
        (f'DB = "postgres://admin:{TOKEN}@db.acme.io/app"\n', "CRITICAL"),
        # Randomness alone is an unverified lead.
        (f'value = "{TOKEN}"\n', "HIGH"),
        (f"    ({TOKEN!r}, 3),\n", "HIGH"),
    ],
)
def test_generic_severity_depends_on_a_secret_like_name(source, severity):
    findings = _secrets(source, "config.yaml" if ": " in source[:12] else "app.py")
    assert [finding["severity"] for finding in findings] == [severity], findings
    if severity == "HIGH":
        assert findings[0]["severity_reason"] == "no_secret_name"


def test_public_location_helpers():
    line = f'href="{SCHEMA_URL}"'
    start = line.index("TBXcore")
    end = start + len("TBXcoreStructV03_TBX-Basic_integrated")
    assert secret_shapes.in_public_location(line, start, end)
    assert not secret_shapes.in_url_credential(line, start, end)
    assert secret_shapes.is_public_url_value("https://acme.io/a/b?v=1")
    assert not secret_shapes.is_public_url_value("https://u:p@acme.io/a")
    assert not secret_shapes.is_public_url_value("https://acme.io/a?token=x")
    assert secret_shapes.is_file_path_value("./config/service.json")
    assert not secret_shapes.is_file_path_value(TOKEN)
    assert not secret_shapes.is_file_path_value(f"ab+c/{TOKEN}=")


@pytest.mark.parametrize(
    ("relpath", "source"),
    [
        # Root-relative, dot-relative, single-segment, and OpenAPI JSON-Pointer doc anchors.
        (
            "specs/buy_browse.ts",
            '/** @description See <a href="/api-docs/buy/browse/resources/item_summary/methods/search'
            '#s0-1-21-6-7-7-6-ReturnItemsthatareCompatiblewiththeKeywordandVehicle-9">Samples</a> */\n',
        ),
        (
            "specs/sell_finances.ts",
            '/** @description See <a href="/api-docs/sell/finances/resources/transaction/methods/getTransactions'
            '#s0-1-28-4-7-5-6-Gettransactionalfeesforanorder-5">Sample 6</a> */\n',
        ),
        (
            "specs/guide.tsx",
            '<a href="./guide.html#s0-1-21-6-7-7-6-ReturnItemsthatareCompatiblewiththeKeywordandVehicle-9">Doc</a>\n',
        ),
        (
            "specs/guide.tsx",
            '<a href="/docs#Section%201-2ndEdition-ReturnItemsthatareCompatiblewiththeKeywordandVehicle-9">Doc</a>\n',
        ),
        (
            "specs/openapi.yaml",
            '$ref: "./schemas/browse.yaml#/components/schemas/s0-1-ReturnItemsthatareCompatiblewiththeKeyword-9"\n',
        ),
        (
            "specs/openapi.yaml",
            '$ref: "#/components/schemas/OrderV2-CompatibilityFilterWithVehicleDetails-9"\n',
        ),
        (
            "specs/browse.ts",
            '/** <a href="/api-docs/buy/browse#gct:CompatibilityFilter-ItemSummary-2024Response">Ref</a> */\n',
        ),
        # Monaco / TextMate theme token rules in TS and JSON (zenml-dashboard, monaco-themes).
        (
            "themes/github-light.ts",
            'const rules = [\n\t{\n\t\tforeground: "032f62",\n'
            '\t\ttoken: "string punctuation.section.embedded source"\n\t},\n];\n',
        ),
        (
            "themes/dark.ts",
            'const rule = { token: "punctuation.definition.string.begin", fontStyle: "bold italic" };\n',
        ),
        (
            "themes/dark.ts",
            'const rule = { "token": "comment.line.double-slash.js", "background": "#1e1e1e" };\n',
        ),
        (
            "themes/dark.ts",
            'const rule = { foreground: "d73a49", fontStyle: "normal", token: "punctuation.definition.tag.begin, meta.tag.sgml.doctype.xml" };\n',
        ),
        (
            "themes/dark.ts",
            'const rule = { foreground: "6f42c1", token: "support.function.any-method.objc++" };\n',
        ),
        (
            "themes/dark.ts",
            'const rule = { foreground: "005cc5", token: "markup.heading.1.markdown punctuation.definition" };\n',
        ),
        (
            "themes/dark.ts",
            'const rule = { foreground: "22863a", token: "fenced_code.block.language.markdown" };\n',
        ),
        (
            "themes/GitHub.json",
            '{\n  "rules": [\n    {\n      "foreground": "032f62",\n'
            '      "token": "comment.block.documentation"\n    },\n'
            '    {\n      "foreground": "005cc5",\n'
            '      "token": "entity.name.function.constructor"\n    }\n  ]\n}\n',
        ),
    ],
)
def test_relative_doc_anchors_and_monaco_theme_rules_are_not_secrets(relpath, source):
    assert _secrets(source, relpath) == []


@pytest.mark.parametrize(
    ("relpath", "source", "expected_span"),
    [
        # Credential-bearing fragments, capability links, and path-part smuggling must stay reported.
        pytest.param(
            "app.ts",
            f'const href = "/oauth/callback#access_token={TOKEN}";\n',
            (1, 43, 82),
            id="oauth-fragment-param",
        ),
        pytest.param(
            "app.ts",
            f'const href = "/api-docs/v1/auth#sig={TOKEN}";\n',
            (1, 36, 75),
            id="signed-doc-fragment",
        ),
        pytest.param(
            "app.ts",
            f'const href = "/webhooks/123#{TOKEN}";\n',
            (1, 28, 67),
            id="webhook-fragment",
        ),
        pytest.param(
            "app.ts",
            f'const href = "/app/join#{TOKEN}";\n',
            (1, 24, 63),
            id="capability-fragment",
        ),
        pytest.param(
            "app.ts",
            f'const href = "/#{TOKEN}";\n',
            (1, 16, 55),
            id="root-fragment",
        ),
        pytest.param(
            "app.ts",
            f'const href = "/{TOKEN}#top";\n',
            (1, 15, 54),
            id="secret-in-root-path",
        ),
        pytest.param(
            "app.ts",
            f'const href = "/share/{TOKEN}#section-1";\n',
            (1, 21, 60),
            id="secret-in-share-path",
        ),
        pytest.param(
            "app.ts",
            f'const api_secret = `${{origin}}/share/{TOKEN}#section-1`;\n',
            (1, 36, 75),
            id="secret-in-interpolated-path",
        ),
        pytest.param(
            "app.ts",
            f'const href = "/api/sig\\\\{TOKEN}#section-1";\n',
            (1, 24, 63),
            id="backslash-path",
        ),
        pytest.param(
            "app.ts",
            f'const href = "/api-docs/buy/browse#token:{TOKEN}";\n',
            (1, 41, 80),
            id="credential-fragment-namespace",
        ),
        pytest.param(
            "app.ts",
            f'const SECRET_KEY = "/api-docs/v1/search#{TOKEN}";\n',
            (1, 20, 79),
            id="credential-named-binding",
        ),
        # Random mixed-case / timestamp-prefixed tokens in #fragment must stay reported.
        pytest.param(
            "app.ts",
            'const href = "/app/join#17194829_KxPmQnRvWyBzCdFgHjLtNpQrStUvWx";\n',
            (1, 24, 63),
            id="timestamp-fragment",
        ),
        pytest.param(
            "app.ts",
            'const href = "/app/join#KxPmQnRvWyBzCdFgHjLtNpQrStUvWx-9";\n',
            (1, 24, 56),
            id="indexed-fragment",
        ),
        pytest.param(
            "app.ts",
            'const href = "/app/join#KxPmQnRvWyBzCdFg12-HjLtNpQrStUvWx34";\n',
            (1, 24, 59),
            id="mixed-digit-fragment",
        ),
        pytest.param(
            "app.ts",
            'const href = "/app/join#KxPmQnRvWyBzCdFgH1-jLtNpQrStUvWxYzAb2-CdEfGhIjKlMnOpQrS3";\n',
            (1, 24, 80),
            id="multi-segment-fragment",
        ),
        pytest.param(
            "app.ts",
            'const href = "/app/join#aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgHiJkLmN-1";\n',
            (1, 24, 66),
            id="indexed-camel-fragment",
        ),
        # Lookalike Monaco objects carrying real secrets, random tokens, comments, or non-object blocks stay reported.
        pytest.param(
            "themes/bad.ts",
            f'const rules = [\n\t{{\n\t\tforeground: "032f62",\n\t\ttoken: "{TOKEN}"\n\t}},\n];\n',
            (4, 10, 49),
            id="styled-object-opaque",
        ),
        pytest.param(
            "themes/bad.ts",
            'const widget = {\n\tbackground: "#ffffff",\n'
            '\ttoken: "source.k9xp2mq7nr4vw8yb3zc6df1gh5jl0tn9"\n};\n',
            (3, 9, 48),
            id="styled-object-dotted-opaque",
        ),
        pytest.param(
            "themes/bad.ts",
            'const widget = { foreground: "032f62", token: "comment.a8k9z2x7q4m3n6p1b5c0" };\n',
            (1, 47, 75),
            id="styled-object-dotted-alphanumeric",
        ),
        pytest.param(
            "themes/bad.ts",
            'const widget = { foreground: "032f62", token: "text.correct-horse-battery-staple-9482" };\n',
            (1, 47, 85),
            id="styled-object-password-phrase",
        ),
        pytest.param(
            "themes/bad.ts",
            'const auth = {\n\t// foreground: "032f62"\n'
            '\ttoken: "string punctuation.section.embedded source"\n};\n',
            (3, 9, 51),
            id="line-comment-style",
        ),
        pytest.param(
            "themes/bad.ts",
            'const auth = { /* foreground: "032f62" */ token: "string punctuation.section.embedded source" };\n',
            (1, 50, 92),
            id="block-comment-style",
        ),
        pytest.param(
            "themes/bad.ts",
            'function init() {\n\tconst css = "background: \'#ffffff\'";\n'
            '\tconst token = "string punctuation.section.embedded source"\n}\n',
            (3, 16, 58),
            id="style-string-in-function",
        ),
        pytest.param(
            "themes/bad.ts",
            '// { foreground: "032f62"\nconst token = "string punctuation.section.embedded source";\n// }\n',
            (2, 15, 57),
            id="commented-javascript-object",
        ),
        pytest.param(
            "themes/bad.py",
            '# { foreground: "032f62"\ntoken = "string punctuation.section.embedded source"\n# }\n',
            (2, 9, 51),
            id="commented-python-object",
        ),
        pytest.param(
            "themes/bad.py",
            'cfg = {\n    "background": "#000000",\n    "TOKEN": "string punctuation.section.embedded source",\n}\n',
            (3, 14, 56),
            id="uppercase-python-key",
        ),
        pytest.param(
            "themes/bad.ts",
            'const rules = [\n\t{\n\t\tforeground: "032f62",\n'
            '\t\tapi_token: "string punctuation.section.embedded source"\n\t},\n];\n',
            (4, 14, 56),
            id="credential-prefixed-key",
        ),
        pytest.param(
            "themes/bad.ts",
            'const style = { foreground: "032f62" };\n'
            'const auth = { token: "string punctuation.section.embedded source" };\n',
            (2, 23, 65),
            id="adjacent-object-style",
        ),
        pytest.param(
            "themes/bad.ts",
            'const style = { foreground: "032f62" }; const auth = { token: "string punctuation.section.embedded source" };\n',
            (1, 63, 105),
            id="same-line-sibling-style",
        ),
        pytest.param(
            "themes/bad.ts",
            'const auth = {\n\tforeground: "032f62",\n'
            '\ttoken: "string punctuation.section.embedded source" + extraSecret\n};\n',
            (3, 9, 51),
            id="concatenated-scope",
        ),
        pytest.param(
            "themes/bad.ts",
            'const auth = { foreground: "032f62", token: "zebra.alpha42 quartz.mango99 flux" };\n',
            (1, 45, 78),
            id="unknown-scope-roots",
        ),
        # String-literal, multi-line block comment, backtick, regex, arrow-function, and dotted-key spoofs.
        pytest.param(
            "themes/bad.ts",
            'const auth = { note: "x, foreground: \'032f62\', y", token: "string punctuation.section.embedded source" };\n',
            (1, 59, 101),
            id="style-property-inside-string",
        ),
        pytest.param(
            "themes/bad.ts",
            'const auth = {\n\tnote: "{ foreground: \'032f62\' }",\n'
            '\ttoken: "source.kx92.qm47.vb83.zp15.wj64"\n};\n',
            (3, 9, 40),
            id="object-fragment-inside-string",
        ),
        pytest.param(
            "themes/bad.ts",
            'const auth = {\n\t/*\n\t  foreground: "032f62",\n\t*/\n'
            '\ttoken: "string punctuation.section.embedded source"\n};\n',
            (5, 9, 51),
            id="multiline-comment-style",
        ),
        pytest.param(
            "themes/bad.ts",
            'const auth = {\n\tdoc: `\n\t  foreground: "032f62"\n\t`,\n'
            '\ttoken: "string punctuation.section.embedded source"\n};\n',
            (5, 9, 51),
            id="template-literal-style",
        ),
        pytest.param(
            "themes/bad.ts",
            'const style = { foreground: "032f62", re: /"/ }; const auth = { token: "string punctuation.section.embedded source" };\n',
            (1, 72, 114),
            id="regex-before-sibling-object",
        ),
        pytest.param(
            "themes/bad.ts",
            'const f = x => {\n\tforeground: "032f62"\n\ttoken: "string punctuation.section.embedded source"\n};\n',
            (3, 9, 51),
            id="arrow-function-body",
        ),
        pytest.param(
            "themes/bad.ts",
            'const widget = { foreground: "032f62", token: "source.kxpm.qnrv.wybz.cdfg.hjlt" };\n',
            (1, 47, 78),
            id="short-dotted-opaque",
        ),
        pytest.param(
            "themes/bad.ts",
            'const widget = { foreground: "032f62", token: "source.qazx-wsec-rfvt92.tgby-hnuj-mikp47" };\n',
            (1, 47, 87),
            id="hyphenated-dotted-opaque",
        ),
        pytest.param(
            "config/app.json",
            '{\n  "foreground": "032f62",\n  "api.token": "comment.block.documentation"\n}\n',
            (3, 16, 43),
            id="dotted-config-key",
        ),
        pytest.param(
            "config/app.yaml",
            '{ foreground: "032f62", token: source.kx92.qm47.vb83.zp15.wj64 }\n',
            (1, 31, 62),
            id="unquoted-config-token",
        ),
        # Unquoted #/... comments in Python/YAML/Shell must not be suppressed as JSON Pointers.
        pytest.param(
            "app.py",
            "#/AKEMOQURATIV-onexuzybplik-WAFEJUNYBARO-9482\n",
            (1, 2, 45),
            id="unquoted-pointer-comment",
        ),
    ],
)
def test_relative_anchor_and_monaco_lookalikes_are_still_reported(
    relpath, source, expected_span
):
    findings = _secrets(source, relpath)
    assert [
        (finding["rule_id"], finding["line"], finding["col"], finding["end_col"])
        for finding in findings
    ] == [("SKY-S101", *expected_span)]


def test_provider_secret_inside_monaco_theme_object_stays_reported():
    source = (
        'const rules = [\n\t{\n\t\tforeground: "032f62",\n'
        f'\t\ttoken: "{GITHUB_TOKEN}"\n\t}},\n];\n'
    )
    assert [f["provider"] for f in _secrets(source, "themes/bad.ts")] == ["github"]


def test_monaco_theme_context_matches_the_exact_unicode_line_column():
    scope = "comment.block.documentation"
    other_scope = "string.quoted"
    line = (
        'const title = "café"; '
        f'const rule = {{foreground: "032f62", token: "{scope}"}}; '
        f'const label = "{other_scope}";\n'
    )
    context = secret_shapes.MonacoThemeContext("themes/light.ts", [line])
    column = line.index(scope)
    byte_column = len(line[:column].encode("utf-8"))

    assert context.matches("token", scope, 1, column)
    assert not context.matches("token", scope, 1, byte_column)
    assert not context.matches("token", other_scope, 1, column)
    assert not context.matches("token", other_scope, 1, line.index(other_scope))
