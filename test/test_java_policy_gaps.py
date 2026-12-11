"""Java hostname verifiers, ECB ciphers, unverified JWTs and reflected CORS."""

from textwrap import dedent

import pytest

from skylos.visitors.languages.java import scan_java_file


def _findings(tmp_path, source, rule, folder="main"):
    path = tmp_path / "src" / folder / "java" / "com" / "example" / "Service.java"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("package com.example;\n" + dedent(source), encoding="utf-8")
    return [
        finding["line"]
        for finding in scan_java_file(str(path), {})[7]
        if finding["rule_id"] == rule
    ]


_VERIFIER_IMPORTS = """\
import javax.net.ssl.*;
import org.apache.http.conn.ssl.NoopHostnameVerifier;
import org.apache.http.conn.ssl.SSLConnectionSocketFactory;
"""


def _verifier_source(body):
    return (
        _VERIFIER_IMPORTS
        + "class Client {\n"
        + "  static final HostnameVerifier ALL_HOSTS = (h, s) -> true;\n"
        + "  static HostnameVerifier mutable = (h, s) -> true;\n"
        + "  void configure(HttpsURLConnection conn, Object builder, SSLContext context, HostnameVerifier verifier) {\n"
        + f"    {body}\n"
        + "  }\n}\n"
    )


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> true);", [9]),
        ("conn.setHostnameVerifier((h, s) -> { return true; });", [9]),
        ("conn.setHostnameVerifier((String h, SSLSession s) -> true);", [9]),
        ("conn.setHostnameVerifier(NoopHostnameVerifier.INSTANCE);", [9]),
        ("builder.setSSLHostnameVerifier(new NoopHostnameVerifier());", [9]),
        (
            "builder.setSSLHostnameVerifier(SSLConnectionSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);",
            [9],
        ),
        (
            "Object f = new SSLConnectionSocketFactory(context, NoopHostnameVerifier.INSTANCE);",
            [9],
        ),
        ("HttpsURLConnection.setDefaultHostnameVerifier(ALL_HOSTS);", [9]),
        (
            "HostnameVerifier any = new HostnameVerifier() {\n"
            "      public boolean verify(String h, SSLSession s) { return true; }\n"
            "    };\n"
            "    HttpsURLConnection.setDefaultHostnameVerifier(any);",
            [12],
        ),
        ('conn.setHostnameVerifier((h, s) -> h.equals("api.example.com"));', []),
        ("conn.setHostnameVerifier(verifier);", []),
        ("HttpsURLConnection.setDefaultHostnameVerifier(mutable);", []),
        ("Object f = new SSLConnectionSocketFactory(context);", []),
        (
            "HostnameVerifier any = (h, s) -> true;\n"
            "    any = HttpsURLConnection.getDefaultHostnameVerifier();\n"
            "    HttpsURLConnection.setDefaultHostnameVerifier(any);",
            [],
        ),
        (
            "HttpsURLConnection.setDefaultHostnameVerifier(new HostnameVerifier() {\n"
            '      public boolean verify(String h, SSLSession s) { return h.endsWith(".example.com"); }\n'
            "    });",
            [],
        ),
    ],
)
def test_hostname_verifier_that_accepts_every_host(tmp_path, body, expected):
    assert _findings(tmp_path, _verifier_source(body), "SKY-D210") == expected


def test_accept_all_hostname_verifier_in_test_code_is_quiet(tmp_path):
    body = "HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> true);"
    assert _findings(tmp_path, _verifier_source(body), "SKY-D210", "test") == []


def test_lookalike_noop_verifier_without_the_apache_import_is_quiet(tmp_path):
    source = """\
    class NoopHostnameVerifier { static final NoopHostnameVerifier INSTANCE = new NoopHostnameVerifier(); }
    class Client {
      void configure(Object builder) {
        builder.setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE);
      }
    }
    """
    assert _findings(tmp_path, source, "SKY-D210") == []
