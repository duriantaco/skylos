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


@pytest.mark.parametrize(
    ("transformation", "expected"),
    [
        ('"AES/ECB/PKCS5Padding"', [6]),
        ('"AES"', [6]),
        ('"aes"', [6]),
        ('"DESede"', [6]),
        ('"DES/ECB/PKCS5Padding"', [6]),
        ('"Blowfish/ECB/NoPadding"', [6]),
        ("ecb", [6]),
        ('"AES/GCM/NoPadding"', []),
        ('"AES/CBC/PKCS5Padding"', []),
        ('"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"', []),
        ('"RSA"', []),
        ('"ChaCha20-Poly1305"', []),
        ("mode", []),
    ],
)
def test_jca_cipher_in_ecb_mode(tmp_path, transformation, expected):
    source = f"""\
    import javax.crypto.Cipher;

    class Crypto {{
      Object make(String mode) throws Exception {{
        String ecb = "AES/ECB/NoPadding"; return Cipher.getInstance({transformation});
      }}
    }}
    """
    assert _findings(tmp_path, source, "SKY-D384") == expected


def test_bare_des_stays_a_weak_cipher_finding_only(tmp_path):
    source = """\
    import javax.crypto.Cipher;

    class Crypto {
      Object make() throws Exception {
        return Cipher.getInstance("DES");
      }
    }
    """
    assert _findings(tmp_path, source, "SKY-D384") == []
    assert _findings(tmp_path, source, "SKY-D207") == [6]


def test_other_get_instance_factories_and_local_cipher_are_quiet(tmp_path):
    source = """\
    import javax.crypto.KeyGenerator;

    class Cipher { static Object getInstance(String name) { return null; } }
    class Crypto {
      Object make() throws Exception {
        KeyGenerator.getInstance("AES");
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
      }
    }
    """
    assert _findings(tmp_path, source, "SKY-D384") == []


_JWT_IMPORTS = """\
import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import io.jsonwebtoken.Jwts;
import javax.servlet.http.HttpServletRequest;
"""
_AUTH = 'req.getHeader("Authorization")'


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            f"DecodedJWT jwt = JWT.decode({_AUTH});\n"
            '    return jwt.getClaim("admin").asBoolean();',
            [10],
        ),
        (f"return JWT.decode({_AUTH}).getSubject();", [10]),
        (
            f"String raw = {_AUTH}.substring(7);\n"
            "    return JWT.decode(raw).getClaims();",
            [11],
        ),
        (f"return Jwts.parser().parseClaimsJwt({_AUTH}).getBody();", [10]),
        (f"return Jwts.parser().build().parseUnsecuredClaims({_AUTH}).getPayload();", [10]),
        (
            f"String raw = {_AUTH};\n"
            "    DecodedJWT jwt = JWT.decode(raw);\n"
            "    JWTVerifier verifier = JWT.require(Algorithm.HMAC256(secret)).build();\n"
            "    verifier.verify(raw);\n"
            '    return jwt.getClaim("admin");',
            [],
        ),
        (
            f"String raw = {_AUTH};\n"
            "    if (!tokens.isValid(raw)) { return null; }\n"
            "    return JWT.decode(raw).getSubject();",
            [],
        ),
        (
            f"Object claims = Jwts.parser().setSigningKey(secret).parseClaimsJws({_AUTH}).getBody();\n"
            f"    return Jwts.parser().parseClaimsJwt({_AUTH}).getBody();",
            [],
        ),
        (f"DecodedJWT jwt = JWT.decode({_AUTH});\n    return jwt.getExpiresAt();", []),
        (f"return JWT.decode({_AUTH}).getIssuer();", []),
        ("return JWT.decode(token).getSubject();", []),
        ("return Jwts.parser().parseClaimsJwt(token).getBody();", []),
        ("return Jwts.parser().setSigningKey(secret).parseClaimsJws(token).getBody();", []),
        (f"Jwts.parser().parseClaimsJwt({_AUTH});\n    return null;", []),
    ],
)
def test_jwt_claims_read_without_signature_check(tmp_path, body, expected):
    source = (
        _JWT_IMPORTS
        + "class Auth {\n"
        + "  Object user(HttpServletRequest req, String token, String secret, TokenService tokens) {\n"
        + f"    {body}\n"
        + "  }\n}\n"
    )
    assert _findings(tmp_path, source, "SKY-D246") == expected


def test_local_jwt_class_decode_is_quiet(tmp_path):
    source = """\
    import javax.servlet.http.HttpServletRequest;

    class JWT { static JWT decode(String t) { return new JWT(); } String getSubject() { return ""; } }
    class Auth {
      Object user(HttpServletRequest req) {
        return JWT.decode(req.getHeader("Authorization")).getSubject();
      }
    }
    """
    assert _findings(tmp_path, source, "SKY-D246") == []


_CORS_HEADER = '"Access-Control-Allow-Origin"'
_CREDENTIALS = 'resp.setHeader("Access-Control-Allow-Credentials", "true");'


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            f'resp.setHeader({_CORS_HEADER}, req.getHeader("Origin"));\n    {_CREDENTIALS}',
            [7],
        ),
        (
            'String origin = req.getHeader("origin");\n'
            f"    resp.addHeader({_CORS_HEADER}, origin);\n    {_CREDENTIALS}",
            [8],
        ),
        (
            f"{_CREDENTIALS}\n"
            f'    resp.setHeader({_CORS_HEADER}, (req.getHeader("Origin")));',
            [8],
        ),
        (f'resp.setHeader({_CORS_HEADER}, req.getHeader("Origin"));', []),
        (
            f'resp.setHeader({_CORS_HEADER}, "https://app.example.com");\n    {_CREDENTIALS}',
            [],
        ),
        (
            'String origin = req.getHeader("Origin");\n'
            "    if (ALLOWED.contains(origin)) {\n"
            f"      resp.setHeader({_CORS_HEADER}, origin);\n      {_CREDENTIALS}\n    }}",
            [],
        ),
        (
            'if (ALLOWED.contains(req.getHeader("Origin"))) {\n'
            f'      resp.setHeader({_CORS_HEADER}, req.getHeader("Origin"));\n      {_CREDENTIALS}\n    }}',
            [],
        ),
        (
            'String origin = req.getHeader("Origin");\n'
            '    if (!origin.endsWith(".example.com")) { origin = "https://example.com"; }\n'
            f"    resp.setHeader({_CORS_HEADER}, origin);\n    {_CREDENTIALS}",
            [],
        ),
        (
            f'resp.setHeader({_CORS_HEADER}, req.getHeader("Origin"));\n'
            '    resp.setHeader("Access-Control-Allow-Credentials", "false");',
            [],
        ),
        (
            f'resp.setHeader({_CORS_HEADER}, req.getHeader("Referer"));\n    {_CREDENTIALS}',
            [],
        ),
    ],
)
def test_servlet_cors_reflecting_origin_with_credentials(tmp_path, body, expected):
    source = (
        "import java.util.Set;\n"
        "import javax.servlet.http.*;\n"
        "class Cors extends HttpServlet {\n"
        '  static final Set<String> ALLOWED = Set.of("https://app.example.com");\n'
        "  protected void doGet(HttpServletRequest req, HttpServletResponse resp) {\n"
        f"    {body}\n"
        "  }\n}\n"
    )
    assert _findings(tmp_path, source, "SKY-D231") == expected


def test_cors_filter_with_cast_request_and_response(tmp_path):
    source = """\
    import java.io.IOException;
    import javax.servlet.*;
    import javax.servlet.http.*;

    public class CorsFilter implements Filter {
      public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
          throws IOException, ServletException {
        HttpServletRequest req = (HttpServletRequest) request;
        HttpServletResponse resp = (HttpServletResponse) response;
        resp.setHeader("Access-Control-Allow-Origin", req.getHeader("Origin"));
        resp.setHeader("Access-Control-Allow-Credentials", "true");
        chain.doFilter(request, response);
      }
    }
    """
    assert _findings(tmp_path, source, "SKY-D231") == [11]


def test_response_lookalike_without_servlet_type_is_quiet(tmp_path):
    source = """\
    import javax.servlet.http.HttpServletRequest;

    class Headers { void setHeader(String n, String v) {} }
    class Cors {
      void apply(HttpServletRequest req, Headers resp) {
        resp.setHeader("Access-Control-Allow-Origin", req.getHeader("Origin"));
        resp.setHeader("Access-Control-Allow-Credentials", "true");
      }
    }
    """
    assert _findings(tmp_path, source, "SKY-D231") == []
