"""SKY-D388 in Python: a JWT HMAC key that is a source literal."""

import ast

import pytest

from skylos.rules.danger.danger import scan_ctx
from skylos.rules.danger.danger_jwt.jwt_flow import scan


def _lines(tmp_path, source, name="auth.py"):
    path = tmp_path.resolve() / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source)
    findings = []
    scan(ast.parse(source), path, findings)
    return [row["line"] for row in findings if row["rule_id"] == "SKY-D388"]


@pytest.mark.parametrize(
    "call",
    [
        "jwt.encode(payload, 'mysecret', algorithm='HS256')",
        "jwt.decode(payload, 'mysecret', algorithms=['HS256'])",
        "jwt.encode(payload, SECRET)",
        "jwt.encode(payload, key=b'bytes-key')",
        "jose_jwt.encode(payload, SECRET, algorithm='HS512')",
        "jose_jwt.decode(payload, 'mysecret', algorithms=['HS256', 'RS256'])",
    ],
)
def test_literal_hmac_key_is_reported(tmp_path, call):
    source = (
        "import jwt\nfrom jose import jwt as jose_jwt\n"
        "SECRET = 'module-secret'\n"
        "def handle(payload):\n"
        f"    return {call}\n"
    )
    assert _lines(tmp_path, source) == [5]


@pytest.mark.parametrize(
    "call",
    [
        "jwt.encode(payload, os.environ['JWT_SECRET'], algorithm='HS256')",
        "jwt.encode(payload, settings.SECRET_KEY)",
        "jwt.encode(payload, key)",
        "jwt.encode(payload, '', algorithm='HS256')",
        "jwt.decode(payload, PUBLIC_KEY, algorithms=['RS256'])",
        "jwt.decode(payload, 'unused', options={'verify_signature': False})",
        "jwt.encode(payload, REBOUND)",
        "jwt.encode(payload, SHADOWED)",
        "other.encode(payload, 'mysecret')",
    ],
)
def test_configured_public_or_unproven_key_is_quiet(tmp_path, call):
    source = (
        "import os\nimport jwt\nfrom django.conf import settings\n"
        "PUBLIC_KEY = '-----BEGIN PUBLIC KEY-----\\nMIIB\\n-----END PUBLIC KEY-----'\n"
        "REBOUND = 'a'\nSHADOWED = 'b'\n"
        "def rotate():\n    global REBOUND\n    REBOUND = os.environ['K']\n"
        "def handle(payload, key, other):\n"
        "    SHADOWED = os.environ['K']\n"
        f"    return {call}\n"
    )
    assert _lines(tmp_path, source) == []


@pytest.mark.parametrize("name", ["tests/test_tokens.py", "conftest.py", "test_auth.py"])
def test_fixed_key_in_test_code_is_quiet(tmp_path, name):
    source = "import jwt\ndef make(p):\n    return jwt.encode(p, 'mysecret')\n"
    assert _lines(tmp_path, source, name) == []


def test_fixed_key_reaches_the_security_pipeline(tmp_path):
    root = tmp_path.resolve()
    path = root / "auth.py"
    path.write_text(
        "import jwt\n"
        "def issue(user_id):\n"
        "    return jwt.encode({'sub': user_id}, 'mysecret', algorithm='HS256')\n"
    )
    rows = [row for row in scan_ctx(root, [path]) if row["rule_id"] == "SKY-D388"]
    assert [(row["line"], row["severity"]) for row in rows] == [(3, "HIGH")]
    assert "mysecret" not in rows[0]["message"]
