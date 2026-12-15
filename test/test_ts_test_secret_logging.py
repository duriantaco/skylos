"""SKY-D251 in test code: a token written in the test is made up, as in the
Python check, where a literal is no secret. Tokens from anywhere else are
reported, in tests too."""

import pytest

from skylos.visitors.languages.typescript import scan_typescript_file

MADE_UP = 'const token = "fictional-service-token";\n'
LOG = "console.log(token);\n"
REAL_KEY = "AKIA" + "Q3EGRIZ7T5KHN2WD"


def _lines(tmp_path, code, name="test/fixtures/service.ts"):
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(code, encoding="utf-8")
    return [f["line"] for f in scan_typescript_file(str(path), {})[7] if f["rule_id"] == "SKY-D251"]


@pytest.mark.parametrize(
    "code",
    [
        MADE_UP + LOG,
        MADE_UP + "console.error(`Private diagnostics ${token}`);\n",
        "const run = 'a' + 'b';\nconst token = `fake-${run}`;\n" + LOG,
        "const users = { ann: 'x' } as const;\nconst login = { password: 'fake' } as const;\n"
        "console.log(login.password);\n",
    ],
)
def test_token_a_test_made_up_is_quiet(tmp_path, code):
    assert _lines(tmp_path, code) == []


@pytest.mark.parametrize("name", ["src/service.test.ts", "e2e/login.ts", "tests/run.js"])
def test_every_kind_of_test_file_counts(tmp_path, name):
    assert _lines(tmp_path, MADE_UP + LOG, name) == []


@pytest.mark.parametrize(
    "name", ["src/service.ts", "src/test/service.ts", "app/test/route.ts", "fixtures/run.ts"]
)
def test_shipped_code_is_reported(tmp_path, name):
    assert _lines(tmp_path, MADE_UP + LOG, name) == [2]


@pytest.mark.parametrize(
    "code",
    [
        "const token = process.env.SERVICE_TOKEN;\n" + LOG,
        "const token = process.env.SERVICE_TOKEN ?? 'fake';\n" + LOG,
        "const token = `Bearer ${process.env.SERVICE_TOKEN}`;\n" + LOG,
        "const token = readFileSync('token.txt', 'utf8');\n" + LOG,
        "import { token } from './live';\n" + LOG,
        "let token = 'fake'; token = await login();\n" + LOG,
        "const token = 'fake'; function show(token) { console.log(token); }\n",
        "const login = { password: 'fake' };\nlogin.password = real; console.log(login.password);\n",
        f'const token = "{REAL_KEY}";\n' + LOG,
    ],
    ids=[
        "environment", "fallback", "joined", "file", "import", "assigned-again",
        "parameter", "changed-field", "provider-key",
    ],
)  # fmt: skip
def test_token_from_elsewhere_is_reported_in_tests(tmp_path, code):
    assert len(_lines(tmp_path, code)) == 1
