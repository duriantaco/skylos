"""The CLI and the agent hooks work on a code page that is not UTF-8.

Windows runs use the code page of the machine, which CI also sets to cp950 and
cp936. macOS takes one from the locale, so a developer sees failures there too.
On Linux the locale also changes how file names are read, so it is left out.
"""

import functools
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from skylos.core import grep_verify_common
from skylos.engines.go_runner import get_go_engine_status
from test.test_hook_cmd import SECRET_FILE

needs_go_engine = pytest.mark.skipif(
    get_go_engine_status()["status"] == "unavailable",
    reason="the Go engine is not built",
)

ROOT = Path(__file__).resolve().parents[1]
RUN = "from skylos.entry import main; main()"
MAC_LOCALES = ["zh_TW.Big5", "zh_CN.GBK", "ja_JP.SJIS", "en_US.ISO8859-1"]
LOCALES = MAC_LOCALES if sys.platform == "darwin" else [None]
FILES = {
    "pyproject.toml": '[project]\nname = "shop"\ndescription = "訂單 🚀 かな"\n',
    "app.py": (
        "# 查詢訂單 🚀 ひらがな\n"
        "def 沒人用(x):\n"
        "    return x\n\n\n"
        'print(eval(input("名稱 🚀: ")))\n'
    ),
    "模組/工具.py": 'def 工具():\n    return "🚀"\n',
    "web/package.json": '{"name": "商店", "description": "かな 🚀"}\n',
    "web/index.ts": (
        '// 付款 🚀 ひらがな\nimport { pay } from "./付款";\n'
        "document.body.innerHTML = location.hash;\npay();\n"
    ),
    "web/付款.ts": (
        'export const pay = () => console.log("付款 🚀");\nexport const spare = 1;\n'
    ),
}
GO_FILES = {
    "svc/go.mod": "module example.com/svc\n\ngo 1.22\n",
    "svc/main.go": (
        'package main\n\nimport "fmt"\n\n// 沒用 🚀\n'
        'func 沒用() string { return "訂單" }\n\n'
        'func main() { fmt.Println("ひらがな") }\n'
    ),
}


def _git(root, *args):
    identity = ["-c", "user.name=測試", "-c", "user.email=test@example.com"]
    subprocess.run(["git", *identity, *args], cwd=root, check=True, capture_output=True)


def _write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "專案"
    _write(root, FILES)
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "初始 🚀")
    return root


def _environment(home, **settings):
    environment = {**os.environ, "PYTHONPATH": str(ROOT), "SKYLOS_CUSTOM_RULES": "[]"}
    environment.update(HOME=str(home), USERPROFILE=str(home), NO_COLOR="1")
    for name in ("PYTHONIOENCODING", "PYTHONUTF8"):
        environment.pop(name, None)
    return {**environment, **settings}


def _run(root, args, environment, data=None):
    return subprocess.run(
        [sys.executable, "-c", RUN, *args],
        cwd=root,
        env=environment,
        input=data,
        capture_output=True,
        timeout=300,
    )


@functools.cache
def _encodings(locale):
    settings = {"LC_ALL": locale} if locale else {}
    code = "import locale, sys; print(locale.getencoding(), sys.getfilesystemencoding())"
    result = subprocess.run(
        [sys.executable, "-c", code],
        env=_environment(ROOT, **settings),
        capture_output=True,
        check=True,
    )
    return result.stdout.decode("ascii").lower().split()


@pytest.fixture(params=LOCALES)
def code_page(request, tmp_path):
    encoding, file_names = _encodings(request.param)
    if encoding == "utf-8" or file_names != "utf-8":
        pytest.skip("needs a code page other than UTF-8")
    settings = {"LC_ALL": request.param} if request.param else {}
    home = tmp_path / "home"
    home.mkdir()
    return _environment(home, **settings)


def _findings(root, environment):
    result = _run(root, [".", "--danger", "--format", "json"], environment)
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")
    report = json.loads(result.stdout)
    assert report.get("analysis_errors", []) == []
    return {
        (kind, item.get("rule_id"), Path(item["file"]).name, item["line"], item.get("name"))
        for kind, items in report.items()
        if isinstance(items, list)
        for item in items
        if isinstance(item, dict) and "file" in item and "line" in item
    }


def test_scan_finds_the_same_things(project, code_page):
    found = _findings(project, code_page)
    assert {"沒人用", "工具", "spare"} <= {name for *_rest, name in found}
    assert found == _findings(project, {**code_page, "PYTHONUTF8": "1"})


@needs_go_engine
def test_go_names_are_read_correctly(tmp_path, code_page):
    root = tmp_path / "專案"
    _write(root, GO_FILES)
    assert "沒用" in {name for *_rest, name in _findings(root, code_page)}


@pytest.mark.parametrize(
    "args",
    [
        [".", "--gate"],
        [".", "--llm"],
        ["init"],
        ["whitelist", "沒*", "--reason", "測試 🚀"],
        ["clean", ".", "--dry-run"],
        ["commands"],
    ],
    ids=lambda args: " ".join(args[:2]),
)
def test_piped_output_never_fails(project, code_page, args):
    result = _run(project, args, code_page)
    assert b"Traceback" not in result.stderr + result.stdout
    assert b"codec can't" not in result.stderr + result.stdout


@pytest.mark.parametrize("name", ["模組/金鑰.py", "José/clé.py"])
@pytest.mark.parametrize("event", ["pre-read", "pre-bash"])
def test_hook_blocks_secrets_behind_any_file_name(project, code_page, event, name):
    path = project / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(SECRET_FILE, encoding="utf-8")
    calls = {
        "pre-read": ("Read", {"file_path": str(path)}),
        "pre-bash": ("Bash", {"command": f'cat "{name}"'}),
    }
    tool, tool_input = calls[event]
    payload = {
        "session_id": "s1",
        "cwd": str(project),
        "tool_name": tool,
        "tool_input": tool_input,
    }
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    result = _run(project, ["hook", event, "--client", "claude"], code_page, data)
    answer = json.loads(result.stdout)["hookSpecificOutput"]
    assert answer["permissionDecision"] == "deny"


@pytest.mark.skipif(shutil.which("grep") is None, reason="needs grep")
@pytest.mark.parametrize(
    "pattern",
    [r"\bpay_order\b", r"""getattr\([^,]+,[[:space:]]*["']pay_order["']""", "付款"],
)
def test_search_without_ripgrep_finds_quoted_names(tmp_path, monkeypatch, pattern):
    find = grep_verify_common._trusted_which
    monkeypatch.setattr(
        grep_verify_common,
        "_trusted_which",
        lambda name, roots=(): None if name == "rg" else find(name, roots),
    )
    source = tmp_path / "app.py"
    source.write_text('getattr(shop, "pay_order")  # 付款\n', encoding="utf-8")
    request = grep_verify_common.GrepRequest(
        pattern=pattern,
        project_root=str(tmp_path),
        use_regex=True,
        include_globs=("*.py",),
        fixed_string=False,
        max_results=5,
    )
    found = grep_verify_common._run_grep_request(request, require_complete=True)
    assert len(found) == 1
    assert 'getattr(shop, "pay_order")' in found[0]
