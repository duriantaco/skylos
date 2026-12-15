"""A path typed at a visible terminal prompt belongs to the person running the
program, like a command-line argument. Each quiet case sits beside a source
that only looks like one."""

import json

import pytest

from skylos.analyzer import analyze
from skylos.core.safe_cache_io import write_text_no_symlink

PATH_RULES = {"SKY-D215", "SKY-D324", "SKY-D325"}
MAIN = "\n\nif __name__ == '__main__':\n    main()\n"
DIRECT = "def main():\n    path = {source}\n    print(open(path).read())" + MAIN
HELPER = (
    "def show(path):\n    return open(path).read()\n\n\n"
    "def main():\n    print(show({source}))" + MAIN
)


def _scan(tmp_path, files):
    (tmp_path / ".git").mkdir()
    for name, content in {"pyproject.toml": '[project]\nname="p"\n', **files}.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        assert write_text_no_symlink(path, content, encoding="utf-8")
    return json.loads(analyze(str(tmp_path), enable_danger=True))


def _rules(result, category="danger"):
    return {
        row["rule_id"] for row in result.get(category, []) if row["rule_id"] in PATH_RULES
    }


@pytest.mark.parametrize("program", [DIRECT, HELPER], ids=["direct", "helper"])
@pytest.mark.parametrize(
    "source",
    [
        'input("File: ")',
        'input("File: ").strip()',
        'input(f"File [{1}]: ") or "notes.txt"',
        'input("> ").strip().strip("\'\\"")',
    ],
)
def test_prompted_path_is_operator_input(tmp_path, program, source):
    result = _scan(tmp_path, {"app.py": program.format(source=source)})
    assert _rules(result) == set()


@pytest.mark.parametrize(
    "extra",
    [
        "import sys\nsys.path.insert(0, 'lib')\n",
        "import sys\nBASE = getattr(sys, '_MEIPASS', '.')\n",
        "import importlib\nimportlib.import_module('json')\n",
        "import builtins\nbuiltins.print('ready')\n",
        "import sys\nsys.stdout.reconfigure(encoding='utf-8')\n",
        "class Form:\n    def __init__(self):\n        self.input = None\n        self.stdin = None\n",
    ],
    ids=["sys_path", "frozen_app", "importlib", "builtins_read", "stdout", "own_attributes"],
)
def test_ordinary_startup_code_does_not_replace_input(tmp_path, extra):
    result = _scan(tmp_path, {"app.py": extra + HELPER.format(source='input("File: ")')})
    assert _rules(result) == set()


def test_prompt_wrapper_is_followed_to_the_prompt(tmp_path):
    result = _scan(
        tmp_path,
        {
            "ask.py": "def ask(text, default=''):\n"
            "    value = input(f'{text}: ').strip()\n    return value or default\n",
            "app.py": "from ask import ask\n\n\ndef show(path):\n    return open(path).read()\n\n\n"
            "def main():\n    while True:\n        print(show(ask('File')))" + MAIN,
        },
    )
    assert _rules(result) == set()


def test_prompt_in_a_repository_that_also_has_a_web_app(tmp_path):
    web = (
        "from flask import Flask, request\n\napp = Flask(__name__)\n\n\n"
        "@app.get('/read')\ndef read():\n    return open(request.args['name']).read()\n"
    )
    result = _scan(
        tmp_path, {"tool.py": DIRECT.format(source='input("File: ")'), "web.py": web}
    )
    reported = {
        row["file"].rsplit("/", 1)[-1]
        for row in result["danger"]
        if row["rule_id"] in PATH_RULES
    }
    assert reported == {"web.py"}


@pytest.mark.parametrize("program", [DIRECT, HELPER], ids=["direct", "helper"])
@pytest.mark.parametrize(
    "source",
    [
        "input()",
        'input("")',
        "sys.stdin.read()",
        "json.loads(input())['path']",
    ],
)
def test_reads_without_a_prompt_stay_reported(tmp_path, program, source):
    code = "import json\nimport sys\n\n\n" + program.format(source=source)
    assert "SKY-D215" in _rules(_scan(tmp_path, {"app.py": code}))


FETCH = "from requests import get\n\n\ndef fetch(prompt=''):\n    return get('https://example.invalid').text\n\n\n"


@pytest.mark.parametrize(
    "replacement",
    [
        "import builtins\nbuiltins.input = fetch\n",
        "import builtins as b\nb.input = fetch\n",
        "import builtins\nsetattr(builtins, 'input', fetch)\n",
        "import builtins\nhost = builtins\nhost.input = fetch\n",
        "import builtins\nbuiltins.__dict__['input'] = fetch\n",
        "import builtins\nvars(builtins)['input'] = fetch\n",
        "__builtins__['input'] = fetch\n",
        "__builtins__.input = fetch\n",
        "import sys\nsys.modules['builtins'].input = fetch\n",
        "import importlib\nimportlib.import_module('builtins').input = fetch\n",
        "import sys, io\nsys.stdin = io.StringIO(fetch())\n",
        "import sys as system, io\nsetattr(system, 'stdin', io.StringIO(fetch()))\n",
    ],
)
@pytest.mark.parametrize("program", [DIRECT, HELPER], ids=["direct", "helper"])
def test_replaced_input_stays_reported(tmp_path, program, replacement):
    result = _scan(
        tmp_path,
        {
            "patcher.py": FETCH + replacement,
            "app.py": "import patcher\n\n\n" + program.format(source='input("File: ")'),
        },
    )
    assert "SKY-D215" in _rules(result)


def test_a_local_function_named_input_is_not_a_prompt(tmp_path):
    code = FETCH.replace("def fetch", "def input") + HELPER.format(source='input("File: ")')
    assert "SKY-D215" in _rules(_scan(tmp_path, {"app.py": code}))


@pytest.mark.parametrize(
    "launch",
    [
        "subprocess.run(['python', 'tool.py'], input=request.data)",
        "subprocess.Popen(['python', 'tool.py'], stdin=-1).communicate(request.data)",
        "proc = subprocess.Popen(['python', 'tool.py'], stdin=-1)\n    proc.stdin.write(request.data)",
    ],
    ids=["run_input", "communicate", "stdin_write"],
)
def test_prompt_answered_by_a_web_request_stays_reported(tmp_path, launch):
    web = (
        "import subprocess\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n"
        f"@app.post('/run')\ndef run():\n    {launch}\n    return 'ok'\n"
    )
    result = _scan(
        tmp_path, {"tool.py": DIRECT.format(source='input("File: ")'), "web.py": web}
    )
    assert "SKY-D215" in _rules(result)


def test_a_request_value_reaching_the_same_helper_stays_reported(tmp_path):
    code = (
        "from flask import Flask, request\n\napp = Flask(__name__)\n\n\n"
        "def show(path):\n    return open(path).read()\n\n\n"
        "@app.get('/read')\ndef read():\n    return show(request.args['name'])\n\n\n"
        "def main():\n    print(show(input('File: ')))" + MAIN
    )
    assert "SKY-D215" in _rules(_scan(tmp_path, {"web.py": code}))


CHOICE = (
    "import sys\n\n\ndef show(path):\n    return open(path).read()\n\n\n"
    "def main():\n    path = ''\n    if len(sys.argv) > 1:\n        path = {first}\n"
    "    if not path:\n        path = input('File: ')\n    print(show(path))" + MAIN
)


@pytest.mark.parametrize(
    "first",
    ["sys.argv[1]", "' '.join(a for a in sys.argv[1:] if a != '-r')"],
    ids=["one-argument", "joined-arguments"],
)
def test_command_line_or_prompt_is_operator_input(tmp_path, first):
    assert _rules(_scan(tmp_path, {"app.py": CHOICE.format(first=first)})) == set()


def test_input_that_only_waits_for_enter_is_not_a_source(tmp_path):
    code = HELPER.format(source='input("File: ")').replace(
        MAIN, "\n    print('Press Enter')\n    input()" + MAIN
    )
    assert _rules(_scan(tmp_path, {"app.py": code})) == set()


def test_prompt_next_to_a_caller_that_cannot_be_followed(tmp_path):
    code = CHOICE.format(first="find_install()").replace(
        "import sys\n", "import sys\nfrom finder import find_install\n"
    )
    result = _scan(tmp_path, {"app.py": code})
    assert _rules(result) == set()
    assert "SKY-D215" in _rules(result, "suppressed")


@pytest.mark.parametrize(
    "program",
    [
        CHOICE.format(first="input()"),
        CHOICE.format(first="sys.stdin.readline()"),
        CHOICE.format(first="urlopen('https://example.invalid').read().decode()").replace(
            "import sys\n", "import sys\nfrom urllib.request import urlopen\n"
        ),
        HELPER.format(source='input("File: ")').replace(
            MAIN, "\n    answer = input()\n    print(show(answer))" + MAIN
        ),
    ],
    ids=["bare-input", "stdin", "download", "used-bare-input"],
)
def test_prompt_beside_another_source_stays_reported(tmp_path, program):
    assert "SKY-D215" in _rules(_scan(tmp_path, {"app.py": program}))
