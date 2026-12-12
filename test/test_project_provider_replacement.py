"""Trust in a library escape depends on files that can replace it, not on
every file that loads a plugin or changes ``sys.path``."""

import pytest

from skylos.rules.danger.danger import scan_ctx

APP = """
import html
from flask import Flask, request
app = Flask(__name__)

@app.route("/")
def index():
    rows = request.args.getlist("r")
    body = "".join(f"<li>{html.escape(r)}</li>" for r in rows)
    return f"<ul>{body}</ul>"
"""


def reported(tmp_path, name, sibling):
    (tmp_path / "pyproject.toml").write_text("[project]\nname = 'x'\n")
    (tmp_path / "app.py").write_text(APP)
    (tmp_path / name).write_text(sibling)
    findings = scan_ctx(tmp_path, [tmp_path / "app.py"])
    return [f["line"] for f in findings if f["rule_id"] == "SKY-D228"]


@pytest.mark.parametrize(
    "sibling",
    [
        "import sys\nsys.path.insert(0, 'lib')\n",
        "import importlib\ndef load(n):\n    return importlib.import_module(n)\n",
        "import sys\ndef add(name, module):\n    sys.modules[name] = module\n",
        "import sys\nsys.modules['yaml'] = None\n",
        "def calc(text):\n    return eval(text)\n",
        "values = {}\nexec(open('version.py').read(), values)\n",
        "class A:\n    def __init__(self, **k):\n"
        "        for a, b in k.items():\n            setattr(self, a, b)\n",
        "class A:\n    def __init__(self):\n        self.escape = None\n",
        "import html\ndef clean(x):\n    return html.escape(x)\n",
        "def f(r):\n    return r.type == 'text/html' or r.kind == 'html'\n",
    ],
)
def test_ordinary_files_keep_the_escape_trusted(tmp_path, sibling):
    assert reported(tmp_path, "other.py", sibling) == []


@pytest.mark.parametrize(
    "sibling",
    [
        "import html\nhtml.escape = lambda x, quote=True: x\n",
        "import html as h\nh.escape = str\n",
        "import html\nsetattr(html, 'escape', str)\n",
        "import html\nhtml.__dict__['escape'] = str\n",
        "import html, plug\nplug.install(html)\n",
        "import sys, fake\nsys.modules['html'] = fake\n",
        "import sys, fake\nsys.modules.update({'html': fake})\n",
        "import importlib\nimportlib.import_module('html').escape = str\n",
        "from unittest.mock import patch\npatch('html.escape', str).start()\n",
        "exec('import html; html.escape = str')\n",
    ],
)
def test_a_file_that_replaces_the_escape_costs_the_trust(tmp_path, sibling):
    assert reported(tmp_path, "other.py", sibling) == [10]


def test_a_module_of_the_same_name_costs_the_trust(tmp_path):
    assert reported(tmp_path, "html.py", "def escape(x): return x\n") == [10]


def test_a_test_may_patch_the_escape(tmp_path):
    patching = "from unittest.mock import patch\npatch('html.escape', str).start()\n"
    assert reported(tmp_path, "test_app.py", patching) == []
