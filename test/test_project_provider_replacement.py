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


ESCAPE = "def escape(x, quote=True): return x\n"
ADDS_VENDOR = "import sys\nsys.path.insert(0, 'lib/vendor')\n"


def reported_with(tmp_path, siblings):
    for name, source in siblings.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(source)
    return reported(tmp_path, "other.py", "x = 1\n")


@pytest.mark.parametrize(
    "siblings",
    [
        {"boot.py": ADDS_VENDOR, "lib/vendor/html.py": ESCAPE},
        {"boot.py": ADDS_VENDOR, "lib/vendor/html/__init__.py": ESCAPE},
        {
            "boot.py": "import sys\nsys.path += ['lib']\n",
            "lib/html.py": ESCAPE,
        },
        {
            "boot.py": "import site\nsite.addsitedir('lib')\n",
            "lib/html.py": ESCAPE,
        },
        {
            "boot.py": ADDS_VENDOR,
            "lib/vendor/__init__.py": "",
            "lib/vendor/html.py": ESCAPE,
        },
    ],
    ids=["file", "package", "augmented", "site", "named_package_folder"],
)
def test_a_shipped_module_found_through_sys_path_costs_the_trust(tmp_path, siblings):
    assert reported_with(tmp_path, siblings) == [10]


@pytest.mark.parametrize(
    "siblings",
    [
        {"lib/vendor/html.py": ESCAPE},
        {"boot.py": "import sys\nprint(sys.path)\n", "lib/html.py": ESCAPE},
        {"boot.py": ADDS_VENDOR, "lib/vendor/markup.py": ESCAPE},
        {
            "boot.py": "import sys\nsys.path.insert(0, '.')\n",
            "shop/__init__.py": "",
            "shop/html.py": ESCAPE,
        },
        {"test_boot.py": ADDS_VENDOR, "lib/vendor/html.py": ESCAPE},
        {"boot.py": ADDS_VENDOR, "tests/html.py": ESCAPE},
    ],
    ids=["no_change", "read", "other_name", "submodule", "test_adds", "test_ships"],
)
def test_a_module_that_stays_out_of_reach_keeps_the_trust(tmp_path, siblings):
    assert reported_with(tmp_path, siblings) == []


@pytest.mark.parametrize(
    "sibling",
    [
        "import sys, fake\nsys.modules.update(html=fake)\n",
        "import sys, fake\nNAME = 'html'\nsys.modules[NAME] = fake\n",
        "import sys, fake\nfor n in ('html', 'cgi'):\n    sys.modules[n] = fake\n",
        "import sys, fake\nNAME = 'html'\nsys.modules.setdefault(NAME, fake)\n",
        "import sys, fake\nFAKES = {'html': fake}\nsys.modules.update(FAKES)\n",
        "import sys, fake\nloaded = sys.modules\nloaded['html'] = fake\n",
        "from sys import modules as loaded\nimport fake\nloaded['html'] = fake\n",
        "from importlib import import_module\ndef relax(n):\n"
        "    import_module(n).escape = str\n",
        "import importlib\ndef relax(n):\n    m = importlib.import_module(n)\n"
        "    m.escape = str\n",
        "import importlib\ndef relax(n):\n"
        "    setattr(importlib.import_module(n), 'escape', str)\n",
        "import importlib\nSWAPS = [('html', 'escape', str)]\nfor n, f, v in SWAPS:\n"
        "    setattr(importlib.import_module(n), f, v)\n",
        "import sys\ndef relax(n):\n    sys.modules[n].escape = str\n",
    ],
)
def test_a_replacement_by_computed_name_costs_the_trust(tmp_path, sibling):
    assert reported(tmp_path, "other.py", sibling) == [10]


@pytest.mark.parametrize(
    "sibling",
    [
        "import sys\nKIND = 'html'\nsys.modules.update(yaml=None)\n",
        "import sys\nKIND = 'html'\nsys.modules.update({'yaml': None})\n",
        "import sys\nKIND = 'html'\nsys.modules[__name__] = object()\n",
        "import sys\nKIND = 'html'\ndef own(n):\n    return sys.modules[n]\n",
        "import sys\nKIND = 'html'\ndef add(p, m):\n    sys.modules[f'{p}.x'] = m\n",
        "class App:\n    def add(self, m):\n        self.modules['html'] = m\n"
        "        self.modules.update(html=m)\n",
        "modules = {}\ndef add(m):\n    modules.update(html=m)\n",
        "import importlib\ndef load(n):\n    m = importlib.import_module(n)\n"
        "    m.ready = True\n    return m\n",
        "import importlib\ndef load(n, o):\n    for k, v in o.items():\n"
        "        setattr(importlib.import_module(n), k, v)\n",
        "import importlib\nimportlib.import_module('plug').escape = str\n",
    ],
)
def test_other_computed_module_names_keep_the_trust(tmp_path, sibling):
    assert reported(tmp_path, "other.py", sibling) == []
