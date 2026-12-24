"""Check the replay harness on tiny repositories with known answers. Runs in the sandbox."""

import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

WORK = Path("/tmp/selftest")
OLD = "def add(a, b):\n    return a - b\n"
NEW = "def add(a, b):\n    return a + b\n"
T = "from calc import add\n\n"
OLD_TEST = "def test_known_bug():\n    assert add(2, 2) == 4\n"
CASES = {
    "CAUGHT": ({"test_calc.py": T + "def test_add():\n    assert add(2, 2) == 4\n"}, {}),
    "SURVIVED": ({"test_calc.py": T + "def test_add():\n    assert add(2, 0) == 2\n"}, {}),
    "SURVIVED mock": (
        {"test_calc.py": "from unittest import mock\nimport calc\n\n\ndef test_add():\n"
         "    with mock.patch('calc.add', return_value=4):\n        assert calc.add(2, 2) == 4\n"}, {},
    ),
    "CAUGHT import": ({"test_calc.py": "from extra import x\n\n\ndef test_x():\n    assert x == 1\n"},
                      {"extra.py": "x = 1\n"}),
    "CAUGHT class": ({"test_calc.py": T + "class TestAdd:\n    def test_a(self):\n        assert add(1, 1) == 2\n"}, {}),
    "CAUGHT unittest": ({"tests/test_calc.py": "import unittest\nfrom calc import add\n\n\nclass T(unittest.TestCase):\n"
                         "    def test_a(self):\n        self.assertEqual(add(1, 1), 2)\n"}, {}),
    "CAUGHT one of two": ({"test_calc.py": T + "def test_a():\n    assert add(1, 0) == 1\n\n\n"
                           "def test_b():\n    assert add(1, 1) == 2\n"}, {}),
    "CAUGHT one parameter": ({"test_calc.py": "import pytest\n" + T + "@pytest.mark.parametrize('a,b,c', [(1, 0, 1), (1, 1, 2)])\n"
                              "def test_a(a, b, c):\n    assert add(a, b) == c\n"}, {}),
    "NOT_RUNNABLE": ({"test_calc.py": T + "def test_a():\n    assert add(1, 1) == 3\n"}, {}),
    "NOT_RUNNABLE skip": ({"test_calc.py": "import pytest\n" + T + "@pytest.mark.skip\ndef test_a():\n    assert add(1, 1) == 2\n"}, {}),
    "SURVIVED two files": (
        {"test_calc.py": T + "def test_a():\n    assert add(1, 0) == 1\n",
         "test_more.py": T + "def test_b():\n    assert add(5, 0) == 5\n"}, {},
    ),
    "SURVIVED older test noticed": (
        {"test_calc.py": T + OLD_TEST + "\n\ndef test_a():\n    assert add(1, 0) == 1\n"}, {},
    ),
    "SURVIVED code not loaded": (
        {"test_calc.py": "def test_add():\n    assert int('4') == 4\n"}, {},
    ),
    "SURVIVED settings stay, code not loaded": (
        {"test_calc.py": "async def test_add():\n    assert 1 + 1 == 2\n"},
        {"pyproject.toml": "[tool.pytest.ini_options]\nasyncio_mode = 'auto'\n"},
    ),
    "CAUGHT edited test": ({"test_old.py": T + "def test_old():\n    assert add(3, 0) == 3\n    assert add(3, 1) == 4\n"}, {}),
    "CRASH git is locked": (
        {"test_calc.py": T + "def test_add():\n    open('.git/index.lock', 'w').close()\n    assert add(2, 2) == 4\n"}, {},
    ),
    "NO_NEW_TESTS": ({"test_old.py": "from calc import add\n\n\n# note\ndef test_old():\n    assert add(3, 0) == 3\n"}, {}),
}  # fmt: skip


def git(repo, *args):
    return subprocess.run(
        ["git", "-c", "user.name=s", "-c", "user.email=s@example.invalid", *args],
        cwd=repo, check=True, capture_output=True, text=True,
    ).stdout.strip()  # fmt: skip


def write(repo, files):
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "x")
    return git(repo, "rev-parse", "HEAD")



def check(name):
    tests, extra = CASES[name]
    origin = WORK / name.replace(" ", "-") / "origin"
    origin.mkdir(parents=True)
    git(origin, "init", "-q")
    git(origin, "config", "uploadpack.allowAnySHA1InWant", "true")
    broken = {"test_calc.py": T + OLD_TEST} if "older test" in name else {}
    base = write(origin, {"calc.py": OLD, **broken, "requirements.txt": "iniconfig\n",
                          "test_old.py": "from calc import add\n\n\ndef test_old():\n    assert add(3, 0) == 3\n"})  # fmt: skip
    head = write(origin, {"calc.py": NEW, **tests, **extra})
    env = {**os.environ, "HOME": str(origin.parent), "UV_CACHE_DIR": "/tmp/uv", "STUDY_SCRATCH": str(scratch(origin.parent))}

    def step(*args):
        p = subprocess.run([sys.executable, "/study/replay_inside.py", *args], capture_output=True, text=True, env=env)
        found = [x for x in p.stdout.splitlines() if x.startswith("RESULT ")]
        return json.loads(found[-1][7:]) if found else {"verdict": "CRASH", "stderr": p.stderr[-600:]}

    setup = step("install", f"file://{origin}", base, head, "2026-12-20T00:00:00Z")
    if setup.get("stage") == "no_new_tests":
        row = {"verdict": "NO_NEW_TESTS"}
    else:
        row = step("test", base, head)
    ok = row["verdict"] == name.split()[0]
    if "older test" in name:
        ok = ok and row["older_tests_that_noticed"] == ["test_calc.py::test_known_bug"]
    if "not loaded" in name:
        ok = ok and row["loads_changed_code"] == {"calc.py": []}
    elif row["verdict"] == "SURVIVED":
        ok = ok and all(row["loads_changed_code"].values())
    print("ok  " if ok else "BAD ", name, "->", row["verdict"], "" if ok else json.dumps(row)[:900], flush=True)
    return ok


SHOP = """import logging

log = logging.getLogger(__name__)


def total(prices, code=None, audit=None):
    amount = sum(prices)
    log.info("adding up")
    if code == "HALF":
        amount = amount / 2
    if audit is not None:
        audit.append(amount)
    label = f"{amount}"
    try:
        amount = float(amount)
    except ValueError:
        amount = 0.0
    return amount
"""
OLD_SHOP = """import logging

log = logging.getLogger(__name__)


def total(prices, code=None, audit=None):
    if audit is not None:
        audit.append(0)
    return 0
"""
SAVE = """import json
from pathlib import Path


def load():
    cache = Path(__file__).with_name("cache.json")
    if cache.exists():
        raise RuntimeError("left over from another run")
    cache.write_text(json.dumps([1]))
    unused = "nobody reads this"
    return 1
"""
QUIT = """import os


def f():
    seen = []
    seen.append(1)
    if not seen:
        os.kill(os.getpid(), 9)
    return 1
"""
OUTSIDE = """import os
from pathlib import Path


def f():
    cache = Path(os.environ["STUDY_SCRATCH"]) / "cache"
    if cache.exists():
        return 1
    cache.write_text("x")
    value = 1
    return value
"""
API = """FLAGS = {"a": 1}
UNUSED = {"b": 2}


def f():
    return FLAGS["a"]
"""
SKIPS = """def ready(seen):
    seen.append(1)
    return 1
"""
READ = "def read(path):\n    text = open(path).read()\n    rows = text.splitlines()\n    return [r.strip() for r in rows]\n"
SAFE = (
    "def read(path):\n    try:\n        text = open(path).read()\n        rows = text.splitlines()\n"
    "        return [r.strip() for r in rows]\n    except FileNotFoundError:\n        return []\n"
)
SHOP_TESTS = (
    "from shop import total\n\n\ndef test_total():\n    assert total([2, 2]) == 4\n\n\n"
    "def test_half():\n    assert total([2, 2], code='HALF') == 2\n"
)
AUDIT = "from shop import total\n\n\ndef test_audit():\n    seen = []\n    total([1], audit=seen)\n    assert seen\n"
# name: files before, files after, then {line: (own tests notice, own tests run it, older tests notice)}
LINE_CASES = {
    "answers": (
        {"shop.py": OLD_SHOP, "test_audit.py": AUDIT}, {"shop.py": SHOP, "test_shop.py": SHOP_TESTS},
        {7: (True, None, None), 10: (True, None, None), 12: (False, False, True), 13: (False, True, False),
         15: (False, True, False), 17: (False, False, False), 18: (True, None, None)},
    ),
    "a new test is skipped here": (
        {"shop.py": OLD_SHOP},
        {"shop.py": SHOP, "test_shop.py": "import pytest\n" + SHOP_TESTS + "\n\n@pytest.mark.skip\ndef test_net():\n    assert total([1])\n"},
        "not every new or edited test passed here",
    ),
    "indented again": (
        {"r.py": READ}, {"r.py": SAFE, "test_r.py": "from r import read\n\n\ndef test_r():\n    assert read('nope') == []\n"},
        {7: (True, None, None)},
    ),
    "moved to another file": (
        {"r.py": READ, "calc.py": OLD},
        {"r.py": None, "io_r.py": READ, "calc.py": NEW, "test_calc.py": T + "def test_a():\n    assert add(1, 1) == 2\n"},
        {2: (True, None, None)},
    ),
    "left over file": (
        {"s.py": "def load():\n    return 0\n"}, {"s.py": SAVE, "test_s.py": "from s import load\n\n\ndef test_s():\n    assert load() == 1\n"},
        {6: (True, None, None), 8: (False, False, None), 9: (False, True, None), 10: (False, True, None), 11: (True, None, None)},
    ),
    "cut off is no answer": (
        {"q.py": "def f():\n    return 0\n"}, {"q.py": QUIT, "test_q.py": "from q import f\n\n\ndef test_q():\n    assert f() == 1\n"},
        {5: (True, None, None), 6: (None, None, None), 8: (False, False, None), 9: (True, None, None)},
    ),
    "left over outside the repository": (
        {"o.py": "def f():\n    return 0\n"}, {"o.py": OUTSIDE, "test_o.py": "from o import f\n\n\ndef test_o():\n    assert f() == 1\n"},
        {6: (True, None, None), 8: (False, False, None), 9: (False, True, None), 10: (True, None, None), 11: (True, None, None)},
    ),
    "pytest cannot start": (
        {"api.py": "FLAGS = {}\n"},
        {"api.py": API, "conftest.py": "from api import FLAGS\n\nassert FLAGS\n", "test_api.py": "from api import f\n\n\ndef test_f():\n    assert f() == 1\n"},
        {1: (True, None, None), 2: (False, True, None), 6: (True, None, None)},
    ),
    "only makes a test skip": (
        {"k.py": "def ready(seen):\n    return 0\n"},
        {"k.py": SKIPS, "test_k.py": "import pytest\nfrom k import ready\n\n\ndef test_k():\n    seen = []\n    assert ready(seen)\n    if not seen:\n        pytest.skip()\n"},
        {2: (False, True, None), 3: (True, None, None)},
    ),
    "never picked": (
        {"n.py": "def f():\n    return 0\n"},
        {"n.py": "import logging\nfrom typing import TypeVar\n\nlogger = logging.getLogger(__name__)\nT = TypeVar('T')\n__all__ = ['f']\n\n\ndef f():\n    logger.info('x')\n    print('y')\n    x = None\n    assert not x\n    return 1\n",
         "test_n.py": "from n import f\n\n\ndef test_n():\n    assert f() == 1\n"},
        {14: (True, None, None)},
    ),
}  # fmt: skip


def scratch(folder):
    """Every case runs next to others here, so each gets its own shared folder to clean."""
    (folder / "scratch").mkdir(exist_ok=True)
    return folder / "scratch"


def check_lines(name):
    before, after, want = LINE_CASES[name]
    origin = WORK / ("lines-" + name.replace(" ", "-")) / "origin"
    origin.mkdir(parents=True)
    git(origin, "init", "-q")
    git(origin, "config", "uploadpack.allowAnySHA1InWant", "true")
    base = write(origin, {**before, "requirements.txt": "iniconfig\n"})
    for gone in [f for f, text in after.items() if text is None]:
        (origin / gone).unlink()
    head = write(origin, {f: text for f, text in after.items() if text is not None})
    env = {**os.environ, "HOME": str(origin.parent), "UV_CACHE_DIR": "/tmp/uv", "STUDY_MAX_LINES": "20", "STUDY_SCRATCH": str(scratch(origin.parent))}

    def step(script, *args):
        p = subprocess.run([sys.executable, f"/study/{script}.py", *args], capture_output=True, text=True, env=env)
        found = [x for x in p.stdout.splitlines() if x.startswith("RESULT ")]
        return json.loads(found[-1][7:]) if found else {"verdict": "CRASH", "stderr": p.stderr[-1500:]}

    step("replay_inside", "install", f"file://{origin}", base, head, "2026-12-20T00:00:00Z")
    first = step("replay_inside", "test", base, head)
    row = step("lines_inside", base, head)
    got = {e["line"]: (e["noticed"], e.get("ran"), e.get("older_tests_noticed")) for e in row.get("tried", [])}
    ok = first["verdict"] == "CAUGHT" and (row.get("skipped") == want if isinstance(want, str) else got == want)
    print("ok  " if ok else "BAD ", "lines:", name, "" if ok else json.dumps([first["verdict"], got, row])[:2500], flush=True)
    return ok


shutil.rmtree(WORK, ignore_errors=True)
with ThreadPoolExecutor(4) as pool:
    results = [*pool.map(check_lines, LINE_CASES), *pool.map(check, CASES if len(sys.argv) == 1 else [])]
sys.exit(0 if all(results) else 1)
