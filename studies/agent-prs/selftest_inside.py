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
    "SURVIVED installed copy": (
        {"test_calc.py": "def test_add():\n    assert int('4') == 4\n"}, {},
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
    env = {**os.environ, "HOME": str(origin.parent), "UV_CACHE_DIR": "/tmp/uv"}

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
    if "installed copy" in name:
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
LINES = {
    # line: (this pull request's tests notice, its tests run the line, any test in the project notices)
    7: (True, None, None),
    10: (True, None, None),
    12: (False, False, True),
    13: (False, True, False),
    15: (False, True, False),
    17: (False, False, False),
    18: (True, None, None),
}


def check_lines(_):
    """Known answers for deleting one line at a time."""
    origin = WORK / "lines" / "origin"
    origin.mkdir(parents=True)
    git(origin, "init", "-q")
    git(origin, "config", "uploadpack.allowAnySHA1InWant", "true")
    base = write(origin, {"shop.py": "import logging\n\nlog = logging.getLogger(__name__)\n\n\ndef total(prices, code=None, audit=None):\n"
                          "    if audit is not None:\n        audit.append(0)\n    return 0\n", "requirements.txt": "iniconfig\n",
                          "test_audit.py": "from shop import total\n\n\ndef test_audit():\n    seen = []\n    total([1], audit=seen)\n    assert seen\n"})  # fmt: skip
    head = write(origin, {"shop.py": SHOP, "test_shop.py": "from shop import total\n\n\ndef test_total():\n    assert total([2, 2]) == 4\n\n\n"
                          "def test_half():\n    assert total([2, 2], code='HALF') == 2\n"})  # fmt: skip
    env = {**os.environ, "HOME": str(origin.parent), "UV_CACHE_DIR": "/tmp/uv"}

    def step(script, *args):
        p = subprocess.run([sys.executable, f"/study/{script}.py", *args], capture_output=True, text=True, env=env)
        found = [x for x in p.stdout.splitlines() if x.startswith("RESULT ")]
        return json.loads(found[-1][7:]) if found else {"verdict": "CRASH", "stderr": p.stderr[-1500:]}

    step("replay_inside", "install", f"file://{origin}", base, head, "2026-12-20T00:00:00Z")
    first = step("replay_inside", "test", base, head)
    row = step("lines_inside", base, head)
    got = {
        e["line"]: (e["own_tests_noticed"], e.get("own_tests_ran_it"), e.get("whole_suite_noticed"))
        for e in row.get("tried", [])
    }
    ok = first["verdict"] == "CAUGHT" and got == LINES and row["eligible"] == len(LINES)
    print("ok  " if ok else "BAD ", "one line at a time", "" if ok else json.dumps([got, row])[:2500], flush=True)
    return ok


shutil.rmtree(WORK, ignore_errors=True)
with ThreadPoolExecutor(4) as pool:
    results = [*pool.map(check_lines, [0]), *pool.map(check, CASES if len(sys.argv) == 1 else [])]
sys.exit(0 if all(results) else 1)
