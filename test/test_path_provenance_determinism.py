"""Caller provenance gives the same verdict and source in every run.

A receiver that may hold several classes is traced one class at a time under
a per-finding work budget, and only the first chains found are kept. The
order of that set must not follow memory addresses or the string hash seed.
"""

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

from skylos.rules.danger.danger_fs import path_provenance
from test.fixture_paths import write_fixture

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)

_STORE = (
    "from pathlib import Path\n\n\n"
    "def _save(name, body):\n"
    "    (Path('/var/cache') / name).write_bytes(body)\n"
)

_THREE_SOURCES = (
    "import requests\n\nfrom sync.store import _save\n\n\n"
    "class Alpha:\n    def __init__(self, url):\n"
    "        self.name = requests.get(url, timeout=5).text\n\n\n"
    "class Beta:\n    def __init__(self, url):\n"
    "        self.name = requests.post(url, timeout=5).text\n\n\n"
    "class Gamma:\n    def __init__(self, url):\n"
    "        self.name = requests.put(url, timeout=5).text\n\n\n"
    "def mirror(url, flag, other):\n"
    "    holder = Alpha(url) if flag else (Beta(url) if other else Gamma(url))\n"
    "    _save(holder.name, b'')\n"
)

_DRIVER = """
import json, sys
from test.test_path_provenance_determinism import _verdicts
sys.stdout.write(json.dumps(_verdicts(sys.argv[1])))
"""


def _project(root, client):
    write_fixture(root, "pyproject.toml", '[project]\nname = "proj"\n')
    write_fixture(root, "sync/__init__.py", "")
    write_fixture(root, "sync/store.py", _STORE)
    write_fixture(root, "sync/client.py", client)
    return root


def _finding(root):
    store = Path(root) / "sync" / "store.py"
    operand = next(
        node for node in ast.walk(ast.parse(_STORE)) if isinstance(node, ast.BinOp)
    )
    return {
        "rule_id": "SKY-D215",
        "file": str(store),
        "line": operand.lineno,
        "symbol": "_save",
        "message": "path from a helper parameter",
        "metadata": {
            "path_source": "helper_parameter",
            "path_operand": {
                "line": operand.lineno,
                "col": operand.col_offset,
                "end_line": operand.end_lineno,
                "end_col": operand.end_col_offset,
            },
        },
    }


def _verdicts(root):
    suppressed = []
    kept = path_provenance.resolve_helper_parameter_findings(
        [_finding(root)], scan_path=str(root), project_root=root, suppressed=suppressed
    )
    rows = []
    for row in [*kept, *suppressed]:
        record = row["metadata"]["path_provenance"]
        rows.append([record["status"], record.get("untrusted"), row.get("message")])
    return rows


def test_reported_source_does_not_depend_on_the_hash_seed(tmp_path):
    root = _project(tmp_path, _THREE_SOURCES)
    outputs = []
    for seed in ("0", "1", "3", "12345"):
        env = {**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": _REPO_ROOT}
        proc = subprocess.run(
            [sys.executable, "-B", "-c", _DRIVER, str(root)],
            capture_output=True,
            text=True,
            env=env,
            cwd=_REPO_ROOT,
            check=True,
        )
        outputs.append(json.loads(proc.stdout))

    assert [row[0] for row in outputs[0]] == ["untrusted"]
    assert outputs[1:] == [outputs[0]] * (len(outputs) - 1)


def _keep_projects_alive(monkeypatch):
    # Live projects make every load allocate units and nodes at new addresses.
    retained = []
    original = path_provenance._Project.load

    def keep_alive(*args, **kwargs):
        project = original(*args, **kwargs)
        retained.append(project)
        return project

    monkeypatch.setattr(path_provenance._Project, "load", keep_alive)
    return retained


def test_reported_source_does_not_depend_on_object_addresses(tmp_path, monkeypatch):
    root = _project(tmp_path, _THREE_SOURCES)
    _keep_projects_alive(monkeypatch)

    outputs = [_verdicts(root) for _ in range(12)]

    assert [row[0] for row in outputs[0]] == ["untrusted"]
    assert outputs[1:] == [outputs[0]] * (len(outputs) - 1)


def test_budget_limited_verdict_does_not_depend_on_object_addresses(
    tmp_path, monkeypatch
):
    literals = " + ".join(f"'p{index}'" for index in range(300))
    root = _project(
        tmp_path,
        "import requests\n\nfrom sync.store import _save\n\n\n"
        "class Alpha:\n    def __init__(self, url):\n"
        f"        self.name = {literals}\n\n\n"
        "class Beta:\n    def __init__(self, url):\n"
        "        self.name = requests.get(url, timeout=5).text\n\n\n"
        "def mirror(url, flag):\n"
        "    holder = Alpha(url) if flag else Beta(url)\n"
        "    _save(holder.name, b'')\n",
    )
    monkeypatch.setattr(path_provenance, "_MAX_WORK", 250)
    _keep_projects_alive(monkeypatch)

    statuses = [_verdicts(root)[0][0] for _ in range(12)]

    assert set(statuses) <= {"untrusted", "incomplete"}
    assert len(set(statuses)) == 1, statuses
