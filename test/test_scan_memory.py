import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from skylos.analysis.errors import analysis_error_payload
from skylos.analyzer import _report_text
from skylos.core.gate_incomplete import analysis_coverage
from skylos.scale import memory, oom_watch

GIB = 1024**3


def _fake_system(monkeypatch, files):
    monkeypatch.setattr(oom_watch, "read_text", lambda path: files.get(path, ""))


def test_free_memory_is_the_tightest_of_the_host_and_every_cgroup(monkeypatch):
    root = oom_watch.CGROUP_ROOT
    files = {
        "/proc/meminfo": f"MemTotal: 1 kB\nMemAvailable: {8 * GIB // 1024} kB\n",
        "/proc/self/cgroup": "0::/ci/job\n",
        f"{root}/ci/job/memory.max": "max\n",
        f"{root}/ci/job/memory.current": f"{GIB}\n",
        f"{root}/ci/memory.max": f"{3 * GIB}\n",
        f"{root}/ci/memory.current": f"{2 * GIB}\n",
        f"{root}/ci/memory.stat": f"anon 5\ninactive_file {GIB}\n",
    }
    _fake_system(monkeypatch, files)

    assert memory.available_memory() == 2 * GIB
    assert memory.workers_that_fit(64) == 8
    assert memory.workers_that_fit(3) == 3


def test_cgroup_v1_limit_and_a_full_container_leave_one_worker(monkeypatch):
    root = oom_watch.CGROUP_ROOT + "/memory"
    files = {
        "/proc/self/cgroup": "5:cpu:/x\n4:memory:/box\n",
        f"{root}/box/memory.limit_in_bytes": f"{GIB}\n",
        f"{root}/box/memory.usage_in_bytes": f"{GIB}\n",
        f"{root}/box/memory.oom_control": "oom_kill_disable 0\noom_kill 7\n",
    }
    _fake_system(monkeypatch, files)

    assert memory.available_memory() == 0
    assert memory.workers_that_fit(8) == 1
    assert oom_watch.out_of_memory_kills() == 7


def test_unknown_memory_keeps_the_worker_count(monkeypatch):
    _fake_system(monkeypatch, {})

    assert memory.available_memory() is None
    assert memory.workers_that_fit(7) == 7


def test_out_of_memory_blocks_the_result_even_for_one_file():
    error = analysis_error_payload("big.py", MemoryError())
    result = {"analysis_errors": [error], "analysis_summary": {"total_files": 900}}

    assert error["kind"] == "out_of_memory"
    assert "SKYLOS_JOBS=1" in error["suggestion"]
    assert "--exclude" in error["suggestion"]
    assert analysis_coverage(result).status == "incomplete"


def test_parser_stack_overflow_is_not_called_out_of_memory():
    error = analysis_error_payload("deep.py", MemoryError("Parser stack overflowed"))

    assert error["kind"] == "processing_error"
    assert "suggestion" not in error


@pytest.mark.parametrize(
    "report",
    [
        {},
        [],
        {"empty": {}, "none": None, "flag": True, "ratio": 0.5},
        {"text": "\u00e9\ud800\n" * 400, "rows": [{"line": n} for n in range(900)]},
        {1: ("a", "b"), "nested": {"rows": [[], [1, [2]]]}},
    ],
)
def test_report_text_is_what_json_writes(report):
    assert _report_text(report) == json.dumps(report, indent=2)


WATCHED = """
import os, signal, sys
from skylos.scale import oom_watch
from skylos.scale.memory import explain_out_of_memory_kill
import skylos.scale.memory as memory
script = sys.argv[1]
memory.oom_watch.__file__ = script
with explain_out_of_memory_kill():
    input()
    if sys.argv[2] == "killed":
        open(sys.argv[3], "w").write("oom_kill 1")
    if sys.argv[2] != "finished":
        os.kill(os.getpid(), signal.SIGKILL)
"""


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only")
@pytest.mark.parametrize(
    ("ending", "explained"), [("killed", True), ("stopped", False), ("finished", False)]
)
def test_a_scan_killed_for_memory_is_explained(tmp_path, ending, explained):
    counter = tmp_path / "events"
    counter.write_text("oom_kill 0", encoding="ascii")
    ready = tmp_path / "ready"
    source = Path(oom_watch.__file__).read_text(encoding="utf-8")
    script = tmp_path / "watch.py"
    script.write_text(
        source.replace('"/proc/self/cgroup"', '"/none"')
        .replace('"/proc/vmstat"', repr(str(counter)))
        .replace(
            "    while os.getppid()",
            f"    open({str(ready)!r}, 'w').close()\n    while os.getppid()",
        ),
        encoding="utf-8",
    )
    scan = subprocess.Popen(
        [sys.executable, "-c", WATCHED, str(script), ending, str(counter)],
        stdin=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={**os.environ, "PYTHONPATH": str(Path(memory.__file__).parents[2])},
    )
    while not ready.exists():
        assert scan.poll() is None
    _, stderr = scan.communicate("go\n", timeout=30)

    assert scan.returncode == (0 if ending == "finished" else -signal.SIGKILL)
    assert ("Skylos ran out of memory" in stderr) is explained
    assert ("SKYLOS_JOBS=1" in stderr) is explained


def test_a_memory_error_in_the_scan_ends_with_plain_words(tmp_path):
    program = (
        "import sys, skylos.cli, skylos.entry\n"
        "def main(): raise MemoryError\n"
        "skylos.cli.main = main\n"
        "sys.argv = ['skylos', '.']\n"
        "skylos.entry.main()\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", program],
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "HOME": str(tmp_path),
            "PYTHONPATH": str(Path(memory.__file__).parents[2]),
        },
        cwd=tmp_path,
    )

    assert done.returncode == 1
    assert "Skylos ran out of memory" in done.stderr
    assert "internal error" not in done.stderr
