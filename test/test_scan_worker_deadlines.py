import ast
import json
import os
import signal
import subprocess
import sys
import time
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path

import pytest

from skylos import analyzer
from skylos.scale import parallel_static, worker_deadlines
from skylos.scale.parallel_static import run_proc_file_parallel
from skylos.scale.worker_deadlines import (
    WorkerTimeout,
    optional_file_timeout,
    resolve_file_timeout,
    run_guarded_file_jobs,
)
from skylos.visitors.languages.go import go


def _measure_sleep(job):
    duration, label = job
    time.sleep(duration)
    return label, os.getpid()


def _static_worker(path, *_args, max_file_bytes=None):
    if path.stem == "slow":
        time.sleep(2)
    return str(path), (path.stem, max_file_bytes, os.getpid())


def _go_worker(path, *_args, max_file_bytes=None, go_facts=None):
    if path.stem == "slow":
        time.sleep(2)
    rules = [finding["rule_id"] for finding in go_facts.findings]
    return str(path), (path.stem, rules, os.getpid())


def _go_module(root):
    (root / "go.mod").write_text("module example.test/mod\n", encoding="utf-8")
    for name in ("slow.go", "quick.go"):
        (root / name).write_text("package mod\n\nfunc Run() {}\n", encoding="utf-8")
    return [root / "slow.go", root / "quick.go"]


def _parent_go_engine(module_root, *, source_files=None):
    files = source_files or sorted(str(path) for path in Path(module_root).glob("*.go"))
    return {
        "findings": [
            {"rule_id": "SKY-D211", "file": file, "line": 3, "message": "parent"}
            for file in files
        ],
        "symbols": None,
    }


class _SlowResult:
    def __reduce__(self):
        time.sleep(2)
        return str, ("delivered",)


def _produce_result(slow):
    return _SlowResult() if slow else "quick"


def test_timeout_settings_keep_cli_default_and_embedded_opt_in(monkeypatch):
    monkeypatch.delenv("SKYLOS_FILE_TIMEOUT", raising=False)
    assert resolve_file_timeout() == 30
    assert optional_file_timeout() == 0
    monkeypatch.setenv("SKYLOS_FILE_TIMEOUT", "3.5")
    assert resolve_file_timeout() == optional_file_timeout() == 3.5
    assert resolve_file_timeout(0) == optional_file_timeout(0) == 0


@pytest.mark.parametrize("value", [float("inf"), float("nan"), -1, "broken"])
def test_invalid_file_timeout_is_rejected(value):
    with pytest.raises(ValueError, match="finite, non-negative"):
        resolve_file_timeout(value)


def test_guarded_jobs_need_no_writable_temporary_directory():
    # A short missing base keeps multiprocessing from falling back to /tmp.
    missing = os.path.join(os.sep, "skylos-missing-tmp")
    assert not os.path.exists(missing)
    script = (
        "import sys, tempfile\n"
        "tempfile.tempdir = sys.argv[1]\n"
        "from skylos.scale.worker_deadlines import run_guarded_file_jobs\n"
        "print(run_guarded_file_jobs([('a.py', -3)], abs, file_timeout=30))\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script, missing],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "[('a.py', 3)]"


@pytest.mark.skipif(
    "forkserver" not in __import__("multiprocessing").get_all_start_methods(),
    reason="forkserver start method",
)
def test_guarded_jobs_run_in_process_when_workers_cannot_start():
    missing = os.path.join(os.sep, "skylos-missing-tmp")
    assert not os.path.exists(missing)
    script = (
        "import multiprocessing, sys, tempfile\n"
        "multiprocessing.set_start_method('forkserver')\n"
        "tempfile.tempdir = sys.argv[1]\n"
        "from skylos.scale.worker_deadlines import run_guarded_file_jobs\n"
        "print(run_guarded_file_jobs([('a.py', -3), ('b.py', 4)], abs, file_timeout=30))\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script, missing],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "[('a.py', 3), ('b.py', 4)]"


def _fail_odd(value):
    if value % 2:
        raise RuntimeError("odd")
    return value


def test_pool_start_failure_reports_failed_jobs_as_worker_crashes(monkeypatch):
    class UnstartableExecutor:
        def __init__(self, **_options):
            raise OSError("no processes")

    monkeypatch.setattr(worker_deadlines, "ProcessPoolExecutor", UnstartableExecutor)
    progress = []
    results = run_guarded_file_jobs(
        [("a.py", 2), ("b.py", 3), ("c.py", 4)],
        _fail_odd,
        file_timeout=30,
        workers=2,
        progress=progress.append,
    )

    assert [path for path, _ in results] == ["a.py", "b.py", "c.py"]
    assert results[0][1] == 2 and results[2][1] == 4
    assert type(results[1][1]) is worker_deadlines.WorkerCrash
    assert progress == ["a.py", "b.py", "c.py"]


@pytest.mark.skipif(not hasattr(os, "pipe") or os.name == "nt", reason="POSIX /dev/fd")
def test_aborted_pools_release_their_descriptors():
    script = (
        "import gc, os, time\n"
        "from skylos.scale.worker_deadlines import run_guarded_file_jobs\n"
        "def count():\n"
        "    return len(os.listdir('/dev/fd'))\n"
        "if __name__ == '__main__':\n"
        "    gc.disable()\n"
        "    run_guarded_file_jobs([('warm.py', 0)], time.sleep, file_timeout=30)\n"
        "    before = count()\n"
        "    for _ in range(3):\n"
        "        run_guarded_file_jobs([('slow.py', 30)], time.sleep, file_timeout=0.2)\n"
        "    print(count() - before)\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "0"


def test_aborting_a_pool_mid_result_lets_the_process_exit():
    script = (
        "import os, struct, time\n"
        "from concurrent.futures import ProcessPoolExecutor\n"
        "from skylos.scale.worker_deadlines import abort_pool\n"
        "if __name__ == '__main__':\n"
        "    executor = ProcessPoolExecutor(max_workers=1)\n"
        "    executor.submit(time.sleep, 0).result()\n"
        "    writer = executor._result_queue._writer\n"
        "    os.write(writer.fileno(), struct.pack('!i', 4096) + b'partial result')\n"
        "    time.sleep(0.5)\n"
        "    abort_pool(executor, kill=True)\n"
        "    print('aborted')\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "aborted"


def test_single_worker_restarts_after_deadline():
    jobs = [("slow.py", (2, "slow")), ("quick.py", (0, "quick"))]
    progress = []
    results = run_guarded_file_jobs(
        jobs, _measure_sleep, file_timeout=0.3, progress=progress.append
    )

    assert results[0][0] == "slow.py"
    assert isinstance(results[0][1], WorkerTimeout)
    assert results[0][1].timeout_seconds == 0.3
    assert results[1][0] == "quick.py"
    label, worker_pid = results[1][1]
    assert label == "quick"
    assert worker_pid != os.getpid()
    assert progress == ["slow.py", "quick.py"]


def test_worker_deadline_includes_result_delivery_and_keeps_siblings():
    jobs = [("slow.py", True), ("quick.py", False), ("next.py", False)]
    progress = []
    results = run_guarded_file_jobs(
        jobs, _produce_result, workers=2, file_timeout=0.3, progress=progress.append
    )

    assert results[0][0] == "slow.py"
    assert isinstance(results[0][1], WorkerTimeout)
    assert results[0][1].timeout_seconds == 0.3
    assert results[1:] == [("quick.py", "quick"), ("next.py", "quick")]
    assert sorted(progress) == sorted(path for path, _ in jobs)


def test_deadline_checks_only_in_flight_work(monkeypatch):
    widths = []
    check = worker_deadlines._FilePool._check_file_deadlines

    def count_active(pool, now):
        widths.append(len(pool.active))
        return check(pool, now)

    monkeypatch.setattr(
        worker_deadlines._FilePool, "_check_file_deadlines", count_active
    )
    jobs = [(f"{index}.py", (0, str(index))) for index in range(40)]
    results = run_guarded_file_jobs(jobs, _measure_sleep, workers=3, file_timeout=2)

    assert [path for path, _ in results] == [path for path, _ in jobs]
    assert [label for _, (label, _) in results] == [payload[1] for _, payload in jobs]
    assert 0 < max(widths) <= 3


def test_idle_watchdog_covers_work_with_no_worker_start(monkeypatch):
    shutdowns = []

    class IdleExecutor:
        def __init__(self, **_options):
            pass

        def submit(self, *_args):
            return Future()

        def shutdown(self, *, wait, cancel_futures=False):
            shutdowns.append((wait, cancel_futures))

    monkeypatch.setenv("SKYLOS_WORKER_IDLE_TIMEOUT", "0.05")
    monkeypatch.setattr(worker_deadlines, "ProcessPoolExecutor", IdleExecutor)
    ((_, result),) = run_guarded_file_jobs(
        [("pending.py", None)], _produce_result, file_timeout=2
    )

    assert isinstance(result, WorkerTimeout)
    assert result.timeout_seconds is None
    assert shutdowns == [(False, True), (False, True)]


def test_single_static_file_timeout_in_background_thread(tmp_path):
    path = tmp_path / "slow.py"
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            run_proc_file_parallel,
            [path],
            {path: path.stem},
            jobs=1,
            _worker_fn=_static_worker,
            file_timeout=0.3,
            max_file_bytes=4096,
        )
        (result,) = future.result(timeout=15)
    assert isinstance(result, WorkerTimeout)
    assert result.file == str(path)
    assert result.timeout_seconds == 0.3


def test_static_file_size_budget_reaches_guarded_worker(tmp_path):
    path = tmp_path / "quick.py"
    (result,) = run_proc_file_parallel(
        [path],
        {path: path.stem},
        jobs=1,
        _worker_fn=_static_worker,
        file_timeout=2,
        max_file_bytes=4096,
    )
    label, max_file_bytes, worker_pid = result
    assert label == "quick"
    assert max_file_bytes == 4096
    assert worker_pid != os.getpid()


def test_guarded_scan_keeps_local_extra_visitors(tmp_path):
    path = tmp_path / "app.py"
    path.write_text("def handler():\n    return 1\n", encoding="utf-8")

    class LocalVisitor(ast.NodeVisitor):
        def __init__(self, file, findings):
            self.file = file
            self.findings = findings

        def visit_FunctionDef(self, node):
            self.findings.append(
                {"rule_id": "CUSTOM-1", "file": str(self.file), "line": node.lineno}
            )

    (result,) = run_proc_file_parallel(
        [path],
        {path: "app"},
        extra_visitors=(LocalVisitor,),
        jobs=1,
        file_timeout=30,
        project_root=tmp_path,
    )

    assert not isinstance(result, worker_deadlines.WorkerCrash)
    assert [finding["rule_id"] for finding in result[8]] == ["CUSTOM-1"]


def test_local_visitor_fallback_starts_no_process_pool(tmp_path, monkeypatch):
    files = []
    for name in ("first", "second"):
        path = tmp_path / f"{name}.py"
        path.write_text("def handler():\n    return 1\n", encoding="utf-8")
        files.append(path)

    class LocalVisitor(ast.NodeVisitor):
        def __init__(self, file, findings):
            self.file = file
            self.findings = findings

        def visit_FunctionDef(self, node):
            self.findings.append({"rule_id": "CUSTOM-1", "file": str(self.file)})

    class WindowsSizedExecutor:
        def __init__(self, max_workers=None, **_options):
            raise ValueError("max_workers must be <= 61")

    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setattr(parallel_static, "ProcessPoolExecutor", WindowsSizedExecutor)
    monkeypatch.setattr(worker_deadlines, "ProcessPoolExecutor", WindowsSizedExecutor)
    results = run_proc_file_parallel(
        files,
        {path: path.stem for path in files},
        extra_visitors=(LocalVisitor,),
        jobs=64,
        file_timeout=30,
        project_root=tmp_path,
    )

    assert [[row["file"] for row in result[8]] for result in results] == [
        [str(files[0])],
        [str(files[1])],
    ]


def test_spawned_guarded_scan_keeps_main_module_visitors(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("def handler():\n    return 1\n", encoding="utf-8")
    script = (
        "import ast, multiprocessing, sys\n"
        "from pathlib import Path\n"
        "class MainVisitor(ast.NodeVisitor):\n"
        "    def __init__(self, file, findings):\n"
        "        self.file, self.findings = file, findings\n"
        "    def visit_FunctionDef(self, node):\n"
        "        self.findings.append({'rule_id': 'CUSTOM-MAIN'})\n"
        "if __name__ == '__main__':\n"
        "    multiprocessing.set_start_method('spawn')\n"
        "    from skylos.scale.parallel_static import run_proc_file_parallel\n"
        "    path = Path(sys.argv[1])\n"
        "    (out,) = run_proc_file_parallel([path], {path: 'app'},\n"
        "        extra_visitors=(MainVisitor,), jobs=1, file_timeout=30,\n"
        "        project_root=path.parent)\n"
        "    print(type(out).__name__, [row['rule_id'] for row in out[8]])\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script, str(source)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip().splitlines()[-1] == "tuple ['CUSTOM-MAIN']"


def test_go_file_work_runs_under_the_file_deadline(tmp_path, monkeypatch):
    files = _go_module(tmp_path)
    monkeypatch.setattr(go, "run_go_engine_for_module", _parent_go_engine)
    try:
        slow, quick = run_proc_file_parallel(
            files,
            {file: file.stem for file in files},
            jobs=1,
            _worker_fn=_go_worker,
            file_timeout=0.3,
            project_root=tmp_path,
        )
    finally:
        go.clear_go_cache()

    assert isinstance(slow, WorkerTimeout)
    assert slow.timeout_seconds == 0.3
    label, rules, worker_pid = quick
    assert (label, rules) == ("quick", ["SKY-D211"])
    assert worker_pid != os.getpid()


def test_guarded_go_scan_matches_the_serial_scan(tmp_path, monkeypatch):
    _go_module(tmp_path)
    monkeypatch.setattr(go, "run_go_engine_for_module", _parent_go_engine)
    monkeypatch.setattr(
        analyzer,
        "_go_engine_analysis_report",
        lambda files: {"status": "available", "file_count": len(files)},
    )

    def go_findings(file_timeout):
        report = json.loads(
            analyzer.analyze(
                str(tmp_path),
                enable_danger=True,
                enable_dead_code=False,
                file_timeout=file_timeout,
            )
        )
        assert report["analysis_errors"] == []
        return sorted(
            (Path(row["file"]).name, row["rule_id"], row["line"])
            for row in report["danger"]
        )

    try:
        serial = go_findings(0)
        guarded = go_findings(30)
    finally:
        go.clear_go_cache()

    assert serial == [("quick.go", "SKY-D211", 3), ("slow.go", "SKY-D211", 3)]
    assert guarded == serial


@pytest.mark.parametrize("file_timeout", [0, 30])
def test_go_source_vanishing_before_the_module_pass_is_reported(
    tmp_path, monkeypatch, file_timeout
):
    _, vanished = _go_module(tmp_path)
    engine_runs = []
    run_files = analyzer.run_proc_file_parallel

    def vanish_after_discovery(files, *args, **kwargs):
        vanished.unlink()
        return run_files(files, *args, **kwargs)

    def engine(module_root, *, source_files=None):
        engine_runs.append(source_files)
        return _parent_go_engine(module_root, source_files=source_files)

    monkeypatch.setattr(analyzer, "run_proc_file_parallel", vanish_after_discovery)
    monkeypatch.setattr(go, "run_go_engine_for_module", engine)
    monkeypatch.setattr(
        analyzer,
        "_go_engine_analysis_report",
        lambda files: {"status": "available", "file_count": len(files)},
    )
    try:
        report = json.loads(
            analyzer.analyze(
                str(tmp_path),
                enable_danger=True,
                enable_dead_code=False,
                file_timeout=file_timeout,
            )
        )
    finally:
        go.clear_go_cache()

    assert engine_runs == []
    assert report.get("danger", []) == []
    assert [
        (row["kind"], "Invalid admitted Go source scope" in row["message"])
        for row in report["analysis_errors"]
    ] == [("language_engine_unavailable", True)]


_MANY_PARAMETERS = "package mod\n\nfunc Wide(a, b, c, d, e, f, g, h int) {}\n"


@pytest.mark.skipif(go.GO_LANG is None, reason="tree-sitter-go")
def test_guarded_go_worker_skips_a_source_replaced_by_a_symlink(tmp_path, monkeypatch):
    files = _go_module(tmp_path)
    outside = tmp_path.parent / f"{tmp_path.name}-outside.go"
    outside.write_text(_MANY_PARAMETERS, encoding="utf-8")
    collect = parallel_static._go_file_facts
    monkeypatch.setattr(go, "run_go_engine_for_module", _parent_go_engine)

    def collect_then_swap(*args):
        facts = collect(*args)
        files[1].unlink()
        files[1].symlink_to(outside)
        return facts

    monkeypatch.setattr(parallel_static, "_go_file_facts", collect_then_swap)
    try:
        _, quick = run_proc_file_parallel(
            files,
            {file: file.stem for file in files},
            jobs=1,
            file_timeout=30,
            project_root=tmp_path,
        )
    finally:
        go.clear_go_cache()

    assert not isinstance(quick, worker_deadlines.WorkerCrash)
    assert (quick[0], quick[6], quick[7]) == ([], [], [])


@pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="POSIX interval timer")
def test_worker_deadline_preserves_caller_interval_timer():
    previous = signal.getitimer(signal.ITIMER_REAL)
    previous_handler = signal.signal(signal.SIGALRM, signal.SIG_IGN)
    try:
        signal.setitimer(signal.ITIMER_REAL, 9)
        results = run_guarded_file_jobs(
            [("quick.py", (0, "quick"))], _measure_sleep, file_timeout=2
        )
        assert results[0][1][0] == "quick"
        assert signal.getitimer(signal.ITIMER_REAL)[0] > 0
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)
        signal.setitimer(signal.ITIMER_REAL, *previous)
