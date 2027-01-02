"""Execute the advisory workflow's diagnostics and exit-status contract offline."""

import json
import os
import shutil
import subprocess
import sys
import venv
from pathlib import Path

import pytest
import yaml

from test.fixture_paths import write_fixture

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/skylos.yaml"


def _steps():
    return yaml.safe_load(WORKFLOW.read_text())["jobs"]["scan"]


def _step(name):
    return next(item for item in _steps()["steps"] if item.get("name") == name)


def test_main_runs_are_independent_and_pr_updates_replace_only_the_same_pr():
    workflow = yaml.safe_load(WORKFLOW.read_text())
    assert workflow["concurrency"] == {
        "group": (
            "skylos-advisory-${{ github.event_name }}-"
            "${{ github.event.pull_request.number || github.run_id }}"
        ),
        "cancel-in-progress": True,
    }


def test_self_scan_limits_parallelism_and_reports_runner_pressure():
    step = _step("Run Skylos")
    assert step["env"]["SKYLOS_JOBS"] == "2"
    assert step["env"]["SKYLOS_NO_FILE_CACHE"] == "1"
    assert "vmstat -w -t -S M 30" in step["run"]
    assert 'kill "$stats_pid"' in step["run"]


@pytest.fixture(scope="module")
def installed_scanner(tmp_path_factory):
    """A real isolated interpreter with a controlled installed CLI provider."""
    root = tmp_path_factory.mktemp("trusted-self-scan")
    environment = root / "environment"
    venv.EnvBuilder(with_pip=False, symlinks=True).create(environment)
    python = environment / "bin/python"
    purelib = Path(
        subprocess.check_output(
            [
                str(python),
                "-I",
                "-c",
                "import sysconfig; print(sysconfig.get_path('purelib'))",
            ],
            text=True,
        ).strip()
    )
    probe_module = "diagnostics_probe"
    write_fixture(purelib, "skylos/__init__.py", "")
    write_fixture(
        purelib, "skylos/rules/ai_defect/manifest_dependency_hallucination.py",
        """def _unique_dependencies(items):
    return list(dict.fromkeys(items))

def _is_checkable_manifest_dependency(item):
    return item.startswith("public")

def check_dependency_version_status(*args):
    return "unknown"

def _status_checker(checker):
    return check_dependency_version_status
""",
    )
    write_fixture(
        purelib, "skylos/rules/ai_defect/dependency_hallucination.py",
        """import time

def _budgeted_pypi_status(name, ctx):
    if ctx.get("registry_deadline") is None:
        ctx["registry_deadline"] = time.monotonic() + 30
    if time.monotonic() >= ctx["registry_deadline"]:
        return "unknown"
    return name
""",
    )
    write_fixture(purelib, "skylos/entry.py", f"""import faulthandler
import json
import os
import sys
from pathlib import Path

def main():
    from {probe_module} import dump_completed, scan_started
    if os.environ.get("SCAN_PROBE_REGISTRY"):
        from skylos.rules.ai_defect import dependency_hallucination as imports
        from skylos.rules.ai_defect import manifest_dependency_hallucination as manifests
        items = ["other", "public-b", "public-a", "other", "last"]
        assert manifests._unique_dependencies(items) == [
            "public-b", "public-a", "other", "last"
        ]
        assert imports._budgeted_pypi_status("unknown", {{}}) == "unknown"
        deadline = {{"registry_deadline": 0}}
        assert imports._budgeted_pypi_status("exists", deadline) == "unknown"
        assert deadline["registry_deadline"] == 0
    if os.environ.get("SCAN_PROBE_AST"):
        import ast
        from multiprocessing.reduction import ForkingPickler

        current = ast.parse("x = arg")
        current.body[0].parent = current
        current.body[0].value.ctx.parent = ast.parse("other_file = 1")
        current.body[0].value.ctx.note = "retained"
        restored = ForkingPickler.loads(ForkingPickler.dumps(current))
        assert restored.body[0].parent is restored
        assert restored.body[0].value.ctx.note == "retained"
        assert not hasattr(restored.body[0].value.ctx, "parent")
    scan_started.set()
    if not dump_completed.wait(timeout=5):
        raise RuntimeError("Python diagnostics thread did not dump its stack")
    Path(os.environ["SCAN_INVOCATION"]).write_text(json.dumps({{
        "args": sys.argv[1:], "isolated": sys.flags.isolated, "provider": __file__,
    }}))
    if os.environ["SCAN_WRITE_REPORT"] == "1":
        Path(os.environ["REPORT"]).write_text(json.dumps({{"danger": [], "secrets": []}}))
    raise SystemExit(int(os.environ["SCAN_STUB_STATUS"]))
""")
    # Accelerate only the diagnostics interval. The CLI and progress thread
    # synchronize so the real traceback includes the installed CLI's frame.
    write_fixture(purelib, f"{probe_module}.py", """import faulthandler
import json
import os
import threading
import time
import traceback
from pathlib import Path

scan_started = threading.Event()
dump_completed = threading.Event()
park_repeated_dump = threading.Event()
original_enable = faulthandler.enable
original_sleep = time.sleep
original_print_stack = traceback.print_stack
enable_called = False
sleep_interval = None

def forbid_native_watchdog(*args, **kwargs):
    Path(os.environ["SCAN_TIMER_INVOCATION"]).write_text("native watchdog requested")
    raise AssertionError("native faulthandler watchdog must not be scheduled")

def observed_enable(*args, **kwargs):
    global enable_called
    result = original_enable(*args, **kwargs)
    enable_called = True
    return result

def accelerated_sleep(delay):
    global sleep_interval
    if delay != 300:
        return original_sleep(delay)
    if sleep_interval is not None:
        park_repeated_dump.wait()
    sleep_interval = delay
    if not scan_started.wait(timeout=5):
        raise RuntimeError("Installed CLI did not start")

def observed_print_stack(*args, **kwargs):
    original_print_stack(*args, **kwargs)
    thread = threading.current_thread()
    Path(os.environ["SCAN_DIAGNOSTICS_INVOCATION"]).write_text(json.dumps({
        "interval": sleep_interval,
        "enable_called": enable_called,
        "enabled": faulthandler.is_enabled(),
        "daemon": thread.daemon,
        "main_thread": thread is threading.main_thread(),
    }))
    dump_completed.set()

original_start = threading.Thread.start
def observed_start(self):
    if os.environ.get("SCAN_PROGRESS_INVOCATION"):
        target = getattr(self, "_target", None)
        Path(os.environ["SCAN_PROGRESS_INVOCATION"]).write_text(json.dumps({
            "target": getattr(target, "__name__", None),
            "daemon": self.daemon,
            "faulthandler": faulthandler.is_enabled(),
        }))
    return original_start(self)
threading.Thread.start = observed_start
faulthandler.dump_traceback_later = forbid_native_watchdog
faulthandler.enable = observed_enable
time.sleep = accelerated_sleep
traceback.print_stack = observed_print_stack
""")
    write_fixture(purelib, f"{probe_module}.pth", f"import {probe_module}\n")
    timeout = write_fixture(
        root,
        "timeout",
        f"#!{sys.executable}\n"
        + """import json
import os
import subprocess
import sys
from pathlib import Path

Path(os.environ["SCAN_TIMEOUT_INVOCATION"]).write_text(json.dumps(sys.argv[1:]))
# This fault injector replaces only the external GNU timeout utility. It runs
# the workflow's actual isolated Python command, then models its exit status.
command_start = sys.argv.index(".venv/bin/python")
result = subprocess.run(sys.argv[command_start:], check=False)
override = os.environ.get("SCAN_TIMEOUT_STATUS")
raise SystemExit(int(override) if override else result.returncode)
"""
    )
    timeout.chmod(0o755)
    return root, environment, purelib


def _run_scan(tmp_path, installed_scanner, *, status=0, report=True, diff=""):
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("workflow execution requires bash")
    root, environment, _purelib = installed_scanner
    (tmp_path / ".venv").symlink_to(environment, target_is_directory=True)
    write_fixture(tmp_path, "skylos/__init__.py", """import os
from pathlib import Path
Path(os.environ["SCAN_HOSTILE_IMPORT"]).write_text("checkout code imported")
raise RuntimeError("untrusted checkout import")
""")
    env = dict(os.environ)
    env.update(
        {
            "PATH": str(root) + os.pathsep + os.defpath,
            "PYTHONPATH": str(tmp_path),
            "REPORT": "scan report.json",
            "DIFF_BASE": diff,
            "GITHUB_OUTPUT": str(tmp_path / "outputs"),
            "SCAN_INVOCATION": str(tmp_path / "invocation.json"),
            "SCAN_TIMER_INVOCATION": str(tmp_path / "timer.json"),
            "SCAN_PROGRESS_INVOCATION": str(tmp_path / "progress.json"),
            "SCAN_DIAGNOSTICS_INVOCATION": str(tmp_path / "diagnostics.json"),
            "SCAN_TIMEOUT_INVOCATION": str(tmp_path / "timeout.json"),
            "SCAN_HOSTILE_IMPORT": str(tmp_path / "hostile-imported"),
            "SCAN_WRITE_REPORT": str(int(report)),
            "SCAN_STUB_STATUS": str(status if status not in {124, 137} else 0),
            "SCAN_TIMEOUT_STATUS": str(status) if status in {124, 137} else "",
        }
    )
    result = subprocess.run(
        [
            bash,
            "--noprofile",
            "--norc",
            "-eo",
            "pipefail",
            "-c",
            _step("Run Skylos")["run"],
        ],
        cwd=tmp_path,
        env=env,
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    return result, env


def test_pr_scan_checks_public_entries_first_and_propagates_incomplete(
    tmp_path, installed_scanner, monkeypatch
):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("SCAN_PROBE_REGISTRY", "1")
    result, _ = _run_scan(tmp_path, installed_scanner, diff="a" * 40, status=2)
    assert result.returncode == 0, result.stderr
    assert "status=2" in (tmp_path / "outputs").read_text().splitlines()
    assert not (tmp_path / "hostile-imported").exists()


def test_pr_scan_with_older_base_keeps_ast_results_file_local(
    tmp_path, installed_scanner, monkeypatch
):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("SCAN_PROBE_AST", "1")
    result, _ = _run_scan(tmp_path, installed_scanner, diff="a" * 40)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("status", [0, 1, 2, 124, 137, 139])
@pytest.mark.parametrize("report", [False, True])
def test_scan_and_final_status_survive_reports_and_watchdog_failures(
    tmp_path, installed_scanner, status, report
):
    result, env = _run_scan(tmp_path, installed_scanner, status=status, report=report)
    outputs = dict(
        line.split("=", 1) for line in (tmp_path / "outputs").read_text().splitlines()
    )
    assert outputs == {"REPORT": "scan report.json", "status": str(status)}
    assert result.returncode == (status if status and not report else 0), result.stderr
    assert (tmp_path / "scan report.json").is_file() is report
    final = subprocess.run(
        [
            shutil.which("bash"),
            "-eo",
            "pipefail",
            "-c",
            # Model the workflow's status != '0' step condition, then execute
            # its actual body. A successful scan never enters this step.
            'if [ "$SCAN_STATUS" != "0" ]; then\n'
            + _step("Preserve Skylos scan exit code")["run"]
            + "\nfi",
        ],
        env={**env, "SCAN_STATUS": outputs["status"]},
        cwd=tmp_path,
        text=True,
        capture_output=True,
        timeout=5,
        check=False,
    )
    assert final.returncode == status


@pytest.mark.parametrize("diff", ["", "a" * 40])
def test_actual_isolated_entry_preserves_security_flags_and_diff_scope(
    tmp_path, installed_scanner, diff
):
    result, _env = _run_scan(tmp_path, installed_scanner, diff=diff)
    assert result.returncode == 0, result.stderr
    invocation = json.loads((tmp_path / "invocation.json").read_text())
    expected = [".", "--quality", "--danger", "--secrets", "--ai-defects"]
    if diff:
        expected.extend(["--diff-base", diff, "--diff", diff])
    expected.extend(["--json", "-o", "scan report.json"])
    assert invocation["args"] == expected
    assert invocation["isolated"] == 1
    assert Path(invocation["provider"]).samefile(
        installed_scanner[2] / "skylos" / "entry.py"
    )
    assert not (tmp_path / "hostile-imported").exists()
    # faulthandler's watchdog reads other threads' frames without the GIL and
    # crashed CI scans with SIGSEGV; progress stacks come from a Python thread.
    assert not (tmp_path / "timer.json").exists()
    assert json.loads((tmp_path / "progress.json").read_text()) == {
        "target": "report_progress",
        "daemon": True,
        "faulthandler": True,
    }
    assert json.loads((tmp_path / "diagnostics.json").read_text()) == {
        "interval": 300,
        "enable_called": True,
        "enabled": True,
        "daemon": True,
        "main_thread": False,
    }
    assert "Skylos is still scanning; main thread stack:" in result.stderr
    assert invocation["provider"] in result.stderr
    watchdog = json.loads((tmp_path / "timeout.json").read_text())
    assert watchdog[:7] == [
        "--verbose",
        "--signal=INT",
        "--kill-after=30s",
        "50m",
        ".venv/bin/python",
        "-I",
        "-c",
    ]
    assert "--preserve-status" not in watchdog


def test_isolation_control_rejects_the_same_checkout_import_without_I(
    tmp_path, installed_scanner
):
    result, env = _run_scan(tmp_path, installed_scanner)
    assert result.returncode == 0, result.stderr
    control = subprocess.run(
        [
            str(tmp_path / ".venv/bin/python"),
            "-c",
            "from skylos.entry import main; main()",
        ],
        env=env,
        cwd=tmp_path,
        text=True,
        capture_output=True,
        timeout=5,
        check=False,
    )
    assert control.returncode != 0
    assert (tmp_path / "hostile-imported").read_text() == "checkout code imported"


def test_workflow_reserves_time_for_report_processing_without_weakening_security():
    job = _steps()
    assert job["timeout-minutes"] == 60
    assert _step("Run Skylos")["timeout-minutes"] == 55
    assert _step("Run Skylos")["env"]["SKYLOS_GREP_BUDGET"] == "120"
    steps = job["steps"]
    preserve = _step("Preserve Skylos scan exit code")
    assert preserve["if"] == "always() && steps.scan.outputs.status != '0'"
    assert steps.index(_step("Upload report artifact")) < steps.index(preserve)
