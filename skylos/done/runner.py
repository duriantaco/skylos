"""SKY-A113: the tests pass, run by Skylos itself.

What an agent says about its own test run is ignored. Skylos runs the
configured test command, reads the JUnit XML it writes, and decides:

* pass: every test that ran passed (or failed once and passed on a rerun,
  which is reported as flaky);
* fail: a test failed twice;
* incomplete: the run did not finish within the budget, produced no
  results, exited with an error it did not explain, or a test in a changed
  test file did not report a result although its file ran;
* skipped: there is no test command to run.

For pytest, Skylos adds its own ``--junitxml`` (xunit1, which records each
test's file) and drops PYTEST_ADDOPTS/PYTEST_PLUGINS from the environment, so
neither the change nor the CI step can narrow the run. A pytest run passes
only with evidence from Skylos's probe plugin (loaded under a new random
module name each run): the installed pytest ran, the JUnit report is the one
pytest wrote, and the exit status is the session's own.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING
from xml.etree import ElementTree

from skylos.core.safe_cache_io import (
    _fallback_output_parent_is_safe,
    _open_output_parent,
)
from skylos.done.base import Comparison
from skylos.done.config import DoneConfig
from skylos.done.inventory import TestItem

if TYPE_CHECKING:
    from skylos.done.go_coverage import GoCoverage

RULE_ID = "SKY-A113"

MAX_JUNIT_BYTES = 64 * 1024 * 1024
# More subtest reports than this in one run is not credible evidence.
_MAX_SUBTESTS = 10_000_000
MAX_RERUN_TESTS = 50
OUTPUT_TAIL_CHARS = 4000
_MIN_RERUN_SECONDS = 5.0
_STRIPPED_ENV = (
    "PYTEST_ADDOPTS",
    "PYTEST_PLUGINS",
    "SKYLOS_DONE_MUTANT",
    "SKYLOS_DONE_TRACE",
    "SKYLOS_DONE_DESELECTED",
)
# Files that hold pytest settings or hooks at the root; the first five alone
# mark a pytest project.
_PYTEST_CONFIG_FILES = (
    "pytest.toml",
    ".pytest.toml",
    "pytest.ini",
    ".pytest.ini",
    "conftest.py",
    "tox.ini",
    "setup.cfg",
)

# A standalone pytest plugin (pytest_probe.py, which imports nothing from
# Skylos, so it loads in any environment), copied next to each run. It records
# pytest's own deselections and the run's evidence, maps changed lines to the
# tests that run them, and loads a mutant in memory for the changed-lines
# check. Each run gets its own random module name, so no file in the
# repository can stand in for it.
_PLUGIN_MODULE = "skylos_done_pytest_plugin"
_PLUGIN_SOURCE = Path(__file__).with_name("pytest_probe.py").read_text(encoding="utf-8")
_MAX_DESELECTED_BYTES = 16 * 1024 * 1024
_MAX_TRACE_BYTES = 64 * 1024 * 1024
_MAX_EVIDENCE_BYTES = 16 * 1024 * 1024
_RUNNER_MODULES = ("pytest", "_pytest", "pluggy")
# Strict runs start Python isolated (-I: no current directory, PYTHONPATH or
# user site at startup), import the installed pytest and its plugins, and
# only then put the checkout and PYTHONPATH in front, as ``python -m`` would.
_ISOLATED_PYTEST = """\
import os, sys
import pytest
from _pytest.config import default_plugins
for name in default_plugins:
    __import__("_pytest." + name)
paths = os.environ.get("PYTHONPATH", "").split(os.pathsep)
sys.path[:0] = [os.getcwd(), *filter(None, paths)]
raise SystemExit(pytest.console_main())
"""

# Where the project's own interpreter lives when no test_command is set: the
# Python running Skylos (pipx, uv tool, another venv) usually lacks the
# project's dependencies, so every test would fail to import.
_REPO_VENV_DIRECTORIES = (".venv", "venv")
_PATH_PYTHONS = ("python3", "python")
_PYTEST_PROBE = (
    "import importlib.util, sys; sys.exit(importlib.util.find_spec('pytest') is None)"
)
_PYTEST_PROBE_TIMEOUT = 15.0
_MAX_VENV_SITE_DIRS = 8
_path_python_has_pytest_cache: dict[str, bool] = {}


@dataclass(frozen=True)
class CaseResult:
    file: str | None
    classname: str
    name: str
    line: int | None
    outcome: str  # "passed", "failed", "error" or "skipped"
    message: str = ""
    seconds: float = 0.0
    # The exception or failure type, when the results name one
    # ("AssertionError", "ImportError"); "" when unknown.
    kind: str = ""
    # The enclosing <testsuite>'s hostname: Playwright's project ("webkit"),
    # so one test's runs in several projects stay apart; elsewhere the
    # machine's name, the same for every result.
    suite: str = ""

    @property
    def classes(self) -> tuple[str, ...]:
        """Class chain inside the module, from an xunit1 classname."""
        if not self.file:
            return ()
        parts = self.classname.split(".") if self.classname else []
        # classname is "<module path from pytest's rootdir>.<classes>". The
        # rootdir may differ from the repository root, so anchor on the
        # module's own name rather than its full dotted path.
        module = PurePosixPath(self.file).with_suffix("").parts
        candidates = [
            (size, start + size)
            for size in range(1, len(module) + 1)
            for start in range(len(parts) - size + 1)
            if tuple(parts[start : start + size]) == module[-size:]
        ]
        if candidates:
            _, end = max(candidates, key=lambda match: (match[0], -match[1]))
            return tuple(parts[end:])
        return ()

    @property
    def node_id(self) -> str | None:
        if not self.file:
            return None
        return "::".join((self.file, *self.classes, self.name))


@dataclass
class TestRunResult:
    status: str
    reason: str
    command: str = ""
    seconds: float = 0.0
    run: int = 0
    passed: int = 0
    skipped: int = 0
    failures: list[CaseResult] = field(default_factory=list)
    flaky: list[CaseResult] = field(default_factory=list)
    missing: list[TestItem] = field(default_factory=list)
    missing_cases: list[tuple[TestItem, int, int]] = field(default_factory=list)
    # Computed parametrized tests whose case sources this change edits.
    unknown_cases: list[tuple[TestItem, str]] = field(default_factory=list)
    # Ids of missing_cases tests whose total the base's own collection gave.
    base_case_totals: set[str] = field(default_factory=set)
    silent_files: list[str] = field(default_factory=list)
    # JUnit results that passed on the base and did not run here. These
    # include Go subtests outside the static inventory (base_evidence.py).
    stopped: list[CaseResult] = field(default_factory=list)
    output_tail: str = ""
    auto_command: bool = False
    pytest: bool = False
    # Changed-lines check: which tests ran each traced line (repository-
    # relative path and line -> node ids), per-test seconds, and how the
    # trace went. None when no trace was requested.
    line_map: dict[tuple[str, int], set[str]] | None = None
    import_lines: set[tuple[str, int]] = field(default_factory=set)
    trace: dict | None = None
    node_seconds: dict[str, float] = field(default_factory=dict)
    # Every case the first run reported (the base rerun picks controls here).
    cases: list[CaseResult] = field(default_factory=list)
    exit_code: int | None = None
    error: str | None = None
    junit_sha256: str | None = None
    argv: tuple[str, ...] = ()
    # Status and reason before escalate_missing made a pass unfinished.
    unescalated: tuple[str, str] | None = None
    go_coverage: GoCoverage | None = None


@dataclass(frozen=True)
class _Invocation:
    argv: tuple[str, ...]
    pytest: bool
    auto: bool


def run_tests(
    comparison: Comparison,
    config: DoneConfig,
    *,
    changed_tests: list[TestItem],
    base_tests: list[TestItem] | None = None,
    deadline: float | None = None,
    trace_targets: dict[str, list[int]] | None = None,
    environment: Mapping[str, str] | None = None,
    strict_evidence: bool = False,
) -> TestRunResult:
    root = comparison.root
    invocation = _invocation(root, config)
    if invocation is None:
        if _looks_like_pytest_project(root):
            # A pytest project, but the Python running Skylos has no pytest.
            reason = (
                "pytest isn't installed in this environment; install it "
                "(pip install pytest) or set test_command in [tool.skylos.done]"
            )
        else:
            reason = (
                "no test command: set test_command in [tool.skylos.done] "
                "(no pytest project was found to run automatically)"
            )
        return TestRunResult(status="skipped", reason=reason)
    from skylos.done.test_config import base_excluded_tests, computed_case_changes

    if not comparison.changed:
        # Nothing changed (the base checked against itself), so nothing can
        # have stopped a test from running or dropped a case: there is no
        # result to account for.
        changed_tests = []
    excluded = (
        base_excluded_tests(
            comparison, changed_tests, invocation.argv, base_tests=base_tests
        )
        if invocation.pytest
        else set()
    )
    case_changes = (
        computed_case_changes(comparison, changed_tests, base_tests, skip=excluded)
        if invocation.pytest
        else {}
    )
    budget_end = deadline or (time.monotonic() + config.test_budget_seconds)
    workdir = Path(tempfile.mkdtemp(prefix="skylos-done-")).resolve()
    try:
        first, result = _initial_run(
            comparison,
            config,
            invocation,
            workdir,
            budget_end,
            trace_targets,
            environment,
            strict_evidence,
        )
        if result.status != "fail" or not invocation.pytest:
            return _with_missing(
                result, first, changed_tests, invocation, excluded, case_changes
            )

        # Rerun what failed once: a test that passes now is flaky, not failed.
        rerun_ids = [c.node_id for c in result.failures if c.node_id][:MAX_RERUN_TESTS]
        if rerun_ids and budget_end - time.monotonic() > _MIN_RERUN_SECONDS:
            second = _run_once(
                root,
                config,
                invocation,
                tuple(rerun_ids),
                workdir / "rerun.xml",
                budget_end,
                environment=environment,
                strict_evidence=strict_evidence,
            )
            if (
                second.error is None
                and second.cases
                and second.probe_problem is None
                and (not strict_evidence or second.exit_code in (0, 1))
            ):
                passed_now = {c.node_id for c in second.cases if c.outcome == "passed"}
                result.flaky = [c for c in result.failures if c.node_id in passed_now]
                result.failures = [
                    c for c in result.failures if c.node_id not in passed_now
                ]
                if not result.failures:
                    result.status = "pass"
                    result.reason = (
                        f"{result.passed + len(result.flaky)} of {result.run} tests passed; "
                        f"{len(result.flaky)} failed once and passed on a rerun (flaky)"
                    )
        return _with_missing(
            result, first, changed_tests, invocation, excluded, case_changes
        )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Changed-lines check support: line tracing and mutant runs
# ---------------------------------------------------------------------------


def _initial_run(
    comparison: Comparison,
    config: DoneConfig,
    invocation: _Invocation,
    workdir: Path,
    budget_end: float,
    trace_targets: dict[str, list[int]] | None,
    environment: Mapping[str, str] | None,
    strict_evidence: bool,
) -> tuple[_RunOutcome, TestRunResult]:
    """Collect test outcomes and any execution evidence before selective reruns."""
    root = comparison.root
    shown = _shown_command(invocation)
    trace_env, trace_out = _trace_environment(
        root, workdir, trace_targets if invocation.pytest else None
    )
    profile = None
    if trace_targets is not None and not invocation.pytest:
        from skylos.done.go_coverage import prepare_profile, read_profile

        profile = prepare_profile(comparison, invocation.argv, workdir, environment)
        if profile is not None:
            invocation = replace(invocation, argv=profile.argv)
    first = _run_once(
        root,
        config,
        invocation,
        (),
        workdir / "run.xml",
        budget_end,
        extra_env=trace_env,
        environment=environment,
        strict_evidence=strict_evidence,
    )
    result = _assess(first, invocation, shown, strict_evidence=strict_evidence)
    result.pytest = invocation.pytest
    result.node_seconds = {c.node_id: c.seconds for c in first.cases if c.node_id}
    result.cases = list(first.cases)
    if trace_out is not None:
        _read_trace(result, trace_out, root)
    if profile is not None and result.status == "pass":
        result.go_coverage = read_profile(profile)
    return first, result


def _trace_environment(
    root: Path, workdir: Path, targets: dict[str, list[int]] | None
) -> tuple[dict[str, str], Path | None]:
    """Environment that asks the probe to trace ``targets`` (repo-relative)."""
    if not targets:
        return {}, None
    request = workdir / "trace-request.json"
    out = workdir / "trace.json"
    with os.fdopen(_create_log(request), "w", encoding="utf-8") as handle:
        json.dump(
            {
                "targets": {
                    str((root / path).resolve()): sorted(lines)
                    for path, lines in targets.items()
                },
                "out": str(out),
            },
            handle,
        )
    return {"SKYLOS_DONE_TRACE": str(request)}, out


def _read_trace(result: TestRunResult, out: Path, root: Path) -> None:
    raw = _read_regular(out, _MAX_TRACE_BYTES)
    data = None
    if raw is not None:
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            data = None
    if not isinstance(data, dict) or not isinstance(data.get("hits"), dict):
        result.trace = {"ok": False, "reason": "the test run wrote no line trace"}
        return
    real_root = root.resolve()

    def relative(path) -> str | None:
        try:
            return Path(str(path)).resolve().relative_to(real_root).as_posix()
        except (OSError, ValueError):
            return None

    prefix = ""
    rootdir = relative(data.get("rootdir", ""))
    if rootdir and rootdir != ".":
        prefix = rootdir + "/"
    line_map: dict[tuple[str, int], set[str]] = {}
    for node, hits in data["hits"].items():
        if not isinstance(hits, list):
            continue
        for item in hits:
            if not (
                isinstance(item, list) and len(item) == 2 and isinstance(item[1], int)
            ):
                continue
            path = relative(item[0])
            if path is None:
                continue
            if node:
                line_map.setdefault((path, item[1]), set()).add(
                    prefix + without_xdist_group(str(node))
                )
            else:
                # Ran while modules were imported, outside any test.
                result.import_lines.add((path, item[1]))
    result.line_map = line_map
    result.trace = {
        "ok": not data.get("lost"),
        "reason": "another tool replaced the line tracer" if data.get("lost") else "",
        "backend": str(data.get("backend") or ""),
        "loaded": {p for p in map(relative, data.get("loaded") or []) if p},
        "shadowed": {
            p: str(other)
            for target, other in (data.get("shadowed") or {}).items()
            if (p := relative(target))
        },
    }


@dataclass(frozen=True)
class MutantRun:
    outcome: str  # "killed", "survived" or "not_checked"
    reason: str = ""
    seconds: float = 0.0


def run_mutant(
    comparison: Comparison,
    config: DoneConfig,
    *,
    node_ids: list[str],
    path: str,
    source: str,
    timeout: float,
) -> MutantRun:
    """Run ``node_ids`` with ``path`` replaced in memory by ``source``.

    Killed: a test failed (or the run hung past ``timeout``, which counts as
    detected). Survived: every test passed with the mutant loaded. Anything
    else (the mutant never loaded, nothing ran) is not checked.
    """
    root = comparison.root
    invocation = _invocation(root, config)
    if invocation is None or not invocation.pytest or not node_ids:
        return MutantRun("not_checked", "needs pytest and a test that runs the line")
    workdir = Path(tempfile.mkdtemp(prefix="skylos-mutant-")).resolve()
    try:
        flag = workdir / "loaded.json"
        request = workdir / "mutant.json"
        with os.fdopen(_create_log(request), "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "file": str((root / path).resolve()),
                    "source": source,
                    "loaded_flag": str(flag),
                },
                handle,
            )
        outcome = _run_once(
            root,
            config,
            invocation,
            tuple(node_ids),
            workdir / "mutant.xml",
            time.monotonic() + max(1.0, timeout),
            extra_env={"SKYLOS_DONE_MUTANT": str(request)},
        )
        loaded = _read_regular(flag, 4096) is not None
        seconds = round(outcome.seconds, 1)
        if outcome.error == "timeout":
            if loaded:
                return MutantRun("killed", "the tests hung with the change", seconds)
            return MutantRun(
                "not_checked", "the run timed out before the code loaded", seconds
            )
        if not loaded:
            return MutantRun(
                "not_checked",
                "the tests did not load this file from the repository",
                seconds,
            )
        if any(c.outcome in {"failed", "error"} for c in outcome.cases):
            return MutantRun("killed", "", seconds)
        passed = [c for c in outcome.cases if c.outcome == "passed"]
        if passed and outcome.exit_code == 0:
            return MutantRun("survived", "", seconds)
        if outcome.exit_code not in (0, None, 5):
            return MutantRun("killed", "the test run failed with the change", seconds)
        return MutantRun("not_checked", "no test ran", seconds)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Choosing and running the command
# ---------------------------------------------------------------------------


def _invocation(root: Path, config: DoneConfig) -> _Invocation | None:
    if config.test_command:
        argv = tuple(config.test_command)
        return _Invocation(argv, _is_pytest(argv), auto=False)
    if _looks_like_pytest_project(root):
        python = _project_python(root)
        if python is not None:
            return _Invocation((python, "-m", "pytest"), True, auto=True)
    return None


def _is_within(path: Path, root: Path) -> bool:
    candidate = Path(os.path.abspath(path))
    lexical = Path(os.path.abspath(root))
    try:
        bases = (lexical, root.resolve())
    except (OSError, RuntimeError):
        bases = (lexical,)
    return any(base == candidate or base in candidate.parents for base in bases)


def _venv_python(env_dir: Path, *, in_repo: bool) -> str | None:
    """The interpreter of the virtualenv at ``env_dir`` when pytest is
    installed in it. Checked on disk; nothing is run. An in-repository
    environment must be a real directory, not a symlink out of the checkout
    (its ``python`` is normally a symlink to the base interpreter)."""
    windows = os.name == "nt"
    scripts = env_dir / ("Scripts" if windows else "bin")
    python = scripts / ("python.exe" if windows else "python")
    try:
        if in_repo and not all(
            stat.S_ISDIR(os.lstat(directory).st_mode)
            for directory in (env_dir, scripts)
        ):
            return None
        if not (python.is_file() and os.access(python, os.X_OK)):
            return None
        if windows:
            site_dirs = [env_dir / "Lib" / "site-packages"]
        else:
            site_dirs = sorted((env_dir / "lib").glob("python*/site-packages"))
        return (
            str(python)
            if any(
                (site / "pytest" / "__init__.py").is_file()
                for site in site_dirs[:_MAX_VENV_SITE_DIRS]
            )
            else None
        )
    except OSError:
        return None


def _path_python_has_pytest(python: str) -> bool:
    cached = _path_python_has_pytest_cache.get(python)
    if cached is not None:
        return cached
    try:
        # -I: no current directory, user site or PYTHON* variables, so the
        # probe cannot import anything from the repository.
        probe = subprocess.run(
            [python, "-I", "-c", _PYTEST_PROBE],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=_PYTEST_PROBE_TIMEOUT,
            check=False,
        )
        result = probe.returncode == 0
    except (OSError, subprocess.SubprocessError):
        result = False
    _path_python_has_pytest_cache[python] = result
    return result


def _project_python(root: Path) -> str | None:
    """The interpreter to run the project's tests with, first match wins:
    the active virtualenv ($VIRTUAL_ENV), an in-repository ``.venv``/``venv``
    (each only with pytest installed), ``python3``/``python`` on PATH when it
    can import pytest, then the Python running Skylos when it has pytest.
    Only interpreters in the active virtualenv, the repository's own
    environment directories or absolute PATH entries outside the repository
    are considered."""
    virtual_env = os.environ.get("VIRTUAL_ENV", "")
    if virtual_env and os.path.isabs(virtual_env):
        python = _venv_python(Path(virtual_env), in_repo=False)
        if python is not None:
            return python
    for name in _REPO_VENV_DIRECTORIES:
        python = _venv_python(root / name, in_repo=True)
        if python is not None:
            return python
    for name in _PATH_PYTHONS:
        found = shutil.which(name)
        if (
            found
            and os.path.isabs(found)
            and not _is_within(Path(found), root)
            and _path_python_has_pytest(found)
        ):
            return found
    if importlib.util.find_spec("pytest"):
        return sys.executable
    return None


def _is_pytest(argv: tuple[str, ...]) -> bool:
    program = PurePosixPath(argv[0].replace("\\", "/")).name
    if program in {"pytest", "py.test"}:
        return True
    return (
        program.startswith("python")
        and len(argv) >= 3
        and argv[1] == "-m"
        and argv[2] == "pytest"
    )


def _looks_like_pytest_project(root: Path) -> bool:
    return has_pytest_config(root) or any(
        (root / name).is_dir() for name in ("tests", "test")
    )


def has_pytest_config(root: Path) -> bool:
    """pytest settings or a conftest.py at the root (a test/ directory alone
    is as likely to hold JavaScript tests)."""
    if any((root / name).is_file() for name in _PYTEST_CONFIG_FILES[:5]):
        return True
    pyproject = root / "pyproject.toml"
    try:
        if pyproject.is_file() and "[tool.pytest" in pyproject.read_text("utf-8"):
            return True
    except (OSError, UnicodeError):
        pass
    return False


def _shown_command(invocation: _Invocation) -> str:
    argv = list(invocation.argv)
    if invocation.auto:
        argv[0] = "python"
    return " ".join(argv)[:120]


@dataclass
class _RunOutcome:
    exit_code: int | None
    seconds: float
    cases: list[CaseResult]
    junit_found: bool
    output_tail: str
    error: str | None = None  # "timeout", "not_found" or "junit_unreadable"
    deselected: frozenset[str] = frozenset()
    junit_expected: bool = False
    junit_sha256: str | None = None
    argv: tuple[str, ...] = ()
    # Why a pytest run's results cannot count as a pass (see _probe_problem).
    probe_problem: str | None = None


def _run_once(
    root: Path,
    config: DoneConfig,
    invocation: _Invocation,
    node_ids: tuple[str, ...],
    junit_path: Path,
    budget_end: float,
    *,
    extra_env: dict[str, str] | None = None,
    environment: Mapping[str, str] | None = None,
    strict_evidence: bool = False,
) -> _RunOutcome:
    argv = list(invocation.argv)
    probe = None
    isolated = strict_evidence and invocation.pytest and argv[1:3] == ["-m", "pytest"]
    if invocation.pytest:
        try:
            probe = _install_probe(junit_path.parent)
        except OSError as exc:
            return _RunOutcome(
                None, 0.0, [], False, str(exc), "not_found", argv=tuple(argv)
            )
        if isolated:
            # Bytecode only from this run's own cache: a .pyc planted in a
            # shared __pycache__ (the environment, the standard library) is
            # never read.
            pycache = f"pycache_prefix={junit_path.parent / 'pycache'}"
            argv[1:3] = ["-I", "-B", "-X", pycache, "-c", _ISOLATED_PYTEST]
        argv += [
            f"--junitxml={junit_path}",
            "-o",
            "junit_family=xunit1",
            "-o",
            "junit_logging=no",
            "-p",
            probe.stem,
            *([f"--confcutdir={root}"] if isolated else []),
            *node_ids,
        ]
        junit = junit_path
    else:
        junit = (root / config.junit_xml) if config.junit_xml else None

    source = os.environ if environment is None else environment
    env = {k: v for k, v in source.items() if k not in _STRIPPED_ENV}
    # Reading/importing the project's tests must not dirty an otherwise clean
    # checkout with bytecode that invalidates its receipt.
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    deselected_path = junit_path.with_suffix(".deselected.json")
    evidence_path = junit_path.with_suffix(".evidence.json")
    if invocation.pytest:
        env["PYTHONPATH"] = os.pathsep.join(
            p for p in (str(junit_path.parent), env.get("PYTHONPATH", "")) if p
        )
        env["SKYLOS_DONE_DESELECTED"] = str(deselected_path)
        env["SKYLOS_DONE_EVIDENCE"] = str(evidence_path)
        env.update(extra_env or {})
        try:
            evidence_path.unlink(missing_ok=True)  # only this run's evidence counts
        except OSError:
            pass
    log_path = junit_path.with_suffix(".log")
    started_wall = time.time()
    started = time.monotonic()
    timeout = budget_end - started
    if timeout <= 0:
        return _RunOutcome(None, 0.0, [], False, "", "timeout", argv=tuple(argv))
    # The test process runs repository code with our workdir paths in its
    # environment. Create the log exclusively and read it back through our own
    # descriptor, so a swapped-in symlink or FIFO cannot redirect or stall us.
    try:
        log_fd = _create_log(log_path)
    except OSError as exc:
        return _RunOutcome(
            None, 0.0, [], False, str(exc), "not_found", argv=tuple(argv)
        )
    try:
        try:
            process = subprocess.Popen(
                argv,
                cwd=str(root),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=log_fd,
                stderr=subprocess.STDOUT,
                start_new_session=(os.name == "posix"),
            )
        except FileNotFoundError:
            return _RunOutcome(None, 0.0, [], False, "", "not_found", argv=tuple(argv))
        except OSError as exc:
            return _RunOutcome(
                None, 0.0, [], False, str(exc), "not_found", argv=tuple(argv)
            )
        try:
            exit_code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill(process)
            return _RunOutcome(
                None,
                time.monotonic() - started,
                [],
                False,
                _tail(log_fd),
                "timeout",
                argv=tuple(argv),
            )
        except BaseException:
            # Ctrl-C reaches only Skylos: the tests run in their own session.
            # Stop them too, or they keep running (and writing) after we exit.
            _kill(process)
            raise
        if environment is not None and os.name == "posix":
            _kill(process)
        tail = _tail(log_fd)
    finally:
        os.close(log_fd)

    seconds = time.monotonic() - started
    cases: list[CaseResult] = []
    found = False
    error = None
    junit_sha256 = None
    evidence = None
    if probe is not None:
        evidence = _read_evidence(evidence_path, newer_than=started_wall - 1)
    if junit is not None:
        data = _read_regular(junit, MAX_JUNIT_BYTES, newer_than=started_wall - 1)
        if data is not None:
            found = True
            junit_sha256 = hashlib.sha256(data).hexdigest()
            parsed = _parse_junit_bytes(
                data,
                root,
                require_totals=strict_evidence and exit_code == 0,
                subtests=_probe_subtests(evidence),
            )
            if parsed is None:
                error = "junit_unreadable"
            else:
                cases = parsed
    probe_problem = None
    if probe is not None:
        probe_problem = _probe_problem(
            evidence,
            root=root,
            probe=probe,
            exit_code=exit_code,
            junit_sha256=junit_sha256,
            strict=strict_evidence,
        )
        cases = _from_run_directory(cases, evidence, root)
    return _RunOutcome(
        exit_code,
        seconds,
        cases,
        found,
        tail,
        error,
        _read_deselected(deselected_path),
        junit_expected=junit is not None,
        junit_sha256=junit_sha256,
        argv=tuple(argv),
        probe_problem=probe_problem,
    )


def _from_run_directory(
    cases: list[CaseResult], evidence: dict | None, root: Path
) -> list[CaseResult]:
    """pytest names files from its rootdir. When that is a folder inside the
    repository (a package's own pytest settings, ``pytest pkg/tests``), put
    the folder first, so results name repository paths like the inventory."""
    rootdir = evidence.get("rootdir") if isinstance(evidence, dict) else None
    if not isinstance(rootdir, str) or not cases:
        return cases
    try:
        prefix = Path(rootdir).relative_to(Path(os.path.realpath(root))).as_posix()
    except ValueError:
        return cases
    if prefix in ("", "."):
        return cases
    base = root / prefix
    return [
        replace(case, file=f"{prefix}/{case.file}")
        if case.file
        and not Path(case.file).is_absolute()
        and (base / case.file).is_file()
        else case
        for case in cases
    ]


def _install_probe(directory: Path) -> Path:
    """Copy the probe plugin into ``directory`` under a fresh module name."""
    path = directory / f"{_PLUGIN_MODULE}_{secrets.token_hex(8)}.py"
    with os.fdopen(_create_log(path), "w", encoding="utf-8") as handle:
        handle.write(_PLUGIN_SOURCE)
    return path


def _read_evidence(path: Path, *, newer_than: float) -> dict | None:
    raw = _read_regular(path, _MAX_EVIDENCE_BYTES, newer_than=newer_than)
    if raw is None:
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


_installed_files_cache: dict[str, str | None] = {}


def _installed_file(name: str) -> str | None:
    """Where the Python running Skylos imports ``name`` from."""
    if name not in _installed_files_cache:
        try:
            spec = importlib.util.find_spec(name)
        except (ImportError, ValueError):
            spec = None
        origin = getattr(spec, "origin", None)
        _installed_files_cache[name] = os.path.realpath(origin) if origin else None
    return _installed_files_cache[name]


def _probe_problem(
    data: dict | None,
    *,
    root: Path,
    probe: Path,
    exit_code: int | None,
    junit_sha256: str | None,
    strict: bool,
) -> str | None:
    """Why the probe's evidence does not back the run's results, or None.

    The probe writes its evidence after every other pytest_sessionfinish
    hook. Missing evidence means pytest or the probe was replaced or the run
    stopped early; a different JUnit digest or exit status means something
    rewrote the results or the exit code after pytest finished.
    """
    if data is None or data.get("version") != 1:
        return (
            "pytest finished without evidence from Skylos's probe plugin: "
            "pytest or the probe was replaced, or the run stopped before the "
            "session ended"
        )
    if data.get("probe") != os.path.realpath(probe):
        return "another module answered for Skylos's probe plugin"
    if data.get("injected"):
        return (
            "the test process set "
            + ", ".join(map(str, data["injected"]))
            + " again after Skylos removed it"
        )
    modules = data.get("modules") if isinstance(data.get("modules"), dict) else {}
    prefixes = [Path(p) for p in data.get("prefix") or () if isinstance(p, str)]
    for name in _RUNNER_MODULES:
        path = modules.get(name)
        # Inside the repository only as part of its own virtualenv (.venv).
        if (
            not isinstance(path, str)
            or (
                _is_within(Path(path), root)
                and not any(
                    _is_within(prefix, root) and _is_within(Path(path), prefix)
                    for prefix in prefixes
                )
            )
            or (strict and path != _installed_file(name))
        ):
            return f"the tests did not run with the installed {name} ({path})"
    if data.get("junit_sha256") != junit_sha256:
        return "the JUnit report changed after pytest wrote it"
    if data.get("exitstatus") != exit_code:
        return (
            f"pytest ended with exit status {data.get('exitstatus')}, "
            f"but the test process exited with {exit_code}"
        )
    if strict:
        inifile = data.get("inifile")
        if data.get("rootdir") != os.path.realpath(root) or (
            inifile is not None
            and not (isinstance(inifile, str) and _is_within(Path(inifile), root))
        ):
            return (
                "pytest read its settings from outside the checkout "
                f"(rootdir {data.get('rootdir')}, config file {inifile})"
            )
        outside = [
            path
            for path in data.get("plugins") or ()
            if not isinstance(path, str)
            or not (
                _is_within(Path(path), root)
                or _is_within(Path(path), probe.parent)
                or any(_is_within(Path(path), prefix) for prefix in prefixes)
            )
        ]
        if outside:
            return f"pytest loaded a plugin from outside the checkout: {outside[0]}"
    return None


def _create_log(path: Path) -> int:
    path = Path(os.path.abspath(path))
    parent = path.parent.resolve(strict=True)
    if path.parent != parent:
        raise OSError("The test log directory contains a symlink")
    output_path = parent / path.name
    try:
        output_path.resolve(strict=False).relative_to(parent)
    except (OSError, RuntimeError, ValueError) as exc:
        raise OSError("The test log path escapes its directory") from exc
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if os.open in os.supports_dir_fd and os.name != "nt" and hasattr(os, "O_NOFOLLOW"):
        directory_fd = _open_output_parent(output_path)
        if directory_fd is None:
            raise OSError("The test log directory cannot be opened without symlinks")
        try:
            return os.open(output_path.name, flags, 0o600, dir_fd=directory_fd)
        finally:
            os.close(directory_fd)
    if not _fallback_output_parent_is_safe(output_path):
        raise OSError("The test log path contains a symlink or an invalid parent")
    return os.open(output_path, flags, 0o600)


def _open_result(path: Path) -> int | None:
    """Pin every parent directory and open only the selected file's basename."""
    output_path = Path(os.path.abspath(path))
    try:
        output_path.resolve(strict=False).relative_to(output_path.parent)
    except (OSError, RuntimeError, ValueError):
        return None
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if os.open in os.supports_dir_fd and os.name != "nt" and hasattr(os, "O_NOFOLLOW"):
        directory_fd = _open_output_parent(output_path)
        if directory_fd is None:
            return None
        try:
            return os.open(output_path.name, flags, dir_fd=directory_fd)
        except OSError:
            return None
        finally:
            os.close(directory_fd)
    if not _fallback_output_parent_is_safe(output_path):
        return None
    # The fallback has rejected every symlink component. Keep the basename
    # inside that verified real parent when opening the selected result.
    parent = output_path.parent.resolve(strict=True)
    candidate = parent / output_path.name
    try:
        candidate.resolve(strict=False).relative_to(parent)
    except (OSError, RuntimeError, ValueError):
        return None
    try:
        before = candidate.lstat()
        if not stat.S_ISREG(before.st_mode):
            return None
        descriptor = os.open(candidate, flags)
    except OSError:
        return None
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            os.close(descriptor)
            return None
    except OSError:
        os.close(descriptor)
        return None
    return descriptor


def _read_regular(
    path: Path, max_bytes: int, *, newer_than: float | None = None
) -> bytes | None:
    """A regular file's bytes, never through a symlink and never blocking."""
    try:
        fd = _open_result(path)
    except OSError:
        return None
    if fd is None:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
            return None
        if newer_than is not None and info.st_mtime < newer_than:
            return None  # left over from an earlier run
        chunks = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        return data if len(data) <= max_bytes else None
    except OSError:
        return None
    finally:
        os.close(fd)


def _read_deselected(path: Path) -> frozenset[str]:
    raw = _read_regular(path, _MAX_DESELECTED_BYTES)
    if raw is None:
        return frozenset()
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return frozenset()
    if not isinstance(data, list):
        return frozenset()
    return frozenset(item for item in data if isinstance(item, str))


def _kill(process: subprocess.Popen) -> None:
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:  # pragma: no cover - Windows
            process.kill()
    except (OSError, ProcessLookupError):
        pass
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:  # pragma: no cover - defensive
        pass


def _tail(fd: int) -> str:
    try:
        size = os.fstat(fd).st_size
        os.lseek(fd, max(0, size - OUTPUT_TAIL_CHARS), os.SEEK_SET)
        return os.read(fd, OUTPUT_TAIL_CHARS).decode("utf-8", errors="replace")
    except OSError:
        return ""


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


def _assess(
    outcome: _RunOutcome,
    invocation: _Invocation,
    shown: str,
    *,
    strict_evidence: bool = False,
) -> TestRunResult:
    result = TestRunResult(
        status="incomplete",
        reason="",
        command=shown,
        seconds=round(outcome.seconds, 1),
        output_tail=outcome.output_tail,
        auto_command=invocation.auto,
        exit_code=outcome.exit_code,
        error=outcome.error,
        junit_sha256=outcome.junit_sha256,
        argv=outcome.argv,
    )
    if outcome.error == "timeout":
        result.reason = f"the tests ran out of time after {outcome.seconds:.0f} s (test_budget_seconds)"
        return result
    if outcome.error == "not_found":
        result.reason = f"the test command could not start: {shown}"
        return result
    if outcome.error == "junit_unreadable":
        result.reason = "the test results (JUnit XML) could not be read"
        return result

    cases = outcome.cases
    result.run = len(cases)
    result.passed = sum(c.outcome == "passed" for c in cases)
    result.skipped = sum(c.outcome == "skipped" for c in cases)
    result.failures = [c for c in cases if c.outcome in {"failed", "error"}]
    code = outcome.exit_code

    if not outcome.junit_found:
        if invocation.pytest or code is None or outcome.junit_expected:
            result.error = "missing_junit"
            result.reason = "the test command wrote no test results" + _last_line_hint(
                outcome.output_tail
            )
            return result
        # A command without JUnit output: only its exit code is evidence.
        result.status = "pass" if code == 0 else "fail"
        result.reason = (
            "the test command succeeded (no JUnit results: exit code only)"
            if code == 0
            else f"the test command failed with exit code {code} (no JUnit results)"
        )
        return result
    if result.failures:
        if strict_evidence and code not in (1, 2):
            result.error = "contradictory_junit"
            result.reason = (
                f"Test results report failures but pytest exited with code {code}"
            )
            return result
        result.status = "fail"
        result.reason = f"{len(result.failures)} of {result.run} tests failed"
        return result
    if result.run == 0 or result.run == result.skipped:
        result.reason = "no tests ran" if result.run == 0 else "every test was skipped"
        return result
    if code not in (0, None):
        result.error = "contradictory_junit"
        result.reason = (
            f"the test command exited with code {code} but reported no failing test"
        )
        return result
    if outcome.probe_problem:
        result.error = "probe_evidence"
        result.reason = outcome.probe_problem
        return result
    result.status = "pass"
    result.reason = f"{result.passed} of {result.run} tests passed" + (
        f" ({result.skipped} skipped)" if result.skipped else ""
    )
    return result


def _with_missing(
    result: TestRunResult,
    outcome: _RunOutcome,
    changed_tests: list[TestItem],
    invocation: _Invocation,
    base_excluded: set[str],
    case_changes: dict[str, str] | None = None,
) -> TestRunResult:
    """Inventory tests whose execution cannot be proved.

    Only statically proven base exclusions excuse a missing result. A runtime
    ``pytest_deselected`` notification comes from PR code and is not proof.
    A computed case total is trusted unless ``case_changes`` names the test;
    without ``case_changes`` none is.
    """
    cases = outcome.cases
    if not invocation.pytest or not cases or result.status == "incomplete":
        return result
    reported_files = {c.file for c in cases if c.file}
    reported = {}
    for case in cases:
        key = (case.file, case.classes, case.name.split("[", 1)[0])
        reported.setdefault(key, set()).add(case.name)
    expected = [t for t in changed_tests if t.id not in base_excluded]
    result.missing = [
        t
        for t in expected
        if t.path in reported_files and (t.path, t.classes, t.name) not in reported
    ]
    result.silent_files = sorted(
        {t.path for t in expected if t.path not in reported_files}
    )
    result.missing_cases = [
        (test, test.param_cases, count)
        for test in expected
        if test.param_cases is not None
        and (count := len(reported.get((test.path, test.classes, test.name), ()))) > 0
        and count < test.param_cases
    ]
    if case_changes is None:
        case_changes = {
            test.id: "its case sources were not checked"
            for test in expected
            if test.parametrized and test.param_cases is None
        }
    result.unknown_cases = [
        (test, case_changes[test.id]) for test in expected if test.id in case_changes
    ]
    return escalate_missing(result)


def escalate_missing(result: TestRunResult) -> TestRunResult:
    """A passing run with tests that reported no result is unfinished."""
    if (
        result.missing
        or result.silent_files
        or result.missing_cases
        or result.unknown_cases
        or result.stopped
    ) and result.status == "pass":
        from skylos.done.js_inventory import JsTestItem

        result.unescalated = (result.status, result.reason)
        result.status = "incomplete"
        # JS/TS tests that passed on the base run (see base_evidence.py).
        js_missing = sum(isinstance(test, JsTestItem) for test in result.missing)
        ran_on_base = js_missing + len(result.stopped)
        # Cases the base's own collection counted are named apart below.
        dropped_at_base = sum(
            before - after
            for test, before, after in result.missing_cases
            if test.id in result.base_case_totals
        )
        dropped = (
            sum(before - after for _, before, after in result.missing_cases)
            - dropped_at_base
        )
        silent = [
            f"{count} {noun}"
            for count, noun in (
                (len(result.missing) - js_missing, "test(s)"),
                (dropped, "parameter case(s)"),
                (len(result.silent_files), "test file(s)"),
            )
            if count
        ]
        reasons = []
        if ran_on_base:
            reasons.append(
                f"{ran_on_base} test(s) ran on the base but not here, "
                "although their files did. Restore their execution."
            )
        if silent:
            listed = (
                f"{', '.join(silent[:-1])} and {silent[-1]}"
                if len(silent) > 1
                else silent[0]
            )
            reasons.append(
                f"{listed} reported no results without a proven base selection exclusion. "
                "Restore their execution or configure an explicit selector at the base."
            )
        if dropped_at_base:
            reasons.append(
                f"{dropped_at_base} parameter case(s) that pytest collects on the "
                "base did not run. Restore them."
            )
        if result.unknown_cases:
            reasons.append(
                f"Expected case totals for {len(result.unknown_cases)} test(s) "
                "cannot be checked against the base after changes to their parametrization or inputs; "
                "use literal case lists or simple local constants."
            )
        result.reason = " ".join(reasons)
    return result


def reassess_missing(result: TestRunResult) -> TestRunResult:
    """Judge the run again after its missing or unknown lists changed."""
    if result.unescalated is not None:
        result.status, result.reason = result.unescalated
        result.unescalated = None
    return escalate_missing(result)


def _last_line_hint(tail: str) -> str:
    lines = [line.strip() for line in (tail or "").splitlines() if line.strip()]
    if not lines:
        return ""
    return f": {lines[-1]}"


def parse_junit(path: Path, root: Path) -> list[CaseResult] | None:
    """Test cases from a JUnit XML file; None when it cannot be trusted."""
    data = _read_regular(path, MAX_JUNIT_BYTES)
    if data is None:
        return None
    return _parse_junit_bytes(data, root)


def _parse_junit_bytes(
    data: bytes,
    root: Path,
    *,
    require_totals: bool = False,
    subtests: int = 0,
) -> list[CaseResult] | None:
    # Test runners never emit DTDs; refusing them rules out entity expansion.
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        return None
    try:
        tree = ElementTree.fromstring(data)
    except ElementTree.ParseError:
        return None
    if require_totals and not _consistent_junit_totals(tree, subtests=subtests):
        return None
    cases = []
    hosts = {
        child: parent.get("hostname") or ""
        for parent in tree.iter("testsuite")
        for child in parent
        if child.tag == "testcase"
    }
    for case in tree.iter("testcase"):
        outcome = "passed"
        message = ""
        kind = ""
        for child in case:
            if child.tag in {"failure", "error", "skipped"}:
                outcome = {"failure": "failed", "error": "error", "skipped": "skipped"}[
                    child.tag
                ]
                message = (child.get("message") or "").strip()
                if outcome != "skipped":
                    kind = failure_kind(child.get("type"), message, child.text)
                    break
        file_attr = case.get("file")
        cases.append(
            CaseResult(
                file=_relative(file_attr, root) if file_attr else None,
                classname=case.get("classname") or "",
                name=without_xdist_group(case.get("name") or ""),
                line=_int(case.get("line")),
                outcome=outcome,
                message=message,
                seconds=_float(case.get("time")),
                kind=kind,
                suite=hosts.get(case, ""),
            )
        )
    return cases


# pytest-xdist's --dist loadgroup appends "@<group>" to node ids of tests
# marked xdist_group ("test_x[1]@workdir_lock"); the test is still test_x.
_XDIST_GROUP_RE = re.compile(r"^([^\[@]+(?:\[.*\])?)@[^\[\]@/:]+$")


def without_xdist_group(name: str) -> str:
    match = _XDIST_GROUP_RE.match(name)
    return match.group(1) if match else name


def _consistent_junit_totals(tree: ElementTree.Element, *, subtests: int = 0) -> bool:
    """The suites' totals match their testcases.

    pytest >= 9 counts each subtest report in ``tests`` (and a skipped one
    in ``skipped``) but writes it into its parent test's testcase, so the
    probe's own count of subtest reports (``subtests``) must make up the
    difference in ``tests`` exactly, and skips are counted per element.
    """
    if tree.tag == "testsuite":
        suites = [tree]
    elif tree.tag == "testsuites":
        suites = tree.findall("testsuite")
    else:
        return False
    if not suites:
        return False
    declared = counted = 0
    for suite in suites:
        cases = suite.findall("testcase")
        counts = {
            "errors": sum(case.find("error") is not None for case in cases),
            "failures": sum(case.find("failure") is not None for case in cases),
            "skipped": sum(len(case.findall("skipped")) for case in cases),
        }
        if any(suite.get(key) != str(count) for key, count in counts.items()):
            return False
        try:
            declared += int(suite.get("tests") or "")
        except ValueError:
            return False
        counted += len(cases)
        if not subtests and suite.get("tests") != str(len(cases)):
            return False
    return declared == counted + subtests


def _probe_subtests(evidence: dict | None) -> int:
    """The subtest reports the probe counted, or 0 without valid evidence
    (the totals check then needs an exact match, as before)."""
    value = (evidence or {}).get("subtests", 0)
    if type(value) is not int or not 0 <= value <= _MAX_SUBTESTS:
        return 0
    return value


_KIND_RE = re.compile(r"^\s*(?:E\s+)?([A-Za-z_][\w.]*?)(?::|$)")
_KIND_LINE_RE = re.compile(
    r"^\s*(?:E\s+)?([A-Za-z_][\w.]*(?:Error|Exception|Exit|Failed|Interrupt))\b"
)


def failure_kind(type_attr: str | None, message: str, text: str | None) -> str:
    """The failure's exception type: the JUnit ``type`` attribute, else the
    name that starts the message ("ImportError: ...", pytest's "assert ..."
    is an AssertionError), else the last "<Name>Error" line of the output."""
    value = (type_attr or "").strip()
    if value and re.fullmatch(r"[A-Za-z_][\w.]*", value):
        return value.rsplit(".", 1)[-1][:80]
    first = (message or "").strip().splitlines()[0] if (message or "").strip() else ""
    if first.startswith("assert ") or first == "assert":
        return "AssertionError"
    match = _KIND_RE.match(first)
    if match and first[match.end(1) : match.end(1) + 1] == ":":
        name = match.group(1).rsplit(".", 1)[-1]
        if name[:1].isupper():
            return name[:80]
    kind = ""
    for line in (text or "")[-20000:].splitlines():
        found = _KIND_LINE_RE.match(line)
        if found:
            kind = found.group(1).rsplit(".", 1)[-1]
    return kind[:80]


def _relative(file_attr: str, root: Path) -> str:
    path = file_attr.replace("\\", "/")
    try:
        candidate = Path(path)
        if candidate.is_absolute():
            return candidate.resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return path
    while path.startswith("./"):
        path = path[2:]
    return path


def _float(value: str | None) -> float:
    try:
        number = float(value or 0)
    except ValueError:
        return 0.0
    return number if number >= 0 and number < 1e9 else 0.0


def _int(value: str | None) -> int | None:
    try:
        number = int(value or "")
    except ValueError:
        return None
    # xunit1 line numbers are 0-based.
    return number + 1 if number >= 0 else None
