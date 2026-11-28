"""What ran on the base, for tests the working tree's own run cannot vouch for.

Three questions about ``tests_pass`` (SKY-A113) need the base's runtime, not
its source:

* A computed parametrize case list (``cases()``, a list built from data)
  whose sources this change edits cannot be counted statically. pytest
  collects the test command's tests in the base checkout (collection only,
  nothing runs) and the base's case total is compared with the cases the
  working tree's run reported. As many or more: settled. Fewer: the missing
  cases are reported.
* A Python test or test file that reported no result here is excused when
  the same base collection leaves it out too (a ``collect_ignore`` that
  depends on the Python version, a conftest hook), provided the change edits
  none of the pytest settings or ``conftest.py`` files that decide it. What
  the change itself adds never excuses anything: only the base's own
  collection counts.
* A JavaScript/TypeScript test that exists unchanged at the base and here,
  with no skip or focus the inventory can see, reported no result or was
  reported skipped although its file ran (a table entry the file's own runner
  turns into ``test.only``, a definition moved under a false condition). Its
  file runs once more in the base checkout; when the test passed there, it is
  reported as not run here.

All use the base checkout, environment checks and probe of the failing-test
rerun (``preexisting.py``), with the same rules: nothing the change wrote is
imported or run on the base side, and when the base cannot answer (dependencies
changed, the base run imported the working tree's code, timed out or wrote no
results) nothing changes: unknown totals stay unfinished, tests without
results stay reported and no JS/TS test is reported.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import signal
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from skylos.done.base import DoneError

if TYPE_CHECKING:
    from skylos.done.checks import CheckContext
    from skylos.done.js_inventory import JsInventory, JsTestItem
    from skylos.done.runner import CaseResult, TestRunResult

logger = logging.getLogger(__name__)

_DUPLICATE_TITLE_RE = re.compile(r" \[\d+\]$")
# Settings files whose pytest sections decide what a directory collects.
_PYTEST_SETTINGS = ("pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml")
_SHARED_SETTINGS = ("pyproject.toml", "setup.cfg", "tox.ini")


@dataclass
class BaseCollection:
    """What the test command collects on the base, after its own selection."""

    # (file, classes, name) -> collected case names ("test_x[1]").
    tests: dict[tuple, set[str]] = field(default_factory=dict)
    # Files that failed to collect on the base: they prove nothing.
    broken: set[str] = field(default_factory=set)


def check_case_totals(ctx: CheckContext, result: TestRunResult) -> None:
    """Settle ``result.unknown_cases`` with the base's own collection."""
    from skylos.done.runner import reassess_missing

    if not (result.pytest and result.unknown_cases and result.cases):
        return
    if not ctx.config.verify_preexisting:
        return
    collection = base_collection(ctx)
    if collection is None:
        return
    renamed = _renamed(ctx.comparison)
    totals = {}
    for test, _ in result.unknown_cases:
        path = renamed.get(test.path, test.path)
        ids = collection.tests.get((path, test.classes, test.name))
        if path not in collection.broken and ids:
            totals[test.id] = ids
    if not totals:
        return
    reported: dict[tuple, set[str]] = {}
    for case in result.cases:
        key = (case.file, case.classes, case.name.split("[", 1)[0])
        reported.setdefault(key, set()).add(case.name)
    counted = {test.id for test, _, _ in result.missing_cases}
    unknown = []
    for test, reason in result.unknown_cases:
        before = totals.get(test.id)
        if not before:
            unknown.append((test, reason))
            continue
        after = len(reported.get((test.path, test.classes, test.name), ()))
        # No case at all is reported as a test that did not run.
        if after and after < len(before) and test.id not in counted:
            result.missing_cases.append((test, len(before), after))
            result.base_case_totals.add(test.id)
    result.unknown_cases = unknown
    reassess_missing(result)


def check_base_selection(ctx: CheckContext, result: TestRunResult) -> None:
    """Drop from ``result.missing`` and ``result.silent_files`` what the
    base's own collection leaves out too, when the change edits none of the
    pytest settings that decide it."""
    from skylos.done.runner import reassess_missing

    if not (result.pytest and result.cases and (result.missing or result.silent_files)):
        return
    if not ctx.config.verify_preexisting:
        return
    collection = base_collection(ctx)
    if collection is None:
        return
    comparison = ctx.comparison
    renamed = _renamed(comparison)
    base_tests, head_tests = ctx.tests()
    at_base = {(t.path, t.classes, t.name) for t in base_tests}
    unchanged: dict[str, bool] = {}

    def left_out(path: str, keys: list[tuple]) -> bool:
        """Every test is on the base, which collects none of them, and its
        file collected without errors there under the same settings."""
        if not keys or path in collection.broken:
            return False
        if any(key not in at_base or key in collection.tests for key in keys):
            return False
        if path not in unchanged:
            unchanged[path] = _selection_unchanged(comparison, path)
        return unchanged[path]

    by_file: dict[str, list] = {}
    for test in head_tests:
        by_file.setdefault(test.path, []).append(test)
    silent = []
    for path in result.silent_files:
        base_path = renamed.get(path, path)
        keys = [(base_path, t.classes, t.name) for t in by_file.get(path, ())]
        if not left_out(base_path, keys):
            silent.append(path)
    missing = []
    for test in result.missing:
        base_path = renamed.get(test.path, test.path)
        if not left_out(base_path, [(base_path, test.classes, test.name)]):
            missing.append(test)
    if len(silent) == len(result.silent_files) and len(missing) == len(result.missing):
        return
    result.silent_files, result.missing = silent, missing
    reassess_missing(result)


def check_js_runs(ctx: CheckContext, result: TestRunResult) -> None:
    """Add to ``result.missing`` the JS/TS tests that passed on the base but
    did not run here although their files did."""
    from skylos.done.runner import escalate_missing

    if result.pytest or not result.cases or result.status not in {"pass", "fail"}:
        return
    if not ctx.config.verify_preexisting or not ctx.config.junit_xml:
        return
    try:
        base_inventory, head_inventory, unparsed = ctx.js_tests()
    except DoneError:
        return
    candidates = js_candidates(
        ctx.comparison, result.cases, base_inventory, head_inventory, unparsed
    )
    if not candidates:
        return
    files = sorted({base_path for _, base_path in candidates})
    base_results = _guarded(_base_js_results, ctx, files)
    if base_results is None:
        return
    by_file: dict[str, list] = {}
    for file, case in base_results:
        if file:
            by_file.setdefault(file, []).append(case)
    indexes = {path: _name_index(cases) for path, cases in by_file.items()}
    confirmed = []
    for test, base_path in candidates:
        matched = _lookup(indexes.get(base_path, {}), _result_names(test))
        if len(matched) == 1 and matched[0].outcome == "passed":
            confirmed.append(test)
    if confirmed:
        known = {test.id for test in result.missing}
        result.missing.extend(t for t in confirmed if t.id not in known)
        escalate_missing(result)


# ---------------------------------------------------------------------------
# pytest: the base's parametrize cases
# ---------------------------------------------------------------------------


def base_collection(ctx: CheckContext) -> BaseCollection | None:
    """The test command's collection on the base, run once per check."""
    if not ctx._base_collection:
        ctx._base_collection = (_guarded(_collect_base, ctx, []),)
    return ctx._base_collection[0]


def _collect_base(
    ctx: CheckContext, _items: list, budget_end: float
) -> BaseCollection | None:
    """``--collect-only`` of the test command, as is, in the base checkout."""
    from skylos.done.preexisting import (
        _imported_working_tree,
        _python_path,
        _read_channel,
        _rebase_argv,
        base_checkout,
    )
    from skylos.done.runner import _Invocation, _run_once

    comparison, config = ctx.comparison, ctx.config
    invocation = _base_invocation(ctx)
    if invocation is None or not invocation.pytest:
        return None
    base_paths = set(ctx._repository_paths()[0])
    changed_paths = _changed_paths(comparison)
    with base_checkout(comparison, budget_end) as tree:
        workdir = Path(tempfile.mkdtemp(prefix="skylos-done-collect-")).resolve()
        try:
            base_invocation = _Invocation(
                tuple(_rebase_argv(invocation.argv, comparison.root, tree)),
                pytest=True,
                auto=invocation.auto,
            )
            env = {
                "SKYLOS_DONE_COLLECTED": str(workdir / "collected"),
                "SKYLOS_DONE_MODULES": str(workdir / "modules"),
                "PYTHONPATH": _python_path(workdir, tree, comparison.root),
            }
            outcome = _run_once(
                tree,
                config,
                base_invocation,
                ("--collect-only", "--continue-on-collection-errors"),
                workdir / "collect.xml",
                budget_end,
                extra_env=env,
            )
            if (
                outcome.error
                or not outcome.junit_found
                or outcome.probe_problem
                or outcome.exit_code not in (0, 1)
            ):
                return None
            if _imported_working_tree(
                _read_channel(workdir, "modules", dict),
                comparison.root,
                tree,
                base_paths | changed_paths,
            ):
                return None
            collection = BaseCollection()
            for case in outcome.cases:
                if case.outcome in {"failed", "error"}:
                    if not case.file:
                        return None
                    collection.broken.add(case.file)
            if outcome.exit_code == 1 and not collection.broken:
                return None
            collected = _read_channel(workdir, "collected", list)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
    for node in collected:
        if not isinstance(node, str):
            continue
        address, bracket, params = node.partition("[")
        parts = address.split("::")
        if len(parts) < 2:
            continue
        key = (parts[0], tuple(parts[1:-1]), parts[-1])
        collection.tests.setdefault(key, set()).add(parts[-1] + bracket + params)
    return collection


def _selection_unchanged(comparison, path: str) -> bool:
    """The change edits no ``conftest.py`` in ``path``'s folders and no
    pytest section of a settings file there (pytest.ini, pytest.toml, the
    ``[tool.pytest...]`` tables of pyproject.toml, ``[tool:pytest]`` of
    setup.cfg, ``[pytest]`` of tox.ini)."""
    folders = {str(parent) for parent in PurePosixPath(path).parents}
    for item in comparison.changed:
        for changed in {item.path, item.base_path} - {None}:
            pure = PurePosixPath(changed)
            if str(pure.parent) not in folders:
                continue
            name = pure.name
            if name == "conftest.py" or name in _PYTEST_SETTINGS:
                return False
            if name in _SHARED_SETTINGS and _pytest_section(
                name, comparison.base_text(item.base_path)
            ) != _pytest_section(name, comparison.head_text(item.head_path)):
                return False
    return True


def _pytest_section(name: str, text: str | None):
    """The pytest settings in one shared settings file (None when absent;
    the whole text when it cannot be read)."""
    if text is None:
        return None
    if name == "pyproject.toml":
        try:
            import tomllib
        except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
            import tomli as tomllib
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, ValueError):
            return ("unreadable", text)
        tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
        return repr(tool.get("pytest"))
    import configparser

    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error:
        return ("unreadable", text)
    section = "tool:pytest" if name == "setup.cfg" else "pytest"
    return dict(parser[section]) if parser.has_section(section) else None


# ---------------------------------------------------------------------------
# JavaScript/TypeScript: tests that stopped running
# ---------------------------------------------------------------------------


def js_candidates(
    comparison,
    cases: list[CaseResult],
    base: JsInventory,
    head: JsInventory,
    unparsed: list[str],
) -> list[tuple[JsTestItem, str]]:
    """(head test, base path) for tests whose file ran here while they
    reported no result or were reported skipped, and that the inventories
    say should have run: unchanged in name on both sides, no skip, todo,
    condition, focus or ``.each`` the inventory can see, and a result name
    that only they can have. A test whose name cannot be matched to the
    results with confidence is left out."""
    from skylos.done.preexisting import case_file

    root = comparison.root
    renamed = _renamed(comparison)
    results: dict[str, list] = {}
    for case in cases:
        file = case_file(case, root)
        if file:
            results.setdefault(file, []).append(case)
    skipped_files = set(unparsed) | {site.path for site in head.focus}
    base_focus = {site.path for site in base.focus}
    base_tests = {(t.path, t.classes, t.name): t for t in base.tests}
    by_file: dict[str, list] = {}
    for test in head.tests:
        by_file.setdefault(test.path, []).append(test)
    found = []
    for path, tests in sorted(by_file.items()):
        entries = results.get(path)
        base_path = renamed.get(path, path)
        if not entries or path in skipped_files or base_path in base_focus:
            continue
        names = {test.id: _result_names(test) for test in tests}
        claims = Counter(name for test in tests for name in names[test.id])
        # A title used twice in one describe: the results repeat its name.
        repeated = {
            (test.classes, _DUPLICATE_TITLE_RE.sub("", test.name))
            for test in tests
            if _DUPLICATE_TITLE_RE.search(test.name)
        }
        index = _name_index(entries)
        matched = {test.id: _lookup(index, names[test.id]) for test in tests}
        unique = [
            test
            for test in tests
            if test.literal_scope and all(claims[n] == 1 for n in names[test.id])
        ]
        # The results name this file's tests the way Skylos expects.
        established = any(len(matched[test.id]) == 1 for test in unique if test.direct)
        for test in unique:
            if not _should_run(test) or (test.classes, test.name) in repeated:
                continue
            # Declared once and unconditionally at the base; here it may sit
            # under a condition that never holds.
            base_test = base_tests.get((base_path, test.classes, test.name))
            if (
                base_test is None
                or not _should_run(base_test)
                or not base_test.literal_scope
                or not base_test.direct
            ):
                continue
            hits = matched[test.id]
            if len(hits) > 1:
                continue
            if hits and hits[0].outcome != "skipped":
                continue
            if not hits and not established:
                continue
            found.append((test, base_path))
    return found


def _should_run(test) -> bool:
    return (
        not test.markers
        and not test.has_subtests
        and not test.parametrized
        and getattr(test, "has_body", True)
        and not _DUPLICATE_TITLE_RE.search(test.name)
    )


def _result_names(test) -> set[tuple[str | None, str]]:
    """How JUnit reporters name a test: (classname or None for any, name).

    Vitest joins describe titles and the test title with " > ", Playwright
    with " › ", jest-junit with spaces; node:test names the test alone, with
    the describe titles joined by "." (or "test") as its class name.
    """
    chain = (*test.classes, test.name)
    return {
        (None, " > ".join(chain)),
        (None, " › ".join(chain)),
        (None, " ".join(chain)),
        (".".join(test.classes) if test.classes else "test", test.name),
    }


def _name_index(cases: list[CaseResult]) -> dict[tuple[str | None, str], list]:
    index: dict[tuple[str | None, str], list] = {}
    for case in cases:
        index.setdefault((None, case.name), []).append(case)
        index.setdefault((case.classname, case.name), []).append(case)
    return index


def _lookup(index: dict, names: set[tuple[str | None, str]]) -> list[CaseResult]:
    """The results that carry one of ``names`` (each result once)."""
    found: dict[int, CaseResult] = {}
    for name in names:
        for case in index.get(name, ()):
            found[id(case)] = case
    return list(found.values())


def _base_js_results(
    ctx: CheckContext, files: list[str], budget_end: float
) -> list[tuple[str | None, CaseResult]] | None:
    """(base path, case) for one run of ``files`` (the whole command when
    there are none, or it cannot be narrowed) in the base checkout."""
    from skylos.done.preexisting import (
        _outcome_problem,
        _package_scripts,
        _rebase_argv,
        base_checkout,
        case_file,
        link_node_modules,
        narrow_command,
    )
    from skylos.done.runner import _Invocation, _run_once

    comparison, config = ctx.comparison, ctx.config
    invocation = _base_invocation(ctx)
    if invocation is None or invocation.pytest:
        return None
    with base_checkout(comparison, budget_end) as tree:
        link_node_modules(comparison.root, tree)
        narrowed = (
            narrow_command(invocation.argv, files, _package_scripts(comparison))
            if files
            else None
        )
        argv = _rebase_argv(narrowed or invocation.argv, comparison.root, tree)
        workdir = Path(tempfile.mkdtemp(prefix="skylos-done-junit-base-")).resolve()
        try:
            outcome = _run_once(
                tree,
                config,
                _Invocation(tuple(argv), pytest=False, auto=False),
                (),
                workdir / "base.xml",
                budget_end,
            )
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        if _outcome_problem(outcome, config):
            return None
        return [(case_file(case, tree), case) for case in outcome.cases]


# ---------------------------------------------------------------------------
# Go, Rust, Java and other JUnit runners: tests that stopped running
# ---------------------------------------------------------------------------


def check_junit_runs(ctx: CheckContext, result: TestRunResult) -> None:
    """When the change edits test files Skylos has no inventory for, add to
    ``result.stopped`` the tests that passed on the base and here were
    reported skipped, or not at all while their class (or Go package) ran."""
    from skylos.done.other_tests import uninventoried_test_changes
    from skylos.done.runner import escalate_missing

    if result.pytest or not result.cases or result.status not in {"pass", "fail"}:
        return
    if not ctx.config.verify_preexisting or not ctx.config.junit_xml:
        return
    if not uninventoried_test_changes(ctx.comparison):
        return
    base_results = _guarded(_base_js_results, ctx, [])
    if base_results is None:
        return
    result.stopped.extend(
        stopped_tests([case for _, case in base_results], result.cases)
    )
    if result.stopped:
        escalate_missing(result)


def stopped_tests(base: list[CaseResult], head: list[CaseResult]) -> list[CaseResult]:
    """Base results (by class name and test name, each exactly once) that
    passed there and here were reported skipped, or were not reported while
    their class ran. A class (or a Go test's subtests) that gained a test
    name here may have renamed one, so nothing missing from it is reported."""
    base_count = Counter((c.classname, c.name) for c in base)
    head_by_key: dict[tuple[str, str], list] = {}
    for case in head:
        head_by_key.setdefault((case.classname, case.name), []).append(case)
    ran = {c.classname for c in head if c.outcome in {"passed", "failed", "error"}}
    renamed_in = {_group(key) for key in head_by_key if key not in base_count}
    stopped = []
    for case in base:
        key = (case.classname, case.name)
        if base_count[key] != 1 or case.outcome != "passed":
            continue
        entries = head_by_key.get(key, [])
        skipped_here = len(entries) == 1 and entries[0].outcome == "skipped"
        missing_here = (
            not entries
            and case.classname in ran
            and _group(key) not in renamed_in
            and (case.classname, "") not in renamed_in
        )
        if skipped_here or missing_here:
            stopped.append(case)
    # A Go test that stopped running takes its subtests with it: name it once.
    parents = {(c.classname, c.name) for c in stopped}
    return [
        c
        for c in stopped
        if "/" not in c.name
        or not any(
            (c.classname, c.name[:cut]) in parents
            for cut in range(len(c.name))
            if c.name[cut] == "/"
        )
    ]


def _group(key: tuple[str, str]) -> tuple[str, str]:
    """Where a renamed test would show up: its Go parent test (``TestX`` for
    ``TestX/case``), its Rust module (``map::tests`` for
    ``map::tests::insert``), else its whole class."""
    classname, name = key
    if "/" in name:
        return classname, name.split("/", 1)[0]
    if "::" in name:
        return classname, name.rsplit("::", 1)[0]
    return classname, ""


# ---------------------------------------------------------------------------
# Shared
# ---------------------------------------------------------------------------


def _base_invocation(ctx: CheckContext):
    """The test command, when the base checkout can run it as it is."""
    from skylos.done.preexisting import _ENVIRONMENT_MANAGERS, environment_blocker
    from skylos.done.runner import _invocation

    if environment_blocker(ctx.comparison):
        return None
    invocation = _invocation(ctx.comparison.root, ctx.config)
    if invocation is None:
        return None
    program = PurePosixPath(invocation.argv[0].replace("\\", "/")).name
    if program in _ENVIRONMENT_MANAGERS:
        return None
    return invocation


def _renamed(comparison) -> dict[str, str]:
    return {
        item.path: item.base_path
        for item in comparison.changed
        if item.status == "renamed" and item.base_path
    }


def _changed_paths(comparison) -> set[str]:
    return {
        path
        for item in comparison.changed
        for path in (item.path, item.base_path)
        if path
    }


def _guarded(function, ctx: CheckContext, items: list):
    """Run ``function`` with a base checkout that SIGTERM cleans up; None
    when the base cannot answer."""
    from skylos.done.preexisting import (
        _install_term_handler,
        _restore_term_handler,
        _Terminated,
    )

    budget_end = time.monotonic() + ctx.config.preexisting_timeout_seconds
    previous = _install_term_handler()
    try:
        try:
            return function(ctx, items, budget_end)
        except DoneError:
            return None
        except Exception:
            logger.debug("the base run for %s failed", function.__name__, exc_info=True)
            return None
    except _Terminated:
        _restore_term_handler(previous)
        previous = None
        os.kill(os.getpid(), signal.SIGTERM)
        raise
    finally:
        if previous is not None:
            _restore_term_handler(previous)
