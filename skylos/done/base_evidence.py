"""What ran on the base, for tests the working tree's own run cannot vouch for.

A computed parametrize case list (``cases()``, a list built from data) whose
sources this change edits cannot be counted statically. pytest collects those
tests in the base checkout (collection only, nothing runs) and the base's case
total is compared with the cases the working tree's run reported. As many or
more: settled. Fewer: the missing cases are reported.

It uses the base checkout, environment checks and probe of the failing-test
rerun (``preexisting.py``), with the same rules: nothing the change wrote is
imported or run on the base side, and when the base cannot answer (dependencies
changed, the base run imported the working tree's code, timed out or wrote no
results) nothing changes: unknown totals stay unfinished.
"""

from __future__ import annotations

import logging
import os
import shutil
import signal
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from skylos.done.base import DoneError

if TYPE_CHECKING:
    from skylos.done.checks import CheckContext
    from skylos.done.inventory import TestItem
    from skylos.done.runner import TestRunResult

logger = logging.getLogger(__name__)


def check_case_totals(ctx: CheckContext, result: TestRunResult) -> None:
    """Settle ``result.unknown_cases`` with the base's own collection."""
    from skylos.done.runner import reassess_missing

    if not (result.pytest and result.unknown_cases and result.cases):
        return
    if not ctx.config.verify_preexisting:
        return
    tests = [test for test, _ in result.unknown_cases]
    totals = _guarded(_base_case_ids, ctx, tests)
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


# ---------------------------------------------------------------------------
# pytest: the base's parametrize cases
# ---------------------------------------------------------------------------


def _base_case_ids(
    ctx: CheckContext, tests: list[TestItem], budget_end: float
) -> dict[str, set[str]] | None:
    """Test id -> the case node names pytest collects for it on the base."""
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
    renamed = _renamed(comparison)
    base_paths = set(ctx._repository_paths()[0])
    changed_paths = _changed_paths(comparison)
    where = {test.id: renamed.get(test.path, test.path) for test in tests}
    files = sorted({path for path in where.values() if path in base_paths})
    if not files:
        return None
    with base_checkout(comparison, budget_end) as tree:
        workdir = Path(tempfile.mkdtemp(prefix="skylos-done-cases-")).resolve()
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
                ("--collect-only", "--continue-on-collection-errors", *files),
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
            # Files that did not import on the base give no total.
            broken = set()
            for case in outcome.cases:
                if case.outcome in {"failed", "error"}:
                    if not case.file:
                        return None
                    broken.add(case.file)
            if outcome.exit_code == 1 and not broken:
                return None
            collected = _read_channel(workdir, "collected", list)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
    by_test: dict[tuple, set[str]] = {}
    for node in collected:
        if not isinstance(node, str):
            continue
        address, bracket, params = node.partition("[")
        parts = address.split("::")
        if len(parts) < 2:
            continue
        key = (parts[0], tuple(parts[1:-1]), parts[-1])
        by_test.setdefault(key, set()).add(parts[-1] + bracket + params)
    totals = {}
    for test in tests:
        path = where[test.id]
        ids = by_test.get((path, test.classes, test.name))
        if path not in broken and ids:
            totals[test.id] = ids
    return totals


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
