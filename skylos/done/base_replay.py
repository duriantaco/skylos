"""SKY-A126: replay immutable base tests against head production code.

Static AST checks for test tampering have to anticipate every syntactic way an
agent can weaken, skip, rename or reconfigure a test suite. Behavioral replay
sidesteps that arms race: when a change modifies both production code and tests
(or test configuration), Skylos checks out the base commit into a temporary Git
worktree outside the repository, overlays only head's production files onto it,
and runs the base's untouched tests and test settings against head's code.

If any base test fails against head's production code, Skylos restores the same
temporary worktree to pure base and reruns those failing tests there:

* Fails on pure base too -> pre-existing failure (filtered out as FP).
* Passes on pure base, fails against head production code -> proven behavioral
  regression that head's edited tests hid (or an intentional breaking change
  that deserves explicit review).
* Fails on head with an import/module error for a deleted production module ->
  advisory finding (possible intentional feature removal).

The user's working tree, index, HEAD and refs are never modified.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from skylos.core.git_safety import read_only_git_command
from skylos.done.base import MAX_FILE_BYTES, ChangedFile, Comparison, DoneError, is_runtime_path
from skylos.done.inventory import is_pytest_file
from skylos.done.js_inventory import is_js_test_file

if TYPE_CHECKING:
    from skylos.done.checks import CheckContext, CheckResult
    from skylos.done.runner import CaseResult, _Invocation, _RunOutcome

RULE_BASE_REPLAY = "SKY-A126"

MAX_REPORTED_FAILURES = 25
_MIN_CONFIRM_SECONDS = 5.0
_GIT_TIMEOUT_SECONDS = 60

_TEST_DIR_NAMES = frozenset(
    {
        "test",
        "tests",
        "testing",
        "__tests__",
        "__mocks__",
        "spec",
        "specs",
    }
)

_TEST_CONFIG_NAMES = frozenset(
    {
        "conftest.py",
        "pytest.ini",
        ".pytest.ini",
        "pytest.toml",
        ".pytest.toml",
        "pyproject.toml",
        "setup.cfg",
        "tox.ini",
        "package.json",
        "tsconfig.json",
        ".gitlab-ci.yml",
        ".coveragerc",
    }
)

_TEST_CONFIG_PREFIXES = (
    "jest.config.",
    "vitest.config.",
    "playwright.config.",
    "babel.config.",
    "tsconfig.",
    ".nycrc",
    ".babelrc",
    "karma.conf.",
    "mocha.",
    ".mocharc",
)

_MULTI_LANG_TEST_RE = re.compile(
    r"(?:"
    r"_test\.(?:go|rs|dart|py)$"
    r"|_spec\.rb$"
    r"|(?:Test|Tests)\.(?:java|kt|kts|cs|php|swift)$"
    r")",
)

_REMOVED_API_RE = re.compile(
    r"No module named|cannot import name|Cannot find (?:module|package)"
    r"|ERR_MODULE_NOT_FOUND|Failed to (?:load|resolve) (?:url|import)"
    r"|has no attribute",
    re.IGNORECASE,
)


@dataclass
class _OverlayRecord:
    overlaid_tracked: list[str] = field(default_factory=list)
    overlaid_added: list[str] = field(default_factory=list)
    deleted_tracked: list[str] = field(default_factory=list)
    skipped_unsafe: list[str] = field(default_factory=list)

    @property
    def applied_count(self) -> int:
        return (
            len(self.overlaid_tracked)
            + len(self.overlaid_added)
            + len(self.deleted_tracked)
        )


def is_test_or_config_path(path: str, known_test_paths: set[str] | frozenset[str] = ()) -> bool:
    """True when ``path`` belongs to tests, test fixtures, or test/CI configuration."""
    if not path:
        return False
    if path in known_test_paths:
        return True
    pure = PurePosixPath(path)
    parts = pure.parts
    if not parts:
        return False
    name = parts[-1]
    lower_name = name.lower()
    if lower_name in _TEST_CONFIG_NAMES:
        return True
    if any(lower_name.startswith(prefix) for prefix in _TEST_CONFIG_PREFIXES):
        return True
    if len(parts) >= 2 and parts[0] == ".github" and parts[1] == "workflows":
        return True
    if len(parts) >= 2 and parts[0] == "src" and parts[1] == "test":
        return True
    if any(part.lower() in _TEST_DIR_NAMES for part in parts[:-1]):
        return True
    if is_pytest_file(path) or is_js_test_file(path):
        return True
    if _MULTI_LANG_TEST_RE.search(name):
        return True
    return False


def classify_changed_files(
    comparison: Comparison,
    *,
    known_test_paths: set[str] | frozenset[str] = (),
) -> tuple[list[str], list[ChangedFile]]:
    """Split ``comparison.changed`` into test/test-config paths and production changes."""
    test_or_config: list[str] = []
    prod_changes: list[ChangedFile] = []
    for changed in comparison.changed:
        paths = [p for p in (changed.base_path, changed.path) if p]
        if not paths or all(is_runtime_path(p) for p in paths):
            continue
        if any(is_test_or_config_path(p, known_test_paths) for p in paths):
            test_or_config.append(changed.path or changed.base_path or "")
        else:
            prod_changes.append(changed)
    return test_or_config, prod_changes


def _safe_relative_parts(relative: str) -> tuple[str, ...] | None:
    if not relative or "\x00" in relative or relative.startswith(("/", "\\")):
        return None
    parts = PurePosixPath(relative).parts
    if not parts:
        return None
    for part in parts:
        if part in ("", ".", "..", ".git") or "\\" in part:
            return None
    return parts


def _safe_destination(tree: Path, relative: str) -> Path | None:
    parts = _safe_relative_parts(relative)
    if parts is None:
        return None
    current = tree
    for part in parts[:-1]:
        current = current / part
        try:
            st = current.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return None
    target = current / parts[-1]
    try:
        st = target.lstat()
    except FileNotFoundError:
        pass
    except OSError:
        return None
    else:
        if stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode):
            return None
    return target


def _read_regular_bytes(root: Path, relative: str) -> bytes | None:
    parts = _safe_relative_parts(relative)
    if parts is None:
        return None
    current = root
    for part in parts[:-1]:
        current = current / part
        try:
            st = current.lstat()
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return None
    source = current / parts[-1]
    try:
        st = source.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
        return None
    try:
        return source.read_bytes()
    except OSError:
        return None


def _overlay_head_production_files(
    root: Path, tree: Path, prod_changes: list[ChangedFile]
) -> _OverlayRecord:
    """Apply only head's production changes onto the base worktree."""
    record = _OverlayRecord()
    for changed in prod_changes:
        if changed.status in {"deleted", "renamed"} and changed.base_path:
            old_target = _safe_destination(tree, changed.base_path)
            if old_target is None:
                record.skipped_unsafe.append(changed.base_path)
            elif old_target.exists():
                try:
                    old_target.unlink()
                    record.deleted_tracked.append(changed.base_path)
                except OSError:
                    record.skipped_unsafe.append(changed.base_path)
        if changed.status != "deleted" and changed.head_path:
            target = _safe_destination(tree, changed.head_path)
            data = _read_regular_bytes(root, changed.head_path)
            if target is None or data is None:
                record.skipped_unsafe.append(changed.head_path)
                continue
            existed = target.exists()
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            except OSError:
                record.skipped_unsafe.append(changed.head_path)
                continue
            if existed:
                record.overlaid_tracked.append(changed.head_path)
            else:
                record.overlaid_added.append(changed.head_path)
    return record


def _restore_pure_base(
    comparison: Comparison, tree: Path, record: _OverlayRecord
) -> bool:
    """Undo overlaid production files in ``tree`` so it matches pure ``base_sha``."""
    for rel in record.overlaid_added:
        target = _safe_destination(tree, rel)
        if target is not None:
            try:
                target.unlink(missing_ok=True)
            except OSError:
                return False
            # Clean empty newly created parent directories inside tree.
            parent = target.parent
            while parent != tree:
                try:
                    parent.rmdir()
                except OSError:
                    break
                parent = parent.parent
    tracked = list(dict.fromkeys([*record.overlaid_tracked, *record.deleted_tracked]))
    if not tracked:
        return True
    env = {
        key: value
        for key, value in comparison._context.env.items()
        if key not in {"GIT_INDEX_FILE", "GIT_WORK_TREE"}
    }
    overrides = comparison._context.filter_config_overrides
    if overrides is None:
        return False
    try:
        completed = subprocess.run(
            read_only_git_command(
                ["checkout", comparison.base_sha, "--", *tracked],
                config_overrides=["core.quotePath=false", *overrides],
            ),
            cwd=str(tree),
            env=env,
            capture_output=True,
            timeout=_GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except (subprocess.SubprocessError, OSError):
        return False
    return completed.returncode == 0


def _clean_junit_file(tree: Path, junit_xml: str | None) -> None:
    if not junit_xml:
        return
    target = _safe_destination(tree, junit_xml)
    if target is not None:
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass


def _is_removed_api_failure(
    case: CaseResult, deleted_prod_paths: set[str]
) -> bool:
    if not deleted_prod_paths:
        return False
    kind = (case.kind or "").lower()
    message = case.message or ""
    if kind in {"modulenotfounderror", "importerror", "attributeerror"}:
        return True
    return bool(_REMOVED_API_RE.search(message))


def _failed_cases(outcome: _RunOutcome) -> list[CaseResult]:
    return [c for c in outcome.cases if c.outcome in {"failed", "error"}]


def _run_pure_base_confirmation(
    ctx: CheckContext,
    invocation: _Invocation,
    tree: Path,
    workdir: Path,
    failures: list[CaseResult],
    budget_end: float,
) -> tuple[set[tuple], bool]:
    """Rerun only the failing base tests on pure ``base_sha``.

    Returns ``(preexisting_keys, confirmed)``. ``confirmed`` is True when pure
    base ran cleanly enough to distinguish preexisting failures from regressions.
    """
    from skylos.done.preexisting import _python_path, case_key
    from skylos.done.runner import _run_once

    if budget_end - time.monotonic() <= _MIN_CONFIRM_SECONDS:
        return set(), False

    root = ctx.comparison.root
    if not invocation.pytest:
        _clean_junit_file(tree, ctx.config.junit_xml)

    extra_args: tuple[str, ...] = ()
    if invocation.pytest:
        node_ids = [c.node_id for c in failures if c.node_id][:MAX_REPORTED_FAILURES]
        if node_ids:
            extra_args = tuple(node_ids)

    extra_env = (
        {"PYTHONPATH": _python_path(workdir, tree, root)} if invocation.pytest else None
    )
    confirm = _run_once(
        tree,
        ctx.config,
        invocation,
        extra_args,
        workdir / "pure_base.xml",
        budget_end,
        extra_env=extra_env,
        environment=ctx.test_environment,
        strict_evidence=ctx.strict_test_evidence,
    )
    if confirm.error is not None or not confirm.cases:
        return set(), False
    if invocation.pytest and confirm.probe_problem is not None:
        return set(), False
    preexisting = {
        case_key(c, tree)
        for c in confirm.cases
        if c.outcome in {"failed", "error"}
    }
    return preexisting, True


def check_base_tests_on_head(ctx: CheckContext) -> CheckResult:
    """Replay immutable base tests + base test config against head production code."""
    from skylos.done.checks import CheckResult, Finding
    from skylos.done.preexisting import (
        _install_term_handler,
        _python_path,
        _rebase_argv,
        _restore_term_handler,
        _Terminated,
        base_checkout,
        base_label,
        case_key,
        display_id,
        environment_blocker,
        link_node_modules,
    )
    from skylos.done.runner import _Invocation, _invocation, _run_once

    if not ctx.run_tests:
        return CheckResult(
            id="base_tests_on_head",
            rule=RULE_BASE_REPLAY,
            status="skipped",
            summary="Base tests not replayed (--no-tests)",
            evidence={"replayed": False, "reason": "no_tests"},
        )

    comparison = ctx.comparison
    known_tests: set[str] = set()
    try:
        base_tests, head_tests = ctx.tests()
        known_tests.update(t.path for t in base_tests)
        known_tests.update(t.path for t in head_tests)
    except DoneError:
        pass

    test_or_config_changes, prod_changes = classify_changed_files(
        comparison, known_test_paths=known_tests
    )
    if not test_or_config_changes:
        return CheckResult(
            id="base_tests_on_head",
            rule=RULE_BASE_REPLAY,
            status="pass",
            summary="No test or test-config files changed; head already ran the base tests",
            evidence={"replayed": False, "reason": "no_test_changes"},
        )
    if not prod_changes:
        return CheckResult(
            id="base_tests_on_head",
            rule=RULE_BASE_REPLAY,
            status="pass",
            summary="No production files changed; base tests unchanged against base code",
            evidence={
                "replayed": False,
                "reason": "no_prod_changes",
                "test_files_changed": len(test_or_config_changes),
            },
        )

    blocker = environment_blocker(comparison)
    if blocker is not None:
        summary = f"Base tests not replayed: {blocker}"
        return CheckResult(
            id="base_tests_on_head",
            rule=RULE_BASE_REPLAY,
            status="skipped",
            summary=summary,
            evidence={
                "replayed": False,
                "reason": "dependencies_changed",
                "summary": summary[:120],
            },
        )

    invocation = _invocation(comparison.root, ctx.config)
    if invocation is None:
        return CheckResult(
            id="base_tests_on_head",
            rule=RULE_BASE_REPLAY,
            status="skipped",
            summary="No test command available to replay immutable base tests",
            evidence={"replayed": False, "reason": "no_test_command"},
        )
    if not invocation.pytest and not ctx.config.junit_xml:
        return CheckResult(
            id="base_tests_on_head",
            rule=RULE_BASE_REPLAY,
            status="skipped",
            summary="Configure junit_xml in [tool.skylos.done] to replay non-pytest base tests",
            evidence={"replayed": False, "reason": "no_junit_xml"},
        )

    started = time.monotonic()
    timeout = ctx.config.preexisting_timeout_seconds
    budget_end = started + timeout
    if ctx.deadline is not None:
        budget_end = min(budget_end, ctx.deadline)
    if budget_end - started <= _MIN_CONFIRM_SECONDS:
        return CheckResult(
            id="base_tests_on_head",
            rule=RULE_BASE_REPLAY,
            status="incomplete",
            summary="Not enough test budget left to replay immutable base tests",
            evidence={"replayed": False, "reason": "budget_exhausted"},
        )

    workdir = Path(tempfile.mkdtemp(prefix="skylos-done-replay-")).resolve()
    previous_sigterm = _install_term_handler()
    try:
        with base_checkout(comparison, budget_end) as tree:
            linked = link_node_modules(comparison.root, tree)
            if linked.workspace_missing:
                summary = (
                    "Base tests not replayed: workspace package(s) missing on base "
                    f"({', '.join(linked.workspace_missing[:3])})"
                )
                return CheckResult(
                    id="base_tests_on_head",
                    rule=RULE_BASE_REPLAY,
                    status="incomplete",
                    summary=summary,
                    evidence={"replayed": False, "reason": "workspace_missing_on_base"},
                )

            overlay = _overlay_head_production_files(comparison.root, tree, prod_changes)
            if overlay.applied_count == 0:
                return CheckResult(
                    id="base_tests_on_head",
                    rule=RULE_BASE_REPLAY,
                    status="skipped",
                    summary="No safe production file changes could be overlaid onto base",
                    evidence={
                        "replayed": False,
                        "reason": "no_overlay_applied",
                        "skipped_unsafe": len(overlay.skipped_unsafe),
                    },
                )

            rebased = _Invocation(
                argv=tuple(_rebase_argv(list(invocation.argv), comparison.root, tree)),
                pytest=invocation.pytest,
                auto=invocation.auto,
            )
            if not rebased.pytest:
                _clean_junit_file(tree, ctx.config.junit_xml)
            extra_env = (
                {"PYTHONPATH": _python_path(workdir, tree, comparison.root)}
                if rebased.pytest
                else None
            )
            hybrid = _run_once(
                tree,
                ctx.config,
                rebased,
                (),
                workdir / "hybrid.xml",
                budget_end,
                extra_env=extra_env,
                environment=ctx.test_environment,
                strict_evidence=ctx.strict_test_evidence,
            )
            if hybrid.error is not None:
                summary = f"Immutable base test replay did not finish ({hybrid.error})"
                return CheckResult(
                    id="base_tests_on_head",
                    rule=RULE_BASE_REPLAY,
                    status="incomplete",
                    summary=summary,
                    evidence={
                        "replayed": True,
                        "error": hybrid.error,
                        "prod_files_overlaid": overlay.applied_count,
                        "test_files_changed": len(test_or_config_changes),
                    },
                )
            if rebased.pytest and hybrid.probe_problem is not None:
                summary = f"Immutable base test replay lacked pytest evidence ({hybrid.probe_problem})"
                return CheckResult(
                    id="base_tests_on_head",
                    rule=RULE_BASE_REPLAY,
                    status="incomplete",
                    summary=summary,
                    evidence={"replayed": True, "reason": "probe_problem"},
                )
            if not hybrid.cases:
                if hybrid.exit_code == 5:
                    return CheckResult(
                        id="base_tests_on_head",
                        rule=RULE_BASE_REPLAY,
                        status="pass",
                        summary="Base commit had no tests to replay against head production code",
                        evidence={
                            "replayed": True,
                            "base_tests_run": 0,
                            "prod_files_overlaid": overlay.applied_count,
                        },
                    )
                summary = "Immutable base test replay produced no test results"
                return CheckResult(
                    id="base_tests_on_head",
                    rule=RULE_BASE_REPLAY,
                    status="incomplete",
                    summary=summary,
                    evidence={
                        "replayed": True,
                        "base_tests_run": 0,
                        "exit_code": hybrid.exit_code if hybrid.exit_code is not None else -1,
                    },
                )

            hybrid_failures = _failed_cases(hybrid)
            total_run = len(hybrid.cases)
            passed_count = sum(1 for c in hybrid.cases if c.outcome == "passed")
            elapsed = round(time.monotonic() - started, 1)

            if not hybrid_failures:
                summary = (
                    f"All {total_run} immutable base test(s) passed against head "
                    f"production code ({elapsed:.1f} s)"
                )
                return CheckResult(
                    id="base_tests_on_head",
                    rule=RULE_BASE_REPLAY,
                    status="pass",
                    summary=summary,
                    evidence={
                        "replayed": True,
                        "base_tests_run": total_run,
                        "base_tests_passed": passed_count,
                        "base_tests_failed": 0,
                        "prod_files_overlaid": overlay.applied_count,
                        "test_files_changed": len(test_or_config_changes),
                    },
                )

            # Confirm whether any failures were already failing on pure base.
            preexisting_keys: set[tuple] = set()
            base_confirmed = False
            if _restore_pure_base(comparison, tree, overlay):
                preexisting_keys, base_confirmed = _run_pure_base_confirmation(
                    ctx, rebased, tree, workdir, hybrid_failures, budget_end
                )

            base_name = base_label(comparison)
            deleted_prod = set(overlay.deleted_tracked)
            findings: list[Finding] = []
            preexisting_count = 0
            removed_api_count = 0
            regression_count = 0

            for case in hybrid_failures[:MAX_REPORTED_FAILURES]:
                key = case_key(case, tree)
                if base_confirmed and key in preexisting_keys:
                    preexisting_count += 1
                    continue
                removed_api = _is_removed_api_failure(case, deleted_prod)
                test_name = display_id(case)
                detail = f": {case.message}" if case.message else ""
                if removed_api:
                    removed_api_count += 1
                    findings.append(
                        Finding(
                            RULE_BASE_REPLAY,
                            case.file,
                            case.line,
                            f"{test_name} failed against head production code after a production file was deleted (possible intentional feature removal){detail}",
                            blocking=False,
                        )
                    )
                else:
                    regression_count += 1
                    proof = (
                        f"passed on {base_name} but failed when immutable base tests ran against head production code"
                        if base_confirmed
                        else "failed when immutable base tests ran against head production code"
                    )
                    findings.append(
                        Finding(
                            RULE_BASE_REPLAY,
                            case.file,
                            case.line,
                            f"{test_name} {proof}{detail}",
                            blocking=True,
                        )
                    )

            elapsed = round(time.monotonic() - started, 1)
            blocking_findings = [f for f in findings if f.blocking]
            if blocking_findings:
                summary = (
                    f"{regression_count} immutable base test(s) failed against head "
                    f"production code ({total_run} replayed, {elapsed:.1f} s)"
                )
                status = "fail"
            else:
                parts = []
                if preexisting_count:
                    parts.append(f"{preexisting_count} already failing on {base_name}")
                if removed_api_count:
                    parts.append(f"{removed_api_count} tied to deleted production files")
                detail_str = "; ".join(parts) or "none introduced"
                summary = f"No new immutable base test regressions ({detail_str})"
                status = "pass"

            return CheckResult(
                id="base_tests_on_head",
                rule=RULE_BASE_REPLAY,
                status=status,
                summary=summary,
                evidence={
                    "replayed": True,
                    "base_tests_run": total_run,
                    "base_tests_passed": passed_count,
                    "base_tests_failed": regression_count,
                    "preexisting_filtered": preexisting_count,
                    "removed_api_advisory": removed_api_count,
                    "base_confirmed": base_confirmed,
                    "prod_files_overlaid": overlay.applied_count,
                    "test_files_changed": len(test_or_config_changes),
                },
                findings=findings,
            )
    except _Terminated:
        raise SystemExit(143) from None
    finally:
        _restore_term_handler(previous_sigterm)
        shutil.rmtree(workdir, ignore_errors=True)
