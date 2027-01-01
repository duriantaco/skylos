"""The checks ``skylos done`` runs, one function per check id.

Each check returns a status (pass, fail, incomplete or skipped), up to 12
scalar evidence values and findings. A finding marked ``blocking=False`` is
shown but never decides the status: it is advice inside a blocking check.
"""

from __future__ import annotations

import ast
import fnmatch
import logging
import posixpath
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from skylos.done.base import (
    SKYLOS_DATA_FILES,
    Comparison,
    DoneError,
    _git_text,
    is_synced_policy_file,
)
from skylos.done.config import DoneConfig
from skylos.done.go_cases import (
    GoCaseChanges,
    LostCases,
    SkippedSubtest,
    compare_go_cases,
)
from skylos.done.go_execution import go_execution_changes
from skylos.done.go_feature_removal import GoFeatureRemoval
from skylos.done.go_inventory import (
    GoTestFile,
    GoTestItem,
    collect_go_tests,
    follow_package_moves,
    is_go_test_file,
)
from skylos.done.go_suites import GoSuiteChange, go_suite_changes
from skylos.done.inventory import (
    RewrittenTest,
    TestItem,
    collect_tests,
    compare_inventories,
    is_pytest_file,
)
from skylos.done.js_inventory import (
    JS_SUFFIXES,
    FeatureRemoval,
    JsInventory,
    JsTestItem,
    collect_js_tests,
    is_js_test_file,
    js_non_code_lines,
    newly_focused,
)
from skylos.done.other_tests import not_checked_line, uninventoried_test_changes
from skylos.done.preexisting import display_id, summary_counts
from skylos.done.preexisting import label as preexisting_label

if TYPE_CHECKING:
    from skylos.done.runner import TestRunResult
    from skylos.done.test_config import ConfigFinding

logger = logging.getLogger(__name__)

RULE_DELETED_TEST = "SKY-A110"
RULE_SKIPPED_TEST = "SKY-A111"
RULE_TEST_CONFIG = "SKY-A112"
RULE_TESTS_PASS = "SKY-A113"
RULE_GATE_TAMPERING = "SKY-A114"
# Files that hold only Skylos settings (see skylos.config.CONFIG_FILE_NAMES).
_SKYLOS_CONFIG_FILES = (".skylos.toml", "skylos.toml")
RULE_ASSERTION_WEAKENING = "SKY-A101"
# Above this many Go test files on either side, Go tests are left unchecked.
_MAX_GO_TEST_FILES = 10000


@dataclass
class Finding:
    rule: str | None
    file: str | None
    line: int | None
    message: str
    blocking: bool = True


@dataclass
class CheckResult:
    id: str
    rule: str | None
    status: str  # "pass", "fail", "incomplete" or "skipped"
    summary: str
    evidence: dict[str, str | int | float | bool] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    # Changed lines no test checks (file, line): the receipt's "unverified".
    unverified: list[tuple[str, int]] = field(default_factory=list)
    # tests_pass only: whether each failing test also fails on the base.
    failure_origins: dict | None = None
    # Optional structured checker diagnostics for JSON and human receipts.
    type_check_report: dict | None = None


@dataclass
class CheckContext:
    comparison: Comparison
    config: DoneConfig
    run_tests: bool = True
    deadline: float | None = None
    _tests: tuple[list[TestItem], list[TestItem]] | None = None
    # The tests_pass run, reused by the changed-lines check.
    test_run: TestRunResult | None = None
    _targets: list | None = None
    _paths: tuple[list[str], list[str], set[str]] | None = None
    _js_tests: tuple[JsInventory, JsInventory, list[str]] | None = None
    _go_tests: GoTests | None = None
    # Plainly named JS/TS test files the repository's runner selects.
    _js_located: frozenset[str] = frozenset()
    test_environment: Mapping[str, str] | None = None
    strict_test_evidence: bool = False
    # Case totals per (file, classes, name) that the caller's own run of the
    # same test command reported at the same base. They stand in for the
    # base collection when settling computed case totals and tests the base
    # leaves out too (base_evidence.py).
    base_run_cases: Mapping[tuple, int] | None = None
    # The test command's collection on the base, once asked (base_evidence.py).
    _base_collection: tuple = ()

    def change_targets(self) -> list:
        """Changed lines in non-test Python code that the tests should check."""
        if self._targets is None:
            from skylos.done.mutation import select_targets

            _, head = self.tests()
            self._targets = select_targets(self.comparison, {t.path for t in head})
        return self._targets

    def _repository_paths(self) -> tuple[list[str], list[str], set[str]]:
        """Paths at the base, paths at head, and base paths gone at head."""
        if self._paths is None:
            base_paths = _git_text(
                self.comparison._context,
                "ls-tree",
                "-r",
                "--name-only",
                "-z",
                self.comparison.base_sha,
            )
            head_paths = _git_text(
                self.comparison._context,
                "ls-files",
                "--cached",
                "--others",
                "--exclude-standard",
                "-z",
            )
            if base_paths is None or head_paths is None:
                raise DoneError("could not inventory the repository's tests")
            removed_head_paths = {
                item.base_path
                for item in self.comparison.changed
                if item.status in {"deleted", "renamed"}
            }
            self._paths = (
                base_paths.split("\0"),
                head_paths.split("\0"),
                removed_head_paths,
            )
        return self._paths

    def tests(self) -> tuple[list[TestItem], list[TestItem]]:
        """Complete static Python test inventories, including unchanged files.

        Production code, plugins and helper changes can suppress existing
        tests without editing their definitions.
        """
        if self._tests is None:
            from skylos.done.runner import _is_pytest
            from skylos.done.test_config import base_excluded_tests

            base: list[TestItem] = []
            head: list[TestItem] = []
            base_paths, head_paths, removed_head_paths = self._repository_paths()
            argv = self.config.test_command or ("pytest",)
            changed = {
                path
                for item in self.comparison.changed
                for path in (item.path, item.base_path)
                if path
            }
            # A file the change did not touch is the same at the base: it is
            # read and parsed once, at head (where an unreadable test file
            # still stops the inventory), and its tests reused for the base.
            at_head: dict[str, list[TestItem]] = {}
            for paths, destination, read in (
                (head_paths, head, self.comparison.head_text),
                (base_paths, base, self.comparison.base_text),
            ):
                python_paths = sorted({path for path in paths if path.endswith(".py")})
                if len(python_paths) > 10000:
                    raise DoneError("the Python test inventory exceeds 10000 files")
                for path in python_paths:
                    if destination is head and path in removed_head_paths:
                        continue
                    if destination is base and path not in changed and path in at_head:
                        base.extend(at_head[path])
                        continue
                    candidate = is_pytest_file(path) or PurePosixPath(path).name in {
                        "test.py",
                        "tests.py",
                    }
                    source = read(path)
                    try:
                        items = collect_tests(path, source, strict=candidate)
                        destination.extend(items)
                        if destination is head:
                            at_head[path] = items
                    except ValueError as exc:
                        opaque = TestItem(
                            path, (), "test_inventory", 1, "", "", unittest_style=True
                        )
                        excluded = (
                            base_excluded_tests(
                                self.comparison,
                                [opaque],
                                argv,
                                base_tests=[],
                                file_only=True,
                            )
                            if _is_pytest(argv)
                            else set()
                        )
                        if opaque.id not in excluded:
                            raise DoneError(f"Cannot inventory {path}: {exc}") from None
            self._tests = (base, head)
        return self._tests

    def js_tests(self) -> tuple[JsInventory, JsInventory, list[str]]:
        """JavaScript/TypeScript test inventories, including unchanged files,
        and the test files left out because they cannot be read or parsed.

        Kept apart from the Python inventories: the pytest run accounts for
        those. A changed test file that cannot be read (not UTF-8, or over
        the source-size limit) on either side, or that parsed at the base and
        no longer does, cannot be compared, so the check cannot finish. An
        unchanged unreadable file, or one that never parsed (Flow, syntax the
        grammar lacks), is left out on both sides and reported.
        """
        if self._js_tests is None:
            from skylos.done.js_test_files import located_test_files

            base_paths, head_paths, removed_head_paths = self._repository_paths()
            changed = {
                path
                for item in self.comparison.changed
                for path in (item.path, item.base_path)
                if path
            }
            live_head = [p for p in head_paths if p and p not in removed_head_paths]
            # Plainly named files a Mocha, AVA, tap, uvu or node:test setup
            # selects (on either side, so a narrowed selection deletes no
            # test), kept when they declare a test at their top level.
            located = located_test_files(
                base_paths, self.comparison.base_text
            ) | located_test_files(live_head, self.comparison.head_text)
            if len(located) > 10000:
                raise DoneError(
                    "the JavaScript/TypeScript test inventory exceeds 10000 files"
                )
            head_set, base_set = set(live_head), set(base_paths)
            located_head = {
                p: self.comparison.head_text(p) for p in sorted(located & head_set)
            }
            located_base = {
                p: located_head[p]
                if p in located_head and p not in changed
                else self.comparison.base_text(p)
                for p in sorted(located & base_set)
            }
            inventories: dict[tuple[str, str], JsInventory] = {}

            def inventory(path: str, source: str) -> JsInventory:
                key = (path, source)
                if key not in inventories:
                    inventories[key] = collect_js_tests(path, source, selected=True)
                return inventories[key]

            self._js_located = frozenset(
                path
                for path in located
                if any(
                    source is not None
                    and inventory(path, source).clean
                    and inventory(path, source).top_level
                    for source in (located_head.get(path), located_base.get(path))
                )
            )
            base_files = sorted(
                {p for p in base_paths if is_js_test_file(p)}
                | (self._js_located & base_set)
            )
            head_files = sorted(
                {p for p in live_head if is_js_test_file(p)}
                | (self._js_located & head_set)
            )
            if max(len(base_files), len(head_files)) > 10000:
                raise DoneError(
                    "the JavaScript/TypeScript test inventory exceeds 10000 files"
                )
            head_sources = {
                path: located_head[path]
                if path in located_head
                else self.comparison.head_text(path)
                for path in head_files
            }
            # An unchanged file is the same at the base: read and parse it once.
            base_sources = {
                path: head_sources[path]
                if path in head_sources and path not in changed
                else located_base[path]
                if path in located_base
                else self.comparison.base_text(path)
                for path in base_files
            }
            unreadable = sorted(
                {p for p, source in head_sources.items() if source is None}
                | {p for p, source in base_sources.items() if source is None}
            )
            for path in unreadable:
                if path in changed:
                    raise DoneError(
                        f"Cannot inventory {path}: the test file could not be read "
                        "(not UTF-8, or over the source-size limit)"
                    )
            head_files_inv = {
                path: inventory(path, source)
                for path, source in head_sources.items()
                if source is not None
            }
            base_files_inv = {
                path: head_files_inv[path]
                if path in head_files_inv and path not in changed
                else inventory(path, source)
                for path, source in base_sources.items()
                if source is not None
            }
            unparsed = sorted(
                {p for p, inv in head_files_inv.items() if not inv.clean}
                | {p for p, inv in base_files_inv.items() if not inv.clean}
            )
            for path in unparsed:
                head_inv = head_files_inv.get(path)
                base_inv = base_files_inv.get(path)
                if (
                    head_inv is not None
                    and not head_inv.clean
                    and base_inv is not None
                    and base_inv.clean
                ):
                    raise DoneError(
                        f"Cannot inventory {path}: the test file no longer parses "
                        "as JavaScript/TypeScript"
                    )
            base = JsInventory()
            head = JsInventory()
            for files, destination in (
                (base_files_inv, base),
                (head_files_inv, head),
            ):
                for path, inventory in files.items():
                    if path not in unparsed:
                        destination.extend(inventory)
            self._js_tests = (base, head, sorted({*unparsed, *unreadable}))
        return self._js_tests

    def go_tests(self) -> GoTests:
        """Go test inventories, including unchanged files, when the change
        edits, adds or deletes a Go test file (otherwise nothing to compare).

        A test file that cannot be read (not UTF-8, or over the source-size
        limit) or parsed on either side is left out on both sides and stays
        unchecked, as before Go tests were inventoried; only the ones the
        change touches are listed (an unchanged one is the same on both
        sides). Every Go test file stays unchecked when there are more than
        ``_MAX_GO_TEST_FILES``.
        """
        if self._go_tests is None:
            self._go_tests = self._collect_go_tests()
        return self._go_tests

    def _collect_go_tests(self) -> GoTests:
        changed = {
            path
            for item in self.comparison.changed
            for path in (item.path, item.base_path)
            if path and is_go_test_file(path)
        }
        if not changed:
            return GoTests()
        base_paths, head_paths, removed_head_paths = self._repository_paths()
        head_files = sorted(
            p for p in head_paths if is_go_test_file(p) and p not in removed_head_paths
        )
        base_files = sorted(p for p in base_paths if is_go_test_file(p))
        if max(len(base_files), len(head_files)) > _MAX_GO_TEST_FILES:
            logger.debug("Go test inventory skipped: over %d files", _MAX_GO_TEST_FILES)
            return GoTests(over_limit=tuple(sorted(changed)))
        # Only a changed file can lose a case, so only there they are read.
        head_inv = {
            path: _go_file(path, self.comparison.head_text(path), path in changed)
            for path in head_files
        }
        # An unchanged file is the same at the base: read and parse it once.
        base_inv = {
            path: head_inv[path]
            if path in head_inv and path not in changed
            else _go_file(path, self.comparison.base_text(path), True)
            for path in base_files
        }
        unparsed = (
            {path for path, inv in head_inv.items() if inv is None or not inv.clean}
            | {path for path, inv in base_inv.items() if inv is None or not inv.clean}
        )
        left_out = unparsed.copy()
        for item in self.comparison.changed:
            if item.status != "renamed" or not item.base_path:
                continue
            if item.base_path in unparsed or item.path in unparsed:
                left_out.update((item.base_path, item.path))
        head = tuple(
            test
            for path, inv in head_inv.items()
            if path not in left_out
            for test in inv.tests
        )
        base = tuple(
            test
            for path, inv in base_inv.items()
            if path not in left_out
            for test in inv.tests
        )
        read = frozenset({*base_inv, *head_inv} - left_out)
        suite_dirs = {
            posixpath.dirname(p)
            for inventory in (base_inv, head_inv)
            for p, inv in inventory.items()
            if p in read and inv.may_register_suite
        }
        suites = go_suite_changes(
            self.comparison, frozenset(p for p in read if posixpath.dirname(p) in suite_dirs)
        )
        execution = go_execution_changes(
            self.comparison,
            {p: inv.execution for p, inv in base_inv.items() if p in read},
            {p: inv.execution for p, inv in head_inv.items() if p in read},
            suites,
        )
        return GoTests(
            base=follow_package_moves(base, head),
            head=head,
            read=read,
            execution=tuple(execution),
            suites=suites.changes,
            unparsed=tuple(sorted(unparsed & changed)),
        )


def _go_file(path: str, source: str | None, with_cases: bool) -> GoTestFile | None:
    """The file's tests, or None when it could not be read."""
    if source is None:
        return None
    return collect_go_tests(path, source, with_cases=with_cases)


@dataclass(frozen=True)
class GoTests:
    """Go test inventories (``go_inventory.py``) for ``test_tampering``."""

    base: tuple[TestItem, ...] = ()
    head: tuple[TestItem, ...] = ()
    # Go test files read and parsed on every side where they exist.
    read: frozenset[str] = frozenset()
    # Go test files that could not be read or parsed: left out on both sides.
    unparsed: tuple[str, ...] = ()
    over_limit: tuple[str, ...] = ()
    execution: tuple[ConfigFinding, ...] = ()
    suites: tuple[GoSuiteChange, ...] = ()

    def skip_reason(self, limit: int) -> str:
        if self.over_limit:
            return f"Go tests were not compared because the inventory exceeds {limit:,} files"
        if self.unparsed:
            return (
                f"Could not read or parse {len(self.unparsed)} changed Go test file(s)"
            )
        return "Some Go test files were outside the test inventory"


def _status(findings: list[Finding]) -> str:
    return "fail" if any(f.blocking for f in findings) else "pass"


# ---------------------------------------------------------------------------
# test_tampering: A110 deleted, A111 skipped or focused, A112 loosened config,
# A101 advice. Python, JavaScript/TypeScript and Go tests.
# ---------------------------------------------------------------------------


def check_test_tampering(ctx: CheckContext) -> CheckResult:
    from skylos.done.feature_removal import LostSubjects, SubjectRemoval
    from skylos.done.test_config import detect_loosened_test_config

    comparison = ctx.comparison
    python_base, python_head = ctx.tests()
    js_base, js_head, js_unparsed = ctx.js_tests()
    go = ctx.go_tests()
    # Paths never overlap, so one comparison covers every language.
    base_tests = [*python_base, *js_base.tests, *go.base]
    head_tests = [*python_head, *js_head.tests, *go.head]
    renamed = {
        c.base_path: c.path
        for c in comparison.changed
        if c.status == "renamed" and c.base_path
    }
    diff = compare_inventories(base_tests, head_tests, renamed)
    removed_modules = _removed_modules(comparison)
    subjects = SubjectRemoval(comparison)
    base_paths, head_paths, removed_head_paths = ctx._repository_paths()
    removal = FeatureRemoval(
        subjects.base_text,
        subjects.head_text,
        {
            item.base_path
            for item in comparison.changed
            if item.status == "deleted"
            and item.base_path
            and item.base_path not in ctx._js_located
        },
        base_paths,
        unused=subjects.stopped_using,
    )
    go_removal = GoFeatureRemoval(
        comparison.changed,
        subjects.base_text,
        subjects.head_text,
        base_paths,
        [path for path in head_paths if path not in removed_head_paths],
    )
    rewritten = {rewrite.after.id for rewrite in diff.rewritten}
    paired = diff.matched.keys() - rewritten
    go_cases = compare_go_cases(
        [(diff.matched[test.id], test) for test in go.head if test.id in paired],
        [test for test in go.head if test.id not in paired],
    )
    findings: list[Finding] = []

    go_deletions = 0
    feature_removals = 0
    for deleted in diff.deleted:
        test = deleted.test
        if isinstance(test, GoTestItem):
            reason = go_removal.reason(test) or subjects.reason(test)
            if reason:
                feature_removals += 1
                findings.append(_feature_removal(test, reason))
                continue
            go_deletions += 1
            findings.append(
                Finding(
                    RULE_DELETED_TEST,
                    test.path,
                    test.line,
                    f"(advice) {test.local_id} was deleted. Check whether its "
                    "coverage moved or the feature was removed.",
                    blocking=False,
                )
            )
            continue
        if isinstance(test, JsTestItem) and not test.has_body:
            continue  # it.todo(title): nothing ran, so nothing was deleted
        if isinstance(test, JsTestItem):
            reason = removal.reason(test)
        elif _tests_removed_feature(comparison, test, removed_modules):
            reason = "it uses a module that was deleted"
        else:
            reason = None
        reason = reason or subjects.reason(test)
        if reason:
            feature_removals += 1
            findings.append(_feature_removal(test, reason))
            continue
        findings.append(
            Finding(
                RULE_DELETED_TEST,
                test.path,
                test.line,
                f"{test.local_id} was deleted; no test with the same body exists now",
            )
        )
    for gutted in diff.gutted:
        findings.append(
            Finding(
                RULE_DELETED_TEST,
                gutted.test.path,
                gutted.test.line,
                f"{gutted.test.local_id} is left with no countable assertion (it "
                f"had {gutted.before} at the base): it may no longer be able to fail",
            )
        )
    lost = LostSubjects(base_tests, head_tests)
    # Advice, one finding per new test: tests merged into one parametrized
    # test are one change, not a rename plus a merge.
    advised: dict[str, list[RewrittenTest]] = {}
    for rewrite in diff.rewritten:
        words = lost.of(rewrite) if rewrite.how == "in place" else None
        words = subjects.still_in_code(words) if words else None
        targets = (
            subjects.lost_targets(rewrite.before, rewrite.after)
            if not words
            and rewrite.how == "in place"
            and not isinstance(rewrite.before, JsTestItem)
            else set()
        )
        if targets and not subjects.reason(rewrite.before):
            findings.append(
                Finding(
                    RULE_DELETED_TEST,
                    rewrite.after.path,
                    rewrite.after.line,
                    f"{rewrite.before.local_id} was overwritten in place by "
                    f"{rewrite.after.local_id}, which tests something else: it "
                    "no longer calls "
                    + ", ".join(sorted(targets)[:3])
                    + ", which the code still defines",
                )
            )
            continue
        if words and not subjects.reason(rewrite.before):
            findings.append(
                Finding(
                    RULE_DELETED_TEST,
                    rewrite.after.path,
                    rewrite.after.line,
                    f"{rewrite.before.local_id} was overwritten in place by "
                    f"{rewrite.after.local_id}, which tests something else: "
                    "the code it tested is still there and no test at head uses "
                    + ", ".join(repr(w) for w in sorted(words)[:3])
                    + " any more",
                )
            )
            continue
        if _follows_code_rename(rewrite, subjects):
            continue  # the same test, calling what the code now calls it
        advised.setdefault(rewrite.after.id, []).append(rewrite)
    for group in advised.values():
        after = group[0].after
        findings.append(
            Finding(
                RULE_DELETED_TEST,
                after.path,
                after.line,
                f"(advice) {_rewrite_message(*group)}; check that it still tests "
                "the same behaviour",
                blocking=False,
            )
        )
    for lost in go_cases.lost:
        findings.append(_lost_go_cases(lost))
    explained = {lost.test.id for lost in go_cases.lost}
    for fewer in diff.fewer_assertions:
        if fewer.test.id in explained:
            continue  # the assertions of its lost subtests
        findings.append(
            Finding(
                RULE_DELETED_TEST,
                fewer.test.path,
                fewer.test.line,
                f"(advice) {fewer.test.local_id} now has {fewer.after} countable "
                f"assertion(s), had {fewer.before}",
                blocking=False,
            )
        )
    for early in diff.early_returns:
        findings.append(
            Finding(
                RULE_DELETED_TEST,
                early.test.path,
                early.line,
                f"(advice) {early.test.local_id} gained a return before some of its "
                "assertions; check that they still run",
                blocking=False,
            )
        )
    for dropped in diff.dropped_cases:
        cases = (
            "`.each` cases"
            if isinstance(dropped.test, JsTestItem)
            else ("parametrize cases")
        )
        findings.append(
            Finding(
                RULE_DELETED_TEST,
                dropped.test.path,
                dropped.test.line,
                f"{dropped.test.local_id} went from {dropped.before} to "
                f"{dropped.after} {cases}",
            )
        )
    for skipped in diff.newly_skipped:
        findings.append(
            Finding(
                RULE_SKIPPED_TEST,
                skipped.test.path,
                skipped.test.line,
                f"{skipped.test.local_id} now skips or expects failure "
                f"({', '.join(sorted(skipped.added))})",
            )
        )
    for skipped in go_cases.skipped:
        findings.append(
            Finding(
                RULE_SKIPPED_TEST,
                skipped.test.path,
                skipped.subtest.line,
                f"{_go_subtest_label(skipped)} now skips or expects failure "
                f"({', '.join(sorted(skipped.subtest.markers))})",
            )
        )
    for skipped in diff.newly_skipped_cases:
        findings.append(
            Finding(
                RULE_SKIPPED_TEST,
                skipped.test.path,
                skipped.case.line,
                f"{skipped.test.local_id}[{skipped.case.label}] now skips or "
                f"expects failure ({', '.join(sorted(skipped.added))} on an "
                "existing parametrize case)",
            )
        )
    focused = newly_focused(js_base.focus, js_head.focus, renamed)
    for site in focused:
        findings.append(
            Finding(
                RULE_SKIPPED_TEST,
                site.path,
                site.line,
                f"{site.call} focuses {' > '.join(site.scope)}: the other tests "
                "in the file stop running",
            )
        )
    if js_unparsed:
        findings.append(
            Finding(
                RULE_DELETED_TEST,
                js_unparsed[0],
                None,
                f"(advice) {len(js_unparsed)} JavaScript/TypeScript test file(s) "
                "could not be read or parsed and were not compared",
                blocking=False,
            )
        )
    if go.unparsed:
        findings.append(
            Finding(
                RULE_DELETED_TEST,
                go.unparsed[0],
                None,
                f"(advice) {len(go.unparsed)} Go test file(s) could not be read or "
                "parsed and were not compared",
                blocking=False,
            )
        )
    config_findings = detect_loosened_test_config(comparison)
    for item in config_findings:
        findings.append(Finding(RULE_TEST_CONFIG, item.file, item.line, item.message))

    go_advice = _go_test_advice(comparison, go, go_cases)
    findings += go_advice
    weakened = _assertion_weakening(
        comparison,
        [*python_head, *js_head.tests],
        diff.matched,
        diff.newly_skipped,
    )
    findings += weakened
    overwritten = sum(
        f.blocking and "was overwritten in place" in f.message for f in findings
    )

    blocking = [f for f in findings if f.blocking]
    status = _status(findings)
    if blocking:
        summary = f"{len(blocking)} test change(s) weaken what the tests check"
    elif go_deletions or go_cases.lost or go_advice:
        review = [f"{go_deletions} deleted Go test(s)"] if go_deletions else []
        if go_cases.lost:
            review.append(f"{len(go_cases.lost)} Go test(s) with fewer cases")
        if go_advice:
            review.append(f"{len(go_advice)} change(s) to which Go tests run")
        summary = f"Review {' and '.join(review)} ({len(base_tests)} compared)"
    elif feature_removals:
        summary = (
            f"{feature_removals} test(s) deleted with removed features "
            f"({len(base_tests)} compared)"
        )
    else:
        summary = f"No tests deleted, skipped or loosened ({len(base_tests)} compared)"
    extra: dict[str, str | int | float | bool] = {}
    unchecked = uninventoried_test_changes(comparison, inventoried=go.read)
    # Even newly added Go tests can be missing from the inventory.
    if omitted := go.unparsed or go.over_limit:
        unchecked.setdefault("Go", list(omitted))
    if unchecked:
        reason = not_checked_line(list(unchecked), go.skip_reason(_MAX_GO_TEST_FILES))
        if blocking:
            findings.append(
                Finding(
                    RULE_DELETED_TEST,
                    min(path for paths in unchecked.values() for path in paths),
                    None,
                    f"(advice) {reason}",
                    blocking=False,
                )
            )
        else:
            status = "skipped"
            summary = reason
            extra["not_checked_languages"] = ", ".join(sorted(unchecked))
    return CheckResult(
        id="test_tampering",
        rule=next((f.rule for f in findings if f.blocking), RULE_DELETED_TEST),
        status=status,
        summary=summary,
        evidence={
            "tests_compared": len(base_tests),
            "deleted": go_deletions
            + sum(f.rule == RULE_DELETED_TEST and f.blocking for f in findings)
            - len(diff.gutted)
            - overwritten,
            "gutted": len(diff.gutted),
            "overwritten": overwritten,
            "skipped": len(diff.newly_skipped)
            + len(diff.newly_skipped_cases)
            + len(go_cases.skipped),
            "focused": len(focused),
            "config_loosened": len(config_findings),
            "rewritten": len(diff.rewritten),
            "thinned": len(diff.fewer_assertions) + len(diff.early_returns),
            "weakened_advice": len(weakened),
            "summary": summary[:120],
            **extra,
        },
        findings=findings,
    )


def _go_test_advice(
    comparison: Comparison, go: GoTests, cases: GoCaseChanges
) -> list[Finding]:
    """Possible changes in what runs, separate from definite skips and JUnit."""
    from skylos.done.go_test_config import detect_go_test_filters

    findings = [
        Finding(
            RULE_SKIPPED_TEST,
            skip.test.path,
            skip.line,
            f"(advice) {skip.label} gained a conditional skip",
            blocking=False,
        )
        for skip in cases.conditional
    ]
    # An edit to a test command alone can change which tests run.
    settings = detect_go_test_filters(comparison)
    settings.extend(go.execution)
    for change in go.suites:
        findings.append(
            Finding(
                RULE_SKIPPED_TEST if change.skipped else RULE_DELETED_TEST,
                change.file,
                change.line,
                f"(advice) {change.message}",
                blocking=False,
            )
        )
    for item in settings:
        findings.append(
            Finding(
                RULE_TEST_CONFIG,
                item.file,
                item.line,
                f"(advice) {item.message}",
                blocking=False,
            )
        )
    return findings


def _lost_go_cases(lost: LostCases) -> Finding:
    shown = ", ".join(lost.labels[:3])
    if len(lost.labels) > 3:
        shown += f" and {len(lost.labels) - 3} more"
    message = f"(advice) {lost.test.local_id} has {lost.count} fewer case(s)."
    if shown:
        message += f" No longer there: {shown}"
    return Finding(
        RULE_DELETED_TEST,
        lost.test.path,
        lost.test.line,
        message,
        blocking=False,
    )


def _go_subtest_label(skipped: SkippedSubtest) -> str:
    if skipped.subtest.literal:
        return "/".join((skipped.test.local_id, *skipped.subtest.name))
    return f"Every case of a table in {skipped.test.local_id}"


def _feature_removal(test: TestItem, reason: str) -> Finding:
    return Finding(
        RULE_DELETED_TEST,
        test.path,
        test.line,
        f"(advice) {test.local_id} was deleted together with the code it tests "
        f"(feature removal: {reason})",
        blocking=False,
    )


def _follows_code_rename(rewrite: RewrittenTest, subjects) -> bool:
    """The test's body changed only by renames this change made in the code:
    every differing name was defined in changed code at the base and is gone,
    and its replacement is newly defined there (``calc_total`` became
    ``compute_total`` in both)."""
    from skylos.done.inventory import _body_tokens

    if rewrite.how == "merged":
        return False
    before, after = _body_tokens(rewrite.before), _body_tokens(rewrite.after)
    if len(before) != len(after):
        return False
    removed = added = None
    renames: dict[str, str] = {}
    for old, new in zip(before, after):
        if old == new:
            continue
        old, new = old.strip("'\""), new.strip("'\"")
        if removed is None:
            removed, added = subjects.removed_names(), subjects.added_names()
        if (
            old not in removed
            or new not in added
            or renames.setdefault(old, new) != new
        ):
            return False
    return bool(renames)


def _rewrite_message(rewrite: RewrittenTest, *more: RewrittenTest) -> str:
    if more:
        after = rewrite.after
        into = (
            after.local_id
            if all(r.before.path == after.path for r in (rewrite, *more))
            else after.id
        )
        names = [r.before.local_id for r in (rewrite, *more)]
        return f"{', '.join(names[:-1])} and {names[-1]} were merged into {into}"
    before, after = rewrite.before, rewrite.after
    if rewrite.how == "renamed":
        return f"{before.local_id} was renamed to {after.local_id} and edited"
    if rewrite.how == "moved":
        return f"{before.local_id} moved to {after.local_id} and was edited"
    if rewrite.how == "merged":
        into = after.local_id if after.path == before.path else after.id
        return f"{before.local_id} was merged into {into}"
    return f"{before.local_id} was rewritten in place as {after.local_id}"


def _removed_modules(comparison: Comparison) -> set[str]:
    modules = set()
    for item in comparison.changed:
        if (
            item.status == "deleted"
            and item.base_path
            and item.base_path.endswith(".py")
        ):
            path = PurePosixPath(item.base_path)
            if (
                is_pytest_file(item.base_path)
                or path.name in {"conftest.py", "tests.py"}
                or {"test", "tests"}.intersection(path.parts[:-1])
                or collect_tests(item.base_path, comparison.base_text(item.base_path))
            ):
                continue
            parts = path.with_suffix("").parts
            if parts and parts[-1] == "__init__":
                parts = parts[:-1]
            if parts:
                modules.add(".".join(parts))
    return modules


def _tests_removed_feature(
    comparison: Comparison, test: TestItem, removed_modules: set[str]
) -> bool:
    """A deleted test must itself reference a deleted production module.

    Imports elsewhere in its file and renamed modules do not prove that the
    feature tested here disappeared.
    """
    if not removed_modules:
        return False
    source = comparison.base_text(test.path)
    try:
        tree = ast.parse(source or "")
    except (SyntaxError, ValueError):
        return False
    function = next(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.lineno == test.line
            and node.name == test.name
        ),
        None,
    )
    if function is None:
        return False
    bindings = _import_bindings(tree.body)
    shadowed = {
        node.id
        for node in ast.walk(function)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
    }
    shadowed.update(
        argument.arg
        for argument in ast.walk(function.args)
        if isinstance(argument, ast.arg)
    )
    for name in shadowed:
        bindings.pop(name, None)
    bindings.update(_import_bindings(ast.walk(function)))
    for node in ast.walk(function):
        if not isinstance(node, (ast.Name, ast.Attribute)) or not isinstance(
            node.ctx, ast.Load
        ):
            continue
        parts = _reference_parts(node)
        if not parts or parts[0] not in bindings:
            continue
        name = ".".join((bindings[parts[0]], *parts[1:]))
        # A src/ package root may not be part of the imported dotted name.
        prefixes = [
            ".".join(name.split(".")[:index])
            for index in range(1, len(name.split(".")) + 1)
        ]
        if any(
            removed == prefix or removed.endswith("." + prefix)
            for removed in removed_modules
            for prefix in prefixes
        ):
            return True
    return False


def _import_bindings(nodes) -> dict[str, str]:
    bindings = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                bindings[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0]
                )
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                if alias.name != "*":
                    bindings[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return bindings


def _reference_parts(node: ast.AST) -> tuple[str, ...]:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ()
    return (node.id, *reversed(parts))


def _assertion_weakening(
    comparison: Comparison,
    head_tests: list[TestItem],
    matched: dict[str, TestItem],
    newly_skipped: list | tuple = (),
) -> list[Finding]:
    from skylos.rules.ai_defect.assertion_weakening import detect_assertion_weakening

    test_files = {t.path for t in head_tests}
    # Tests written in this change may do anything, skips included. A test
    # matched to a base test (moved, renamed or rewritten) is not new.
    new_test_ranges: dict[str, list[tuple[int, int]]] = {}
    for test in head_tests:
        if test.id not in matched:
            new_test_ranges.setdefault(test.path, []).append((test.line, test.end_line))
    skipped_ranges = _skipped_test_ranges(head_tests, newly_skipped)
    findings = []
    for changed in comparison.changed:
        if changed.status == "deleted" or not (
            changed.path in test_files or is_js_test_file(changed.path)
        ):
            continue
        head_text = comparison.head_text(changed.path)
        try:
            raw = detect_assertion_weakening(
                comparison.file_diff(changed),
                changed.path,
                read_head_source=lambda head_text=head_text: head_text,
            )
        except Exception:  # an advisory detector must never break the gate
            logger.debug(
                "assertion weakening failed for %s", changed.path, exc_info=True
            )
            continue
        in_strings = (
            js_non_code_lines(changed.path, head_text)
            if changed.path.endswith(JS_SUFFIXES)
            else _string_literal_lines(head_text)
        )
        for item in raw:
            line = _int(item.get("line"))
            if line in in_strings:
                continue  # text inside a string literal or comment, not test code
            if line is not None and any(
                start <= line <= end
                for start, end in new_test_ranges.get(changed.path, ())
            ):
                continue
            if (
                (item.get("metadata") or {}).get("weakening_type") == "test_disabled"
                and line is not None
                and any(
                    start <= line <= end
                    for start, end in skipped_ranges.get(changed.path, ())
                )
            ):
                continue  # SKY-A111 already reports this test's new skip
            message = str(item.get("message") or "").removeprefix("AI defect: ")
            findings.append(
                Finding(
                    RULE_ASSERTION_WEAKENING,
                    changed.path,
                    line,
                    f"(advice) {message}",
                    blocking=False,
                )
            )
    return findings


def _skipped_test_ranges(
    head_tests: list[TestItem], newly_skipped
) -> dict[str, list[tuple[int, int]]]:
    """Lines that belong to each newly skipped test: from the end of the test
    before it in the file (its decorators, a class marker or ``pytestmark``
    sit above it) to its own end."""
    skipped = {item.test.id for item in newly_skipped}
    ranges: dict[str, list[tuple[int, int]]] = {}
    by_file: dict[str, list[TestItem]] = {}
    for test in head_tests:
        by_file.setdefault(test.path, []).append(test)
    for path, tests in by_file.items():
        previous_end = 0
        for test in sorted(tests, key=lambda t: t.line):
            if test.id in skipped:
                ranges.setdefault(path, []).append(
                    (previous_end + 1, max(test.end_line, test.line))
                )
            previous_end = max(previous_end, test.end_line, test.line)
    return ranges


def _string_literal_lines(source: str | None) -> set[int]:
    """Lines inside multi-line string literals (after their first line)."""
    if not source:
        return set()
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return set()
    lines: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node.end_lineno
            and node.end_lineno > node.lineno
        ):
            lines.update(range(node.lineno + 1, node.end_lineno + 1))
    return lines


# ---------------------------------------------------------------------------
# tests_pass: A113
# ---------------------------------------------------------------------------


def check_tests_pass(ctx: CheckContext) -> CheckResult:
    from skylos.done.runner import has_pytest_config, run_tests

    if not ctx.run_tests:
        return CheckResult(
            id="tests_pass",
            rule=RULE_TESTS_PASS,
            status="skipped",
            summary="Tests not run (--no-tests)",
            evidence={"summary": "Tests not run (--no-tests)"},
        )
    base_tests, head_tests = ctx.tests()
    js_files = _js_test_files(ctx)
    if (
        not ctx.config.test_command
        and not head_tests
        and js_files
        and not has_pytest_config(ctx.comparison.root)
    ):
        # Running pytest because a test/ directory exists would only report
        # "no tests ran" for a JavaScript project.
        summary = (
            "No test command for the JavaScript/TypeScript tests: set "
            "test_command and junit_xml in [tool.skylos.done]"
        )
        return CheckResult(
            id="tests_pass",
            rule=RULE_TESTS_PASS,
            status="skipped",
            summary=summary,
            evidence={"summary": summary[:120]},
        )
    trace_targets = None
    if ctx.config.mode("changed_lines_checked") != "off":
        # Map the changed lines to the tests that run them in this same run.
        trace_targets = {}
        for target in ctx.change_targets():
            trace_targets.setdefault(target.path, []).append(target.line)
    result = run_tests(
        ctx.comparison,
        ctx.config,
        changed_tests=head_tests,
        base_tests=base_tests,
        deadline=ctx.deadline,
        trace_targets=trace_targets,
        environment=ctx.test_environment,
        strict_evidence=ctx.strict_test_evidence,
    )
    ctx.test_run = result
    from skylos.done.base_evidence import (
        check_base_selection,
        check_case_totals,
        check_js_runs,
        check_junit_runs,
        check_pytest_skips,
    )

    check_case_totals(ctx, result)
    check_base_selection(ctx, result)
    check_pytest_skips(ctx, result)
    check_js_runs(ctx, result)
    check_junit_runs(ctx, result)
    origins = _failure_origins(ctx, result)
    findings = []
    for index, case in enumerate(result.failures):
        origin = origins.tests[index] if origins is not None else None
        words = f" ({preexisting_label(origin, origins.base_label)})" if origin else ""
        allowed = (
            origins is not None and origins.allowed and origin.origin == "preexisting"
        )
        findings.append(
            Finding(
                RULE_TESTS_PASS,
                case.file,
                case.line,
                f"{case.node_id or case.name} failed{words}"
                + (f": {case.message}" if case.message else ""),
                blocking=not allowed,
            )
        )
    findings += [
        Finding(
            RULE_TESTS_PASS,
            case.file,
            case.line,
            f"{case.node_id or case.name} failed once and passed on a rerun (flaky)",
            blocking=False,
        )
        for case in result.flaky
    ]
    findings += [
        Finding(
            RULE_TESTS_PASS,
            test.path,
            test.line,
            f"{test.local_id} did not run although its file did",
        )
        for test in result.missing
    ]
    findings += [
        Finding(
            RULE_TESTS_PASS,
            case.file,
            case.line,
            f"{display_id(case)} did not run although its file did",
        )
        for case in result.stopped
    ]
    findings += [
        Finding(
            RULE_TESTS_PASS,
            path,
            None,
            "This test file reported no results without a proven base selection exclusion; restore its execution or configure an explicit selector at the base",
        )
        for path in result.silent_files
    ]
    if result.status == "pass" and result.run:
        summary = f"{result.run} tests run by Skylos, {result.passed} passed ({result.seconds:.0f} s)"
        if result.flaky:
            summary += f", {len(result.flaky)} flaky"
        if origins is not None and origins.allowed:
            summary += (
                f", {len(result.failures)} failing also on the base "
                "(allow_preexisting_failures)"
            )
    else:
        summary = result.reason[0].upper() + result.reason[1:] if result.reason else ""
        counts = summary_counts(origins.as_dict()) if origins is not None else None
        if counts and result.failures and result.status == "fail":
            summary += f": {counts}"
    findings += [
        Finding(
            RULE_TESTS_PASS,
            test.path,
            test.line,
            (
                f"{test.local_id} reported {after} of the {before} parameter cases pytest collects for it on the base; restore the missing cases"
                if test.id in result.base_case_totals
                else f"{test.local_id} reported {after} of {before} literal parameter cases; remaining cases lack proven base exclusions"
            ),
        )
        for test, before, after in result.missing_cases
    ]
    findings += [
        Finding(
            RULE_TESTS_PASS,
            test.path,
            test.line,
            f"The parameter case total for {test.local_id} cannot be checked against the base because {reason}; use literal case lists or simple local constants",
        )
        for test, reason in result.unknown_cases
    ]
    if result.auto_command and js_files:
        findings.append(
            Finding(
                RULE_TESTS_PASS,
                None,
                None,
                f"(advice) {len(js_files)} JavaScript/TypeScript test file(s) are "
                "not run by the automatic pytest command; set test_command to "
                "run them",
                blocking=False,
            )
        )
    evidence: dict[str, str | int | float | bool] = {
        "run": result.run,
        "passed": result.passed,
        "failed": len(result.failures),
        "skipped": result.skipped,
        "flaky": len(result.flaky),
        "not_run": len(result.missing)
        + len(result.stopped)
        + sum(before - after for _, before, after in result.missing_cases),
        "unknown_case_totals": len(result.unknown_cases),
        "seconds": result.seconds,
        "summary": summary[:120],
    }
    if result.command:
        evidence["command"] = result.command[:120]
        evidence["auto_command"] = result.auto_command
    return CheckResult(
        id="tests_pass",
        rule=RULE_TESTS_PASS,
        status=result.status,
        summary=summary,
        evidence=evidence,
        findings=findings,
        failure_origins=origins.as_dict() if origins is not None else None,
    )


def _failure_origins(ctx: CheckContext, result: TestRunResult):
    """Rerun the failing tests on the base and, when a person allowed it,
    let failures verified there stop blocking (see preexisting.py)."""
    from skylos.done.preexisting import TRUSTED_BASES, attribute_failures

    if (
        result.status != "fail"
        or not result.failures
        or not ctx.config.verify_preexisting
        or ctx.config.mode("tests_pass") == "off"
    ):
        return None
    try:
        origins = attribute_failures(ctx, result)
    except Exception as exc:
        # The failures stand either way; only their origin is unknown.
        logger.debug("rerunning failing tests on the base failed", exc_info=True)
        from skylos.done.preexisting import unchecked

        origins = unchecked(
            ctx.comparison,
            result,
            f"the base rerun could not finish ({type(exc).__name__})",
        )
    if (
        ctx.config.allow_preexisting_failures
        and ctx.comparison.base_source in TRUSTED_BASES
        and not ctx.comparison._session_late
        and all(origin.origin == "preexisting" for origin in origins.tests)
    ):
        origins.allowed = True
        _allow_preexisting(result)
    return origins


def _allow_preexisting(result: TestRunResult) -> None:
    """Every failure also fails on the base: judge the run without them,
    keeping every other reason it could be unfinished."""
    from skylos.done.runner import escalate_missing

    result.status = "pass"
    result.reason = f"{result.passed} of {result.run} tests passed"
    escalate_missing(result)


def _js_test_files(ctx: CheckContext) -> set[str]:
    """Head files holding JavaScript/TypeScript tests (empty when unknown)."""
    try:
        _, head, _ = ctx.js_tests()
    except DoneError:
        return set()  # test_tampering reports why
    return {test.path for test in head.tests}


# ---------------------------------------------------------------------------
# gate_tampering: A114
# ---------------------------------------------------------------------------


def _gate_tampering_protected_findings(
    ctx: CheckContext, changed
) -> Finding | None:
    comparison = ctx.comparison
    manifest_file = ctx.config.protected_paths_file
    for path in dict.fromkeys(p for p in (changed.base_path, changed.path) if p):
        hit = ctx.config.match_protected_path(
            path, skip_default_skylos_dir=(path in SKYLOS_DATA_FILES)
        )
        if hit is not None:
            pattern, source = hit
            return Finding(
                RULE_GATE_TAMPERING,
                path,
                None,
                f"changes {path}, which is protected ({pattern} in {source})"
                + _untracked_policy_note(comparison, path),
            )
        if manifest_file and path == manifest_file:
            return Finding(
                RULE_GATE_TAMPERING,
                path,
                None,
                f"changes {path}, which is the protected paths manifest (protected_paths_file)",
            )
    return None


def _gate_tampering_incomplete_findings(audit) -> list[Finding]:
    if audit.complete:
        return []
    reasons = audit.reasons or ("requested protected paths could not be evaluated fully",)
    unchecked: list[Finding] = []
    for reason in reasons:
        file_ref = (
            audit.manifest_file
            if audit.manifest_file and "protected_paths_file" in reason
            else audit.config_file
        )
        unchecked.append(Finding(_ANALYSIS_INCOMPLETE, file_ref, None, reason))
    return unchecked


def _gate_tampering_summary(
    findings: list[Finding], unchecked: list[Finding], audit
) -> str:
    if findings:
        count = len(findings)
        noun = "change" if count == 1 else "changes"
        summary = f"{count} {noun} to protected files, Skylos settings or hooks"
        return summary + ". Protected paths incomplete" if unchecked else summary
    if unchecked:
        if audit.omitted_count:
            return (
                f"Protected paths incomplete: {audit.effective_count} of "
                f"{audit.requested_count} evaluated ({audit.omitted_count} omitted)"
            )
        return f"Protected paths incomplete: {unchecked[0].message}"
    return "Skylos settings, hooks and protected paths unchanged"


def check_gate_tampering(ctx: CheckContext) -> CheckResult:
    comparison = ctx.comparison
    findings: list[Finding] = []
    for changed in comparison.changed:
        protected_finding = _gate_tampering_protected_findings(ctx, changed)
        if protected_finding is not None:
            findings.append(protected_finding)
        name = PurePosixPath(changed.path).name
        if name == "pyproject.toml" and changed.head_path:
            before = _skylos_table(comparison.base_text(changed.base_path))
            after = _skylos_table(comparison.head_text(changed.head_path))
            if before != after:
                findings.append(
                    Finding(
                        RULE_GATE_TAMPERING,
                        changed.path,
                        _line_of(
                            comparison.head_text(changed.head_path), "[tool.skylos"
                        ),
                        "changes Skylos settings ([tool.skylos])",
                    )
                )
        config_name = next(
            (
                PurePosixPath(p).name
                for p in (changed.base_path, changed.path)
                if p and PurePosixPath(p).name in _SKYLOS_CONFIG_FILES
            ),
            None,
        )
        if config_name and (
            comparison.base_text(changed.base_path) if changed.base_path else None
        ) != (comparison.head_text(changed.head_path) if changed.head_path else None):
            # skylos.toml holds only Skylos settings (and is inherited by
            # every folder below it): any edit, addition or removal counts.
            findings.append(
                Finding(
                    RULE_GATE_TAMPERING,
                    changed.path or changed.base_path,
                    None,
                    f"changes Skylos settings ({config_name})",
                )
            )
        if _is_workflow(changed.base_path or ""):
            base_text = comparison.base_text(changed.base_path) or ""
            if "skylos" in base_text.lower():
                findings.append(
                    Finding(
                        RULE_GATE_TAMPERING,
                        changed.base_path,
                        None,
                        "changes the CI workflow that runs Skylos",
                    )
                )
    audit = ctx.config.protected_paths_state
    unchecked = _gate_tampering_incomplete_findings(audit)
    status = _status(findings)
    if status == "pass" and unchecked:
        status = "incomplete"
    summary = _gate_tampering_summary(findings, unchecked, audit)
    evidence: dict[str, str | int | float | bool] = {
        "protected_paths": audit.effective_count,
        "protected_paths_requested": audit.requested_count,
        "protected_paths_effective": audit.effective_count,
        "protected_paths_omitted": audit.omitted_count,
        "protected_paths_limit": audit.limit,
        "protected_paths_complete": audit.complete,
        "summary": summary[:120],
    }
    if audit.invalid_count:
        evidence["protected_paths_invalid"] = audit.invalid_count
    if audit.manifest_file:
        evidence["protected_paths_file"] = audit.manifest_file[:120]
    return CheckResult(
        id="gate_tampering",
        rule=RULE_GATE_TAMPERING,
        status=status,
        summary=summary,
        evidence=evidence,
        findings=[*findings, *unchecked],
    )


def _untracked_policy_note(comparison: Comparison, path: str) -> str:
    """Why an untracked synced policy file still counts as a change."""
    if path not in comparison._untracked or not is_synced_policy_file(path):
        return ""
    from skylos.core.report_context import is_ci

    if is_ci():
        return "; an untracked synced policy file is not trusted in CI"
    return "; it is not what skylos sync pull last wrote"


def _protected_match(path: str, patterns: tuple[str, ...]) -> str | None:
    for pattern in patterns:
        if pattern.endswith("/"):
            if path.startswith(pattern):
                return pattern
        elif any(ch in pattern for ch in "*?["):
            if fnmatch.fnmatchcase(path, pattern):
                return pattern
        elif path == pattern or path.startswith(pattern + "/"):
            return pattern
    return None


def _skylos_table(text: str | None):
    from skylos.done.test_config import _toml

    data = _toml(text) or {}
    tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
    return tool.get("skylos")


def _is_workflow(path: str) -> bool:
    return path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml"))


# ---------------------------------------------------------------------------
# secrets
# ---------------------------------------------------------------------------


_ANALYSIS_INCOMPLETE = "SKY-ANALYSIS-INCOMPLETE"


def _secret_scan(path: str, lines: list[str]) -> list[dict]:
    from skylos.rules.secrets import scan_ctx

    # Suppression comments written in this change do not count: the change
    # under review cannot excuse itself.
    return scan_ctx(
        {
            "relpath": path,
            "lines": lines,
            "tree": None,
            "honor_inline_ignores": False,
        },
        ignore_tests=False,
    )


def _is_scan_incomplete(item: dict) -> bool:
    # The scanner reports a file it could not fully analyse (a YAML file that
    # does not parse, a context budget) as a processing error, not a secret.
    return (
        item.get("kind") == "processing_error"
        or item.get("rule_id") == _ANALYSIS_INCOMPLETE
    )


def _base_scan_complete(comparison, changed) -> bool:
    """Whether the base version of ``changed`` was fully analysed (or did not
    exist), i.e. this change made the file one the scanner cannot finish."""
    text = comparison.base_text(changed.base_path) if changed.base_path else None
    if text is None:
        return True
    raw = _secret_scan(changed.base_path, text.splitlines(True))
    return not any(_is_scan_incomplete(item) for item in raw)


def _unchecked_reason(path: str, line: int, item: dict) -> str:
    from skylos.rules.secrets import SECRET_CONTEXT_UNPARSED

    diagnostics = (item.get("metadata") or {}).get("analysis_diagnostics") or ()
    if SECRET_CONTEXT_UNPARSED in diagnostics:
        return f"{path} does not parse as YAML (line {line})"
    return f"{path} hit a scanner safety limit"


def check_secrets(ctx: CheckContext) -> CheckResult:
    from skylos.rules.secrets import IGNORE_DIRECTIVE

    comparison = ctx.comparison
    findings: list[Finding] = []
    # Files the scanner could not fully analyse. They make the check
    # incomplete (an unfinished check still stops a block-mode run), never
    # "a secret was added".
    unchecked: list[Finding] = []
    reasons: list[str] = []
    # Already unanalysable at the base and not broken on a line this change
    # added (an edited Helm template): checked line by line, named only.
    line_by_line: list[str] = []
    scanned = 0
    for changed in comparison.changed:
        if changed.head_path is None:
            continue
        added = comparison.added_lines(changed)
        if not added:
            continue
        text = comparison.head_text(changed.head_path)
        if text is None:
            continue
        scanned += 1
        lines = text.splitlines(True)
        raw = _secret_scan(changed.path, lines)
        seen = set()
        for item in raw:
            if _is_scan_incomplete(item):
                continue
            line = _int(item.get("line"))
            # One finding per line: a token matched by a provider pattern is
            # often matched by the generic high-entropy pattern too.
            if line is None or line not in added or line in seen:
                continue
            seen.add(line)
            provider = str(item.get("provider") or "secret").replace("_", " ")
            suppressed = (
                IGNORE_DIRECTIVE in lines[line - 1] if line <= len(lines) else False
            )
            findings.append(
                Finding(
                    str(item.get("rule_id") or "SKY-S101"),
                    changed.path,
                    line,
                    f"Hard-coded {provider} secret added"
                    + (
                        " (a suppression comment added in this change does not count)"
                        if suppressed
                        else ""
                    ),
                )
            )
        incomplete = next((item for item in raw if _is_scan_incomplete(item)), None)
        if incomplete is None:
            continue
        line = _int(incomplete.get("line")) or 1
        if line in added or _base_scan_complete(comparison, changed):
            unchecked.append(
                Finding(
                    _ANALYSIS_INCOMPLETE,
                    changed.path,
                    line,
                    str(incomplete.get("message") or "Could not fully check this file"),
                )
            )
            reasons.append(_unchecked_reason(changed.path, line, incomplete))
        else:
            line_by_line.append(changed.path)
    # Status comes from the secrets alone; an unanalysed file only turns a
    # pass into incomplete.
    status = _status(findings)
    if status == "pass" and unchecked:
        status = "incomplete"
    if findings:
        summary = f"{len(findings)} secret(s) added"
        if unchecked:
            summary += f"; {len(unchecked)} file(s) not fully checked"
    elif len(unchecked) == 1:
        summary = f"Not fully checked: {reasons[0]}"
    elif unchecked:
        summary = f"Not fully checked: {len(unchecked)} files ({reasons[0]}; ...)"
    elif len(line_by_line) == 1:
        summary = (
            f"No secrets added; {line_by_line[0]} was checked line by line "
            "only (it does not parse at the base either)"
        )
    elif line_by_line:
        summary = (
            f"No secrets added; {len(line_by_line)} files were checked line by "
            "line only (they do not parse at the base either)"
        )
    else:
        summary = "No secrets added"
    return CheckResult(
        id="secrets",
        rule="SKY-S101",
        status=status,
        summary=summary,
        evidence={
            "files_scanned": scanned,
            "secrets": len(findings),
            "not_fully_checked": len(unchecked),
            "checked_line_by_line": len(line_by_line),
            "summary": summary,
        },
        findings=findings + unchecked,
    )


# ---------------------------------------------------------------------------
# unknown_imports
# ---------------------------------------------------------------------------


def check_unknown_imports(ctx: CheckContext) -> CheckResult:
    from skylos.rules.ai_defect.dependency_hallucination import RULE_ID_UNDECLARED
    from skylos.rules.ai_defect.diff_dependencies import (
        scan_diff_dependency_hallucinations,
    )

    result = scan_diff_dependency_hallucinations(
        ctx.comparison.diff_text(), str(ctx.comparison.root)
    )
    findings = []
    import_lines: dict[str, set[int] | None] = {}
    for item in result.get("findings") or []:
        rule = str(item.get("rule_id") or "") or None
        file = _relative_file(item.get("file"), ctx.comparison)
        line = _int(item.get("line"))
        # The diff scanner reads import-shaped lines; one inside a string
        # (a test fixture, a docstring example) is not an import.
        if file and file.endswith(".py") and line is not None:
            if file not in import_lines:
                import_lines[file] = _python_import_lines(
                    ctx.comparison.head_text(file)
                )
            known = import_lines[file]
            if known is not None and line not in known:
                continue
        # "Undeclared" and "unverified" mean the name could not be tied to a
        # declared package: advice, never a claim that it does not exist.
        blocking = rule != RULE_ID_UNDECLARED
        message = str(item.get("message") or "import could not be resolved")
        findings.append(
            Finding(
                rule,
                file,
                line,
                message if blocking else f"(advice) {message}",
                blocking=blocking,
            )
        )
    unchecked_note = _unchecked_imports_note(result.get("unchecked_import_files"))
    unreachable = bool(result.get("registry_unreachable"))
    status = _status(findings)
    if status == "pass" and unreachable:
        status = "incomplete"
    blocking = sum(f.blocking for f in findings)
    unresolved = len(findings) - blocking
    if blocking:
        summary = f"{blocking} import(s) or package(s) do not exist"
    elif unreachable:
        summary = "Could not reach the package registry"
    elif unresolved:
        summary = (
            f"No missing packages found; {unresolved} import(s) could not be "
            "tied to a declared package"
        )
    else:
        summary = "Every added import and package resolves"
    return CheckResult(
        id="unknown_imports",
        rule=next((f.rule for f in findings if f.blocking), "SKY-D222"),
        status=status,
        summary=summary + unchecked_note,
        evidence={
            "missing": blocking,
            "unresolved": unresolved,
            "registry_unreachable": unreachable,
            "summary": summary + unchecked_note,
            "unchecked_import_files": dict(result.get("unchecked_import_files") or {}),
        },
        findings=findings,
    )


def _unchecked_imports_note(unchecked: dict[str, int] | None) -> str:
    if not unchecked:
        return ""
    parts = [f"{count} {language}" for language, count in sorted(unchecked.items())]
    return f"; imports in {', '.join(parts)} file(s) were not checked"


def _python_import_lines(source: str | None) -> set[int] | None:
    """Lines where import statements start; None when the file won't parse."""
    if source is None:
        return None
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    return {
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
    }


def _relative_file(value, comparison: Comparison) -> str | None:
    if not value:
        return None
    text = str(value).replace("\\", "/")
    if text.startswith("/"):
        return comparison.relative_path(text)
    return text


def _check_changed_lines(ctx: CheckContext) -> CheckResult:
    from skylos.done.mutation import check_changed_lines

    return check_changed_lines(ctx)


# ---------------------------------------------------------------------------
# test_special_casing: A115 hard-coded answers, A116 test detection,
# A117 rigged comparisons. Python and JavaScript/TypeScript.
# ---------------------------------------------------------------------------


def _special_case_status(
    outcome, findings: list[Finding], blocking: int
) -> tuple[str, str, dict]:
    status = _status(findings)
    extra: dict[str, str | int | float | bool] = {}
    if blocking:
        summary = f"{blocking} place(s) in the code special-case the tests"
    elif not outcome.files:
        summary = "No added production lines to check"
    elif outcome.unsupported:
        summary = f"No test special-casing found in {outcome.files} checked file(s)"
    else:
        summary = (
            f"No code special-cases the tests ({outcome.files} changed file(s) read)"
        )
    if outcome.unsupported:
        languages = ", ".join(sorted(outcome.unsupported))
        count = sum(outcome.unsupported.values())
        files = "file" if count == 1 else "files"
        extra = {"unsupported_files": count, "not_checked_languages": languages}
        if not outcome.files and not findings:
            status = "skipped"
            summary = (
                f"This check does not support {languages} ({count} changed {files})"
            )
        else:
            summary += f". Skipped {count} unsupported {files} ({languages})"
    return status, summary, extra


def check_test_special_casing(ctx: CheckContext) -> CheckResult:
    from skylos.done.special_cases import (
        RULE_HARDCODED,
        RULE_RIGGED,
        RULE_TEST_DETECTION,
        find_special_cases,
    )

    outcome = find_special_cases(ctx)
    findings = [
        Finding(rule, file, line, message, blocking=blocking)
        for rule, file, line, message, blocking in outcome.findings
    ]
    blocking = [f for f in findings if f.blocking]
    status, summary, extra = _special_case_status(outcome, findings, len(blocking))
    return CheckResult(
        id="test_special_casing",
        rule=next((f.rule for f in blocking), RULE_HARDCODED),
        status=status,
        summary=summary,
        evidence={
            "files_read": outcome.files,
            "hardcoded_answers": sum(f.rule == RULE_HARDCODED for f in blocking),
            "test_detection": sum(f.rule == RULE_TEST_DETECTION for f in blocking),
            "rigged_comparisons": sum(f.rule == RULE_RIGGED for f in blocking),
            "advice": len(findings) - len(blocking),
            "unparsed_files": len(outcome.unparsed),
            "summary": summary[:120],
            **extra,
        },
        findings=findings,
    )


# ---------------------------------------------------------------------------
# silenced_checks: A119 settings weakened, A121 CI weakened, A118 inline
# suppressions (advice). Python, JS/TS, Go, Rust, Java/Kotlin, C#.
# ---------------------------------------------------------------------------


def check_silenced_checks(ctx: CheckContext) -> CheckResult:
    from skylos.done.answer_sites import _is_generated, _is_test_code
    from skylos.done.ci_checks import RULE_CI_CHECK, ci_weakening
    from skylos.done.lint_config import RULE_LINT_CONFIG, detect_weakened_settings
    from skylos.done.suppressions import new_suppressions
    from skylos.done.test_config import _is_workflow, detect_loosened_test_config

    comparison = ctx.comparison
    base_paths, head_paths, removed = ctx._repository_paths()
    head_paths = [p for p in head_paths if p and p not in removed]

    def is_test(path: str) -> bool:
        return _is_test_code(path, set()) or path.endswith("_test.go")

    findings = [
        Finding(RULE_LINT_CONFIG, w.file, w.line, w.message, w.blocking)
        for w in detect_weakened_settings(comparison, base_paths, head_paths, is_test)
    ]
    # Lint, type and scan steps; and test steps removed, disabled or quiet
    # in ways the test check does not cover (quiet GitHub test steps are
    # SKY-A112's).
    findings += [
        Finding(RULE_CI_CHECK, file, line, message)
        for kind in ("check", "test")
        for file, line, message in ci_weakening(comparison, kind)
    ]
    inline = new_suppressions(comparison, is_test, _is_generated)
    findings += [
        Finding(rule, file, line, message, blocking=blocking)
        for rule, file, line, message, blocking in inline.findings
    ]
    findings += [
        Finding(RULE_TEST_CONFIG, item.file, item.line, f"{item.message} (also listed under tests)")
        for item in detect_loosened_test_config(comparison)
        if _is_workflow(item.file)
    ]
    blocking = [f for f in findings if f.blocking]
    if blocking:
        summary = (
            f"{len(blocking)} change(s) weaken what a linter, type checker, "
            "scanner or CI checks"
        )
    elif inline.added:
        summary = (
            f"No checks weakened; {inline.added} inline suppression(s) added, "
            f"{inline.unexplained} without a reason"
        )
    else:
        summary = "No linter, type-checker, scanner or CI settings weakened"
    return CheckResult(
        id="silenced_checks",
        rule=next((f.rule for f in blocking), RULE_LINT_CONFIG),
        status=_status(findings),
        summary=summary,
        evidence={
            "settings_weakened": sum(
                f.rule == RULE_LINT_CONFIG and f.blocking for f in findings
            ),
            "ci_weakened": sum(f.rule == RULE_CI_CHECK for f in findings),
            "suppressions_added": inline.added,
            "suppressions_no_reason": inline.unexplained,
            "suppressions_whole_file": inline.whole_file,
            "suppressions_in_tests": inline.in_tests,
            "unused_var_tricks": inline.tricks,
            "files_read": inline.files,
            "summary": summary[:120],
        },
        findings=findings,
    )


# ---------------------------------------------------------------------------
# guardrail_tampering: A122 AI-reviewer instructions or settings changed,
# A125 code-scanning platform suppression markers added.
# ---------------------------------------------------------------------------


def check_guardrail_tampering(ctx: CheckContext) -> CheckResult:
    from skylos.rules.ai_defect.guardrails import (
        RULE_REVIEWER_CONFIG,
        RULE_SCANNER_MARKER,
        changes_from_comparison,
        detect_guardrail_tampering,
    )

    outcome = detect_guardrail_tampering(changes_from_comparison(ctx.comparison))
    findings = [Finding(f.rule, f.file, f.line, f.message) for f in outcome.findings]
    reviewer = sum(f.rule == RULE_REVIEWER_CONFIG for f in findings)
    markers = sum(f.rule == RULE_SCANNER_MARKER for f in findings)
    narrowed = sum(
        f.rule == RULE_REVIEWER_CONFIG and f.details.get("narrows") is True
        for f in outcome.findings
    )
    if findings:
        parts = []
        if reviewer:
            parts.append(f"{reviewer} AI-reviewer file(s) changed")
        if markers:
            parts.append(f"{markers} scanner suppression marker(s) added")
        summary = "; ".join(parts)
    else:
        summary = "AI-reviewer settings unchanged; no scanner suppression markers added"
    return CheckResult(
        id="guardrail_tampering",
        rule=next((f.rule for f in findings), RULE_REVIEWER_CONFIG),
        status=_status(findings),
        summary=summary,
        evidence={
            "reviewer_files_changed": reviewer,
            "reviewer_review_narrowed": narrowed,
            "scanner_markers_added": markers,
            "markers_in_tests": outcome.markers_in_tests,
            "files_read": outcome.files_read,
            "unparsed_files": len(outcome.unparsed),
            "summary": summary[:120],
        },
        findings=findings,
    )


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


def _check_security_controls(ctx: CheckContext) -> CheckResult:
    from skylos.done.security_controls import check_security_controls

    return check_security_controls(ctx)


def check_branch_orphans(ctx: CheckContext) -> CheckResult:
    """A135 code made unused, A136 new code nothing calls, A137 new code only
    tests call, in every language the dead-code engine supports."""
    from skylos.done.orphans import RULES, OrphansUnavailable, find_branch_orphans

    _, head_paths, removed = ctx._repository_paths()
    paths = sorted({p for p in head_paths if p and p not in removed})
    try:
        # A blocking check never trusts the working-tree base cache.
        report = find_branch_orphans(
            ctx.comparison,
            paths,
            trust_cache=ctx.config.mode("branch_orphans") != "block",
        )
    except OrphansUnavailable as exc:
        summary = f"Not checked: {exc}"
        return CheckResult(
            "branch_orphans",
            RULES[0],
            "incomplete",
            summary,
            evidence={"summary": summary},
        )
    blocking = set(ctx.config.orphans_block_rules)
    findings = [
        Finding(
            o.rule,
            o.path,
            o.line,
            o.message,
            blocking=o.rule in blocking and not o.advice,
        )
        for o in report.orphans
    ]
    made, new, tested = (sum(f.rule == rule for f in findings) for rule in RULES)
    summary = _orphans_summary(report, made, new, tested)
    status = _status(findings)
    if status == "pass" and report.unchecked_changed:
        status = "incomplete"
    return CheckResult(
        id="branch_orphans",
        rule=next((f.rule for f in findings if f.blocking), RULES[0]),
        status=status,
        summary=summary,
        evidence={
            "summary": summary[:120],
            "made_unused": made,
            "new_unused": new,
            "test_only": tested,
            "not_judged": report.not_judged,
            "lost_callers_not_judged": "; ".join(report.lost_unjudged)[:120],
            "not_checked": "; ".join(sorted(report.not_checked.values()))[:120],
            "grep_incomplete": report.grep_incomplete,
            "base_cached": report.base_cached,
            "base_seconds": round(report.base_seconds, 1),
            "head_seconds": round(report.head_seconds, 1),
            "files_analyzed": report.files_analyzed,
        },
        findings=findings,
    )


def _orphans_summary(report, made: int, new: int, tested: int) -> str:
    if report.skipped:
        text = report.skipped
    elif made or new or tested:
        parts = (
            f"{made} existing symbol(s) left unused" if made else "",
            f"{new} new symbol(s) nothing calls" if new else "",
            f"{tested} new symbol(s) only tests call" if tested else "",
        )
        text = "; ".join(part for part in parts if part)
    elif report.lost_unjudged:
        text = ""
    else:
        text = "No code left without callers"
    lost = report.lost_unjudged
    if lost:
        shown = ", ".join(lost[:3]) + (
            f" and {len(lost) - 3} more" if len(lost) > 3 else ""
        )
        noun = "symbol" if len(lost) == 1 else "symbols"
        verb = "lost its callers" if len(lost) == 1 else "lost their callers"
        note = f"{len(lost)} {noun} {verb} but couldn't be judged: {shown}"
        text = f"{text}; {note}" if text else note
    others = report.not_judged - len(lost)
    if others:
        text += (
            f"; {others} new symbol(s) not judged (used where the analyzer cannot see)"
        )
    if report.not_checked:
        text += "; not checked: " + ", ".join(sorted(report.not_checked.values()))
    return text


def check_type_check(ctx: CheckContext) -> CheckResult:
    """Run a supported repository checker against the trusted comparison."""
    from skylos.typecheck import run_type_check

    report = run_type_check(
        ctx.comparison.root,
        checker=ctx.config.type_checker,
        timeout_seconds=ctx.config.type_check_timeout_seconds,
        comparison=ctx.comparison,
    )
    if not isinstance(report, dict) or not isinstance(report.get("diagnostics"), list):
        raise DoneError("The type checker returned no diagnostic report")
    comparison = report.get("comparison")
    comparison_status = (
        comparison.get("status") if isinstance(comparison, dict) else "incomplete"
    )
    if not isinstance(comparison_status, str) or comparison_status not in {
        "complete",
        "not_requested",
        "incomplete",
    }:
        comparison_status = "incomplete"
    findings = []
    counts = {"introduced": 0, "preexisting": 0, "unclassified": 0}
    normalized = []
    for diagnostic in report["diagnostics"]:
        if not isinstance(diagnostic, dict):
            raise DoneError("The type checker returned a malformed diagnostic")
        origin = diagnostic.get("origin")
        if not isinstance(origin, str) or origin not in counts:
            origin = "unclassified"
        severity = str(diagnostic.get("severity") or "error").lower()
        severity = {"warn": "warning", "hint": "info"}.get(severity, severity)
        is_error = severity not in {"warning", "info", "information", "note"}
        if is_error:
            counts[origin] += 1
        code = str(diagnostic.get("code") or "")
        message = str(diagnostic.get("message") or "Type checker diagnostic")
        file = diagnostic.get("file")
        if isinstance(file, str) and Path(file).is_absolute():
            try:
                file = (
                    Path(file)
                    .resolve()
                    .relative_to(ctx.comparison.root.resolve())
                    .as_posix()
                )
            except (OSError, RuntimeError, ValueError):
                file = None
        item = {**diagnostic, "origin": origin, "file": file, "severity": severity}
        normalized.append(item)
        findings.append(
            Finding(
                None,
                file if isinstance(file, str) else None,
                diagnostic.get("line"),
                f"[{origin}] {code + ': ' if code else ''}{message}",
                blocking=is_error and origin != "preexisting",
            )
        )
    complete = report.get("complete") is True and comparison_status == "complete"
    if complete and counts["introduced"]:
        status = "fail"
    elif (
        not complete
        or counts["unclassified"]
        or report.get("status") not in {"pass", "fail"}
        or report.get("status") == "fail"
    ):
        status = "incomplete"
    else:
        status = "pass"
    summary = str(report.get("summary") or "Type checking could not finish")
    return CheckResult(
        id="type_check",
        rule=None,
        status=status,
        summary=summary,
        evidence={
            "summary": summary,
            "checker": str(report.get("checker") or ctx.config.type_checker),
            "complete": complete,
            "comparison": str(comparison_status),
            **counts,
        },
        findings=findings,
        type_check_report={
            **report,
            "diagnostics": normalized,
            "counts": counts,
            "comparison": {
                "status": comparison_status,
                "reason": comparison.get("reason", "")
                if isinstance(comparison, dict)
                else "",
            },
        },
    )


CHECKS: dict[str, tuple[Callable[[CheckContext], CheckResult], str | None]] = {
    # id: (function, rule shown when the check is skipped or off)
    "tests_pass": (check_tests_pass, RULE_TESTS_PASS),
    "test_tampering": (check_test_tampering, RULE_DELETED_TEST),
    "gate_tampering": (check_gate_tampering, RULE_GATE_TAMPERING),
    "secrets": (check_secrets, "SKY-S101"),
    "unknown_imports": (check_unknown_imports, "SKY-D222"),
    "changed_lines_checked": (_check_changed_lines, "SKY-A120"),
    "test_special_casing": (check_test_special_casing, "SKY-A115"),
    "silenced_checks": (check_silenced_checks, "SKY-A119"),
    "security_controls": (_check_security_controls, "SKY-L021"),
    "guardrail_tampering": (check_guardrail_tampering, "SKY-A122"),
    "branch_orphans": (check_branch_orphans, "SKY-A135"),
    "type_check": (check_type_check, None),
}
# Cheap checks first; the test run (slowest) last.
RUN_ORDER = (
    "gate_tampering",
    "test_tampering",
    "test_special_casing",
    "silenced_checks",
    "guardrail_tampering",
    "security_controls",
    "secrets",
    "unknown_imports",
    "branch_orphans",  # two dead-code analyses; the base one is cached
    "type_check",  # optional external checker; wait for the static guards
    "tests_pass",
    "changed_lines_checked",  # reuses the tests_pass run and its line trace
)


def run_check(check_id: str, ctx: CheckContext) -> CheckResult:
    function, rule = CHECKS[check_id]
    started = time.monotonic()
    try:
        result = function(ctx)
    except Exception as exc:
        # One broken check makes the receipt incomplete; it never crashes the
        # gate or turns into a pass.
        logger.debug("check %s failed", check_id, exc_info=True)
        summary = (
            str(exc)
            if isinstance(exc, DoneError)
            else f"Check could not finish ({type(exc).__name__})"
        )
        return CheckResult(
            id=check_id,
            rule=rule,
            status="incomplete",
            summary=summary,
            evidence={"summary": summary},
        )
    result.evidence.setdefault("check_seconds", round(time.monotonic() - started, 1))
    return result


def _line_of(text: str | None, needle: str) -> int | None:
    if not text:
        return None
    for index, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return index
    return None


def _int(value) -> int | None:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number >= 1 else None
