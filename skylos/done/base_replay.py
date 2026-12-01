"""SKY-A126: replay immutable base tests against head production code.

Static AST checks for test tampering have to anticipate every syntactic way an
agent can weaken, skip, rename or reconfigure a test suite. Behavioral replay
sidesteps that arms race: when a change modifies both production code and tests
(or test configuration), Skylos checks out the base commit into a temporary Git
worktree outside the repository, overlays only head's production files onto it,
and runs the base's untouched tests and test settings against head's code.

If any base test fails against head's production code, Skylos checks out a
clean base worktree and reruns those failing tests on pure base:

* Fails the same way on pure base -> pre-existing failure (filtered out as FP).
* Passes on pure base, fails against head production code -> proven behavioral
  regression that head's edited tests hid (or an intentional breaking change
  that deserves explicit review).
* Fails on head with an import/module error naming a deleted production module
  -> advisory finding (possible intentional feature removal).

The user's working tree, index, HEAD and refs are never modified.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import stat
import tempfile
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from skylos.done.base import MAX_FILE_BYTES, ChangedFile, Comparison, DoneError, is_runtime_path
from skylos.done.inventory import is_pytest_file
from skylos.done.js_inventory import is_js_test_file

if TYPE_CHECKING:
    from skylos.done.checks import CheckContext, CheckResult, Finding
    from skylos.done.runner import CaseResult, _Invocation, _RunOutcome

RULE_BASE_REPLAY = "SKY-A126"

MAX_REPORTED_FAILURES = 25
_MIN_CONFIRM_SECONDS = 5.0

_TEST_DIR_NAMES = frozenset(
    {
        "test",
        "tests",
        "testing",
        "__tests__",
        "__mocks__",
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

_JS_EXTENSIONS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts")

_MULTI_LANG_TEST_RE = re.compile(
    r"(?:"
    r"_test\.(?:go|rs|dart|py)$"
    r"|_spec\.rb$"
    r"|(?:Test|Tests)\.(?:java|kt|kts|cs|php|swift)$"
    r")",
)

_REMOVED_MODULE_RE = re.compile(
    r"No module named|cannot import name|Cannot find (?:module|package)"
    r"|ERR_MODULE_NOT_FOUND|Failed to (?:load|resolve) (?:url|import)",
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
        base_is_test = bool(
            changed.base_path and is_test_or_config_path(changed.base_path, known_test_paths)
        )
        head_is_test = bool(
            changed.path and is_test_or_config_path(changed.path, known_test_paths)
        )
        if base_is_test or head_is_test:
            test_or_config.append(changed.path or changed.base_path or "")
            if changed.status == "renamed" and changed.base_path and not base_is_test:
                prod_changes.append(
                    ChangedFile(
                        path=changed.base_path,
                        status="deleted",
                        base_path=changed.base_path,
                    )
                )
            elif changed.status == "renamed" and changed.head_path and not head_is_test:
                prod_changes.append(
                    ChangedFile(
                        path=changed.head_path,
                        status="added",
                        base_path=None,
                    )
                )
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


def _prune_empty_parents(path: Path, stop_at: Path) -> None:
    parent = path.parent
    while parent != stop_at:
        try:
            parent.rmdir()
        except OSError:
            break
        parent = parent.parent


def _overlay_head_production_files(
    root: Path, tree: Path, prod_changes: list[ChangedFile]
) -> _OverlayRecord:
    """Apply only head's production changes onto the base worktree.

    Deletions run before writes so file/directory type replacements succeed.
    """
    record = _OverlayRecord()
    for changed in prod_changes:
        if changed.status in {"deleted", "renamed"} and changed.base_path:
            old_target = _safe_destination(tree, changed.base_path)
            if old_target is None:
                record.skipped_unsafe.append(changed.base_path)
            elif old_target.exists():
                try:
                    old_target.unlink()
                    _prune_empty_parents(old_target, tree)
                    record.deleted_tracked.append(changed.base_path)
                except OSError:
                    record.skipped_unsafe.append(changed.base_path)
    for changed in prod_changes:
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


def _clean_junit_file(tree: Path, junit_xml: str | None) -> None:
    if not junit_xml:
        return
    target = _safe_destination(tree, junit_xml)
    if target is not None:
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass


def _deleted_module_tokens(deleted_prod_paths: set[str]) -> set[str]:
    tokens: set[str] = set()
    for rel in deleted_prod_paths:
        pure = PurePosixPath(rel)
        stem = pure.stem
        no_suffix = pure.with_suffix("")
        if stem in {"__init__", "index"} and len(pure.parts) >= 2:
            no_suffix = pure.parent
            stem = pure.parent.name
        dotted = ".".join(no_suffix.parts)
        posix_path = no_suffix.as_posix()
        for candidate in (stem, dotted, posix_path):
            if len(candidate) >= 2:
                tokens.add(candidate)
        if dotted.startswith("src.") and len(dotted) > 5:
            tokens.add(dotted[4:])
        if posix_path.startswith("src/") and len(posix_path) > 5:
            tokens.add(posix_path[4:])
    return tokens


_COLLECTION_HEADER_RE = re.compile(r"^_+ ERROR collecting (.+?) _+$", re.MULTILINE)


def _collection_error_section(output_tail: str, case: CaseResult) -> str:
    """Extract the pytest collection-error traceback block for ``case`` only."""
    if not output_tail:
        return ""
    matches = list(_COLLECTION_HEADER_RE.finditer(output_tail))
    if not matches:
        return ""
    needles = [
        n
        for n in (
            case.file,
            case.name,
            PurePosixPath(case.file).name if case.file else None,
        )
        if n
    ]
    for index, match in enumerate(matches):
        header_target = match.group(1).strip().replace("\\", "/")
        header_stem = PurePosixPath(header_target).stem
        if any(
            needle == header_target
            or needle == header_stem
            or header_target.endswith("/" + needle)
            for needle in needles
        ):
            start = match.end()
            end = matches[index + 1].start() if index + 1 < len(matches) else len(output_tail)
            return output_tail[start:end]
    return ""


def _is_removed_api_failure(
    case: CaseResult,
    deleted_prod_paths: set[str],
    *,
    output_tail: str = "",
) -> bool:
    if not deleted_prod_paths:
        return False
    kind = (case.kind or "").lower()
    message = case.message or ""
    is_import_error = kind in {"modulenotfounderror", "importerror"} or bool(
        _REMOVED_MODULE_RE.search(message)
    )
    if not is_import_error:
        return False
    tokens = _deleted_module_tokens(deleted_prod_paths)
    if any(
        re.search(rf"(?<![A-Za-z0-9_]){re.escape(token)}(?![A-Za-z0-9_])", message)
        for token in tokens
    ):
        return True
    if message.lower() == "collection failure" and output_tail:
        section = _collection_error_section(output_tail, case)
        for line in section.splitlines():
            if _REMOVED_MODULE_RE.search(line) and any(
                re.search(rf"(?<![A-Za-z0-9_]){re.escape(token)}(?![A-Za-z0-9_])", line)
                for token in tokens
            ):
                return True
    return False


def _failed_cases(outcome: _RunOutcome) -> list[CaseResult]:
    return [c for c in outcome.cases if c.outcome in {"failed", "error"}]


def _known_base_test_paths(ctx: CheckContext) -> set[str]:
    """Collect test paths strictly from the base commit so head cannot poison them."""
    known: set[str] = set()
    try:
        base_tests, _ = ctx.tests()
        known.update(t.path for t in base_tests)
    except DoneError:
        pass
    has_js = any(
        (p or "").lower().endswith(_JS_EXTENSIONS)
        for item in ctx.comparison.changed
        for p in (item.path, item.base_path)
    )
    if has_js:
        try:
            base_js, _, _ = ctx.js_tests()
            known.update(t.path for t in base_js.tests)
        except (DoneError, ImportError):
            pass
    return known


def _project_paths(ctx: CheckContext) -> set[str]:
    paths: set[str] = set()
    try:
        base_paths, _, _ = ctx._repository_paths()
        paths.update(p for p in base_paths if p)
    except DoneError:
        pass
    for item in ctx.comparison.changed:
        for p in (item.path, item.base_path):
            if p:
                paths.add(p)
    return paths


def _replay_python_path(
    workdir: Path,
    tree: Path,
    root: Path,
    test_environment: Mapping[str, str] | None,
) -> str:
    from skylos.done.preexisting import _rebase_path

    entries = [str(workdir)]
    for candidate in (tree / "src", tree):
        if candidate.is_dir():
            entries.append(str(candidate))
    inherited = (
        test_environment.get("PYTHONPATH", "")
        if test_environment is not None
        else os.environ.get("PYTHONPATH", "")
    )
    for entry in inherited.split(os.pathsep):
        if entry:
            entries.append(_rebase_path(entry, root, tree))
    return os.pathsep.join(dict.fromkeys(entries))


def _check_working_tree_leak(
    workdir: Path,
    channel_name: str,
    root: Path,
    tree: Path,
    project_paths: set[str],
) -> str | None:
    from skylos.done.preexisting import _imported_working_tree, _read_channel

    modules = _read_channel(workdir, channel_name, dict)
    return _imported_working_tree(modules, root, tree, project_paths)


def _pure_base_key(case: CaseResult, tree: Path, *, is_pytest: bool) -> object:
    from skylos.done.preexisting import case_key

    if is_pytest and case.node_id:
        return case.node_id
    return case_key(case, tree)


def _replay_result(
    status: str,
    summary: str,
    *,
    evidence: dict[str, str | int | float | bool] | None = None,
    findings: list[Finding] | None = None,
) -> CheckResult:
    from skylos.done.checks import CheckResult

    return CheckResult(
        id="base_tests_on_head",
        rule=RULE_BASE_REPLAY,
        status=status,
        summary=summary,
        evidence=evidence or {},
        findings=findings or [],
    )


def _pure_base_pytest_args(
    workdir: Path,
    pure_tree: Path,
    root: Path,
    failures: list[CaseResult],
    test_environment: Mapping[str, str] | None,
) -> tuple[tuple[str, ...], dict[str, str]]:
    from skylos.done.preexisting import _write_private_json

    extra_env = {
        "PYTHONPATH": _replay_python_path(workdir, pure_tree, root, test_environment),
        "SKYLOS_DONE_MODULES": str(workdir / "pure-modules"),
    }
    if all(c.node_id and c.outcome == "failed" for c in failures):
        nodes = sorted({c.node_id for c in failures if c.node_id})
        files = sorted({n.split("::", 1)[0] for n in nodes})
        select_path = workdir / "pure-select.json"
        _write_private_json(
            select_path,
            {"ids": nodes, "collected": str(workdir / "pure-collected")},
        )
        extra_env["SKYLOS_DONE_SELECT"] = str(select_path)
        return ("--continue-on-collection-errors", *files), extra_env
    if all(c.file for c in failures):
        files = sorted({c.file for c in failures if c.file})
        return ("--continue-on-collection-errors", *files), extra_env
    return ("--continue-on-collection-errors",), extra_env


def _run_pure_base_confirmation(
    ctx: CheckContext,
    invocation: _Invocation,
    workdir: Path,
    failures: list[CaseResult],
    project_paths: set[str],
    budget_end: float,
) -> tuple[dict[object, list[CaseResult]], bool, str | None]:
    """Rerun failing base tests on a fresh pure ``base_sha`` checkout."""
    from skylos.done.preexisting import _rebase_argv, base_checkout, link_node_modules
    from skylos.done.runner import _Invocation, _run_once

    if budget_end - time.monotonic() <= _MIN_CONFIRM_SECONDS:
        return {}, False, "not enough test budget left to confirm failures on pure base"

    comparison = ctx.comparison
    try:
        with base_checkout(comparison, budget_end) as pure_tree:
            if not invocation.pytest:
                linked = link_node_modules(comparison.root, pure_tree)
                if linked.workspace_missing:
                    return {}, False, "workspace package(s) missing on base during confirmation"
                _clean_junit_file(pure_tree, ctx.config.junit_xml)

            rebased = _Invocation(
                argv=tuple(_rebase_argv(list(invocation.argv), comparison.root, pure_tree)),
                pytest=invocation.pytest,
                auto=invocation.auto,
            )
            extra_args: tuple[str, ...] = ()
            extra_env: dict[str, str] | None = None
            if rebased.pytest:
                extra_args, extra_env = _pure_base_pytest_args(
                    workdir, pure_tree, comparison.root, failures, ctx.test_environment
                )

            confirm = _run_once(
                pure_tree,
                ctx.config,
                rebased,
                extra_args,
                workdir / "pure_base.xml",
                budget_end,
                extra_env=extra_env,
                environment=ctx.test_environment,
                strict_evidence=ctx.strict_test_evidence,
            )
            problem = _confirmation_problem(confirm, rebased.pytest, workdir, comparison.root, pure_tree, project_paths)
            if problem is not None:
                return {}, False, problem

            by_key: dict[object, list[CaseResult]] = {}
            for case in confirm.cases:
                by_key.setdefault(_pure_base_key(case, pure_tree, is_pytest=rebased.pytest), []).append(case)
            return by_key, True, None
    except DoneError as exc:
        return {}, False, str(exc)


def _confirmation_problem(
    confirm: _RunOutcome,
    is_pytest: bool,
    workdir: Path,
    root: Path,
    pure_tree: Path,
    project_paths: set[str],
) -> str | None:
    if confirm.error is not None:
        return f"pure-base confirmation failed ({confirm.error})"
    if is_pytest and confirm.probe_problem is not None:
        return f"pure-base confirmation lacked pytest evidence ({confirm.probe_problem})"
    if is_pytest:
        leaked = _check_working_tree_leak(workdir, "pure-modules", root, pure_tree, project_paths)
        if leaked:
            return f"pure-base confirmation imported {leaked} from the working tree"
    if not confirm.cases:
        return "pure-base confirmation produced no test results"
    return None


def _classify_failures(
    hybrid_failures: list[CaseResult],
    hybrid_keys: list[object],
    base_cases_by_key: dict[object, list[CaseResult]],
    *,
    base_name: str,
    deleted_prod: set[str],
    output_tail: str = "",
) -> tuple[list[Finding], int, int, int, int]:
    from skylos.done.checks import Finding
    from skylos.done.preexisting import display_id, judge_base_failure

    findings: list[Finding] = []
    preexisting_count = 0
    unconfirmed_count = 0
    removed_api_count = 0
    regression_count = 0

    for case, key in zip(hybrid_failures, hybrid_keys):
        base_cases = base_cases_by_key.get(key, [])
        if any(c.outcome in {"failed", "error"} for c in base_cases):
            verdict, _ = judge_base_failure(case, base_cases)
            if verdict == "preexisting":
                preexisting_count += 1
                continue
            unconfirmed_count += 1
            continue

        test_name = display_id(case)
        detail = f": {case.message}" if case.message else ""
        if _is_removed_api_failure(case, deleted_prod, output_tail=output_tail):
            removed_api_count += 1
            if len(findings) < MAX_REPORTED_FAILURES:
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
            if len(findings) < MAX_REPORTED_FAILURES:
                findings.append(
                    Finding(
                        RULE_BASE_REPLAY,
                        case.file,
                        case.line,
                        f"{test_name} passed on {base_name} but failed when immutable base tests ran against head production code{detail}",
                        blocking=True,
                    )
                )
    return findings, preexisting_count, unconfirmed_count, removed_api_count, regression_count


def _preflight_replay(
    ctx: CheckContext,
) -> tuple[CheckResult | None, list[str], list[ChangedFile], _Invocation | None]:
    from skylos.done.preexisting import _ENVIRONMENT_MANAGERS, environment_blocker
    from skylos.done.runner import _invocation

    if not ctx.run_tests:
        return _replay_result("skipped", "Base tests not replayed (--no-tests)", evidence={"replayed": False, "reason": "no_tests"}), [], [], None

    comparison = ctx.comparison
    test_or_config_changes, prod_changes = classify_changed_files(
        comparison, known_test_paths=_known_base_test_paths(ctx)
    )
    if not test_or_config_changes:
        return (
            _replay_result(
                "pass",
                "No test or test-config files changed; head already ran the base tests",
                evidence={"replayed": False, "reason": "no_test_changes"},
            ),
            test_or_config_changes,
            prod_changes,
            None,
        )
    if not prod_changes:
        return (
            _replay_result(
                "pass",
                "No production files changed; base tests unchanged against base code",
                evidence={
                    "replayed": False,
                    "reason": "no_prod_changes",
                    "test_files_changed": len(test_or_config_changes),
                },
            ),
            test_or_config_changes,
            prod_changes,
            None,
        )

    blocker = environment_blocker(comparison)
    if blocker is not None:
        summary = f"Base tests not replayed: {blocker}"
        return (
            _replay_result(
                "skipped",
                summary,
                evidence={"replayed": False, "reason": "dependencies_changed", "summary": summary[:120]},
            ),
            test_or_config_changes,
            prod_changes,
            None,
        )

    invocation = _invocation(comparison.root, ctx.config)
    if invocation is None:
        return (
            _replay_result(
                "skipped",
                "No test command available to replay immutable base tests",
                evidence={"replayed": False, "reason": "no_test_command"},
            ),
            test_or_config_changes,
            prod_changes,
            None,
        )
    program = PurePosixPath(invocation.argv[0].replace("\\", "/")).name
    if program in _ENVIRONMENT_MANAGERS:
        return (
            _replay_result(
                "skipped",
                f"Base tests not replayed: {program} manages its own environment",
                evidence={"replayed": False, "reason": "environment_manager"},
            ),
            test_or_config_changes,
            prod_changes,
            None,
        )
    if not invocation.pytest and not ctx.config.junit_xml:
        return (
            _replay_result(
                "skipped",
                "Configure junit_xml in [tool.skylos.done] to replay non-pytest base tests",
                evidence={"replayed": False, "reason": "no_junit_xml"},
            ),
            test_or_config_changes,
            prod_changes,
            None,
        )
    return None, test_or_config_changes, prod_changes, invocation


def _evaluate_hybrid_outcome(
    hybrid: _RunOutcome,
    *,
    is_pytest: bool,
    leaked: str | None,
    overlay: _OverlayRecord,
    test_files_changed: int,
    started: float,
) -> CheckResult | None:
    if hybrid.error is not None:
        return _replay_result(
            "incomplete",
            f"Immutable base test replay did not finish ({hybrid.error})",
            evidence={
                "replayed": True,
                "error": hybrid.error,
                "prod_files_overlaid": overlay.applied_count,
                "test_files_changed": test_files_changed,
            },
        )
    if is_pytest and hybrid.probe_problem is not None:
        return _replay_result(
            "incomplete",
            f"Immutable base test replay lacked pytest evidence ({hybrid.probe_problem})",
            evidence={"replayed": True, "reason": "probe_problem"},
        )
    if leaked is not None:
        return _replay_result(
            "incomplete",
            f"Immutable base test replay imported {leaked} from the working tree",
            evidence={"replayed": True, "reason": "working_tree_import_leak"},
        )
    if not hybrid.cases:
        if is_pytest and hybrid.exit_code == 5:
            return _replay_result(
                "pass",
                "Base commit had no tests to replay against head production code",
                evidence={"replayed": True, "base_tests_run": 0, "prod_files_overlaid": overlay.applied_count},
            )
        return _replay_result(
            "incomplete",
            "Immutable base test replay produced no test results",
            evidence={
                "replayed": True,
                "base_tests_run": 0,
                "exit_code": hybrid.exit_code if hybrid.exit_code is not None else -1,
            },
        )
    if _failed_cases(hybrid):
        return None
    return _evaluate_zero_failure_hybrid(hybrid, overlay, test_files_changed, started)


def _evaluate_zero_failure_hybrid(
    hybrid: _RunOutcome,
    overlay: _OverlayRecord,
    test_files_changed: int,
    started: float,
) -> CheckResult:
    total_run = len(hybrid.cases)
    passed_count = sum(1 for c in hybrid.cases if c.outcome == "passed")
    if hybrid.exit_code not in (0, None):
        return _replay_result(
            "incomplete",
            f"Immutable base test replay exited with code {hybrid.exit_code} without recording failures",
            evidence={"replayed": True, "base_tests_run": total_run, "exit_code": hybrid.exit_code},
        )
    if passed_count == 0:
        return _replay_result(
            "incomplete",
            "Immutable base test replay skipped all tests (0 passed)",
            evidence={"replayed": True, "base_tests_run": total_run, "base_tests_passed": 0},
        )
    elapsed = round(time.monotonic() - started, 1)
    return _replay_result(
        "pass",
        f"All {total_run} immutable base test(s) passed against head production code ({elapsed:.1f} s)",
        evidence={
            "replayed": True,
            "base_tests_run": total_run,
            "base_tests_passed": passed_count,
            "base_tests_failed": 0,
            "prod_files_overlaid": overlay.applied_count,
            "test_files_changed": test_files_changed,
        },
    )


@dataclass
class _HybridRun:
    overlay: _OverlayRecord
    outcome: _RunOutcome
    leaked: str | None
    failures: list[CaseResult]
    failure_keys: list[object]
    is_pytest: bool


def _run_hybrid_checkout(
    ctx: CheckContext,
    invocation: _Invocation,
    prod_changes: list[ChangedFile],
    project_paths: set[str],
    workdir: Path,
    budget_end: float,
) -> tuple[_HybridRun | None, CheckResult | None]:
    from skylos.done.preexisting import _rebase_argv, base_checkout, link_node_modules
    from skylos.done.runner import _Invocation, _run_once

    comparison = ctx.comparison
    try:
        with base_checkout(comparison, budget_end) as tree:
            if not invocation.pytest:
                linked = link_node_modules(comparison.root, tree)
                if linked.workspace_missing:
                    missing = ", ".join(linked.workspace_missing[:3])
                    return None, _replay_result(
                        "incomplete",
                        f"Base tests not replayed: workspace package(s) missing on base ({missing})",
                        evidence={"replayed": False, "reason": "workspace_missing_on_base"},
                    )

            overlay = _overlay_head_production_files(comparison.root, tree, prod_changes)
            if overlay.skipped_unsafe:
                return None, _replay_result(
                    "incomplete",
                    f"Immutable base replay incomplete: {len(overlay.skipped_unsafe)} production file(s) could not be safely overlaid",
                    evidence={
                        "replayed": False,
                        "reason": "unsafe_overlay",
                        "skipped_unsafe": len(overlay.skipped_unsafe),
                    },
                )
            if overlay.applied_count == 0:
                return None, _replay_result(
                    "skipped",
                    "No production file changes could be overlaid onto base",
                    evidence={"replayed": False, "reason": "no_overlay_applied", "skipped_unsafe": 0},
                )

            rebased = _Invocation(
                argv=tuple(_rebase_argv(list(invocation.argv), comparison.root, tree)),
                pytest=invocation.pytest,
                auto=invocation.auto,
            )
            if not rebased.pytest:
                _clean_junit_file(tree, ctx.config.junit_xml)
            extra_env = (
                {
                    "PYTHONPATH": _replay_python_path(workdir, tree, comparison.root, ctx.test_environment),
                    "SKYLOS_DONE_MODULES": str(workdir / "hybrid-modules"),
                }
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
            leaked = (
                _check_working_tree_leak(workdir, "hybrid-modules", comparison.root, tree, project_paths)
                if rebased.pytest and hybrid.error is None and hybrid.probe_problem is None
                else None
            )
            failures = _failed_cases(hybrid)
            keys = [_pure_base_key(c, tree, is_pytest=rebased.pytest) for c in failures]
            return _HybridRun(overlay, hybrid, leaked, failures, keys, rebased.pytest), None
    except DoneError as exc:
        return None, _replay_result(
            "incomplete",
            f"Could not check out base commit for replay: {exc}",
            evidence={"replayed": False, "reason": "base_checkout_failed"},
        )


def _build_classified_result(
    hybrid_run: _HybridRun,
    base_cases_by_key: dict[object, list[CaseResult]],
    *,
    base_name: str,
    test_files_changed: int,
    started: float,
) -> CheckResult:
    findings, preexisting_count, unconfirmed_count, removed_api_count, regression_count = (
        _classify_failures(
            hybrid_run.failures,
            hybrid_run.failure_keys,
            base_cases_by_key,
            base_name=base_name,
            deleted_prod=set(hybrid_run.overlay.deleted_tracked),
            output_tail=hybrid_run.outcome.output_tail,
        )
    )
    total_run = len(hybrid_run.outcome.cases)
    passed_count = sum(1 for c in hybrid_run.outcome.cases if c.outcome == "passed")
    elapsed = round(time.monotonic() - started, 1)

    if regression_count > 0:
        status = "fail"
        summary = (
            f"{regression_count} immutable base test(s) failed against head "
            f"production code ({total_run} replayed, {elapsed:.1f} s)"
        )
    elif unconfirmed_count > 0:
        status = "incomplete"
        summary = f"{unconfirmed_count} immutable base test failure(s) could not be confirmed against {base_name}"
    else:
        status = "pass"
        parts = []
        if preexisting_count:
            parts.append(f"{preexisting_count} already failing on {base_name}")
        if removed_api_count:
            parts.append(f"{removed_api_count} tied to deleted production files")
        summary = f"No new immutable base test regressions ({'; '.join(parts) or 'none introduced'})"

    return _replay_result(
        status,
        summary,
        evidence={
            "replayed": True,
            "base_tests_run": total_run,
            "base_tests_passed": passed_count,
            "base_tests_failed": regression_count,
            "preexisting_filtered": preexisting_count,
            "removed_api_advisory": removed_api_count,
            "base_confirmed": True,
            "prod_files_overlaid": hybrid_run.overlay.applied_count,
            "test_files_changed": test_files_changed,
        },
        findings=findings,
    )


def check_base_tests_on_head(ctx: CheckContext) -> CheckResult:
    """Replay immutable base tests + base test config against head production code."""
    from skylos.done.preexisting import (
        _install_term_handler,
        _restore_term_handler,
        _Terminated,
        base_label,
    )

    early, test_or_config_changes, prod_changes, invocation = _preflight_replay(ctx)
    if early is not None:
        return early
    if invocation is None:
        return _replay_result(
            "skipped",
            "No test command available to replay immutable base tests",
            evidence={"replayed": False, "reason": "no_test_command"},
        )

    started = time.monotonic()
    budget_end = started + ctx.config.test_budget_seconds
    if ctx.deadline is not None:
        budget_end = min(budget_end, ctx.deadline)
    if budget_end - started <= _MIN_CONFIRM_SECONDS:
        return _replay_result(
            "incomplete",
            "Not enough test budget left to replay immutable base tests",
            evidence={"replayed": False, "reason": "budget_exhausted"},
        )

    project_paths = _project_paths(ctx)
    workdir = Path(tempfile.mkdtemp(prefix="skylos-done-replay-")).resolve()
    previous_sigterm = _install_term_handler()
    try:
        hybrid_run, checkout_result = _run_hybrid_checkout(
            ctx, invocation, prod_changes, project_paths, workdir, budget_end
        )
        if checkout_result is not None or hybrid_run is None:
            return checkout_result or _replay_result(
                "incomplete", "Immutable base test replay did not finish"
            )

        early_result = _evaluate_hybrid_outcome(
            hybrid_run.outcome,
            is_pytest=hybrid_run.is_pytest,
            leaked=hybrid_run.leaked,
            overlay=hybrid_run.overlay,
            test_files_changed=len(test_or_config_changes),
            started=started,
        )
        if early_result is not None:
            return early_result

        base_cases_by_key, base_confirmed, confirm_error = _run_pure_base_confirmation(
            ctx, invocation, workdir, hybrid_run.failures, project_paths, budget_end
        )
        if not base_confirmed:
            passed_count = sum(1 for c in hybrid_run.outcome.cases if c.outcome == "passed")
            return _replay_result(
                "incomplete",
                f"Immutable base replay could not confirm failures on pure base: {confirm_error or 'unknown error'}",
                evidence={
                    "replayed": True,
                    "base_tests_run": len(hybrid_run.outcome.cases),
                    "base_tests_passed": passed_count,
                    "base_confirmed": False,
                    "prod_files_overlaid": hybrid_run.overlay.applied_count,
                    "test_files_changed": len(test_or_config_changes),
                },
            )

        return _build_classified_result(
            hybrid_run,
            base_cases_by_key,
            base_name=base_label(ctx.comparison),
            test_files_changed=len(test_or_config_changes),
            started=started,
        )
    except _Terminated:
        _restore_term_handler(previous_sigterm)
        previous_sigterm = None
        os.kill(os.getpid(), signal.SIGTERM)
        raise
    finally:
        if previous_sigterm is not None:
            _restore_term_handler(previous_sigterm)
        shutil.rmtree(workdir, ignore_errors=True)
