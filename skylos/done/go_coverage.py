"""SKY-A120 execution evidence from the same Go run that wrote the JUnit report."""

from __future__ import annotations

import os
from bisect import bisect_left
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from skylos.core.go_modules import go_package_path
from skylos.done.go_syntax import _parse

if TYPE_CHECKING:
    from skylos.done.base import Comparison
    from skylos.done.checks import CheckResult

_Location = tuple[str, int]
_Point = tuple[int, int]
_CASE_NODES = frozenset(
    {"expression_case", "type_case", "communication_case", "default_case"}
)
_NON_CODE = frozenset({"comment", "{", "}", "(", ")", ",", ";", ":", "else"})


@dataclass
class GoCoverage:
    covered: set[_Location] = field(default_factory=set)
    missed: set[_Location] = field(default_factory=set)
    unknown: set[_Location] = field(default_factory=set)
    problem: str = ""
    partial: int = 0


@dataclass(frozen=True)
class ProfileRequest:
    argv: tuple[str, ...]
    path: Path | None
    targets: dict[str, list[_Point]]
    sources: dict[str, str]
    previous: os.stat_result | None = None
    problem: str = ""


def _go_command(
    argv: tuple[str, ...], env: Mapping[str, str]
) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    program = PurePosixPath(argv[0].replace("\\", "/")).name.removesuffix(".exe")
    if program == "go" and argv[1:2] == ("test",):
        return argv[:2], argv[2:]
    if program != "gotestsum":
        return None
    split = argv.index("--") if "--" in argv else len(argv)
    options = argv[:split]
    flags = {arg.partition("=")[0] for arg in options}
    if flags.intersection({"--raw-command", "--rerun-fails", "--watch"}):
        return None
    args = argv[split + 1 :]
    # Supplying a go test flag drops gotestsum's default package list.
    if not args and "--packages" not in flags and not env.get("TEST_DIRECTORY"):
        args = ("./...",)
    return (*options, "--"), args


def _flag(args: tuple[str, ...], name: str) -> str | None:
    value = None
    for i, arg in enumerate(args):
        if arg in ("-args", "--args", "--"):
            break
        key, sep, raw = arg.partition("=")
        if key in ("-" + name, "--" + name):
            value = raw if sep else (args[i + 1] if i + 1 < len(args) else "")
    return value


def _children(node):
    for child in reversed(node.children):
        # Only statements after the case label get a coverage block.
        if node.type in _CASE_NODES and child.type == ":":
            break
        yield child


def _body_tokens(tree):
    """Yield byte positions of Go tokens in function bodies in source order."""
    pending = [(tree, False)]
    while pending:
        node, inside = pending.pop()
        if node.type in _NON_CODE:
            continue
        if node.child_count:
            body = inside or node.type == "block"
            pending.extend((child, body) for child in _children(node))
        elif inside:
            yield (node.start_point[0] + 1, node.start_point[1] + 1)


def _changed_points(source: str | None, added: set[int]) -> list[_Point] | None:
    tree = _parse(source) if source is not None else None
    if tree is None or tree.has_error:
        return None
    return [point for point in _body_tokens(tree) if point[0] in added]


def _targets(comparison: Comparison) -> dict[str, list[_Point]]:
    targets = {}
    for change in comparison.changed:
        path = change.head_path
        if not path or not path.endswith(".go") or path.endswith("_test.go"):
            continue
        added = comparison.added_lines(change)
        if not added:
            continue
        points = _changed_points(comparison.head_text(path), added)
        if points is None:
            targets[path] = [(line, 0) for line in sorted(added)]
        elif points:
            targets[path] = points
    return targets


def _source_paths(root: Path, targets: dict[str, list[_Point]]) -> dict[str, str]:
    # Never match by basename or suffix. -coverpkg can include dependencies
    # whose final path components coincide with a changed file.
    packages: dict[PurePosixPath, str | None] = {}
    sources: dict[str, set[str]] = {}
    for path in targets:
        file = PurePosixPath(path)
        if file.parent not in packages:
            packages[file.parent] = go_package_path(root, file.parent)
        sources.setdefault(path, set()).add(path)
        sources.setdefault((root / file).as_posix(), set()).add(path)
        if package := packages[file.parent]:
            sources.setdefault(f"{package}/{file.name}", set()).add(path)
    return {key: next(iter(paths)) for key, paths in sources.items() if len(paths) == 1}


def prepare_profile(
    comparison: Comparison,
    argv: tuple[str, ...],
    workdir: Path,
    environment: Mapping[str, str] | None,
) -> ProfileRequest | None:
    command = _go_command(argv, os.environ if environment is None else environment)
    if command is None:
        return None
    prefix, args = command
    targets = _targets(comparison)
    if not targets:
        return ProfileRequest(argv, None, {}, {})
    root = comparison.root
    sources = _source_paths(root, targets)
    explicit = _flag(args, "coverprofile")
    if _flag(args, "cover") in {"false", "0", "False", "FALSE", "f", "F"}:
        return ProfileRequest(
            argv,
            None,
            targets,
            sources,
            problem="Go coverage disabled by the test command",
        )
    if explicit is None:
        path = workdir / "go.cover"
        return ProfileRequest(
            (*prefix, f"-coverprofile={path}", *args), path, targets, sources
        )
    path = root / (_flag(args, "outputdir") or "") / explicit
    try:
        previous = path.lstat()
    except FileNotFoundError:
        previous = None
    except (OSError, ValueError):
        return ProfileRequest(
            argv, None, targets, sources, problem="Cannot inspect the Go coverprofile"
        )
    return ProfileRequest(argv, path, targets, sources, previous)


def _read_profile(request: ProfileRequest) -> bytes:
    from skylos.done.runner import _MAX_TRACE_BYTES, _read_regular

    path = request.path
    if path is None:
        raise ValueError(request.problem)
    if request.previous is not None:
        old, new = request.previous, path.lstat()
        if os.path.samestat(old, new) and old.st_mtime_ns == new.st_mtime_ns:
            raise ValueError("The Go test run did not refresh the coverprofile")
    raw = _read_regular(path, _MAX_TRACE_BYTES)
    if raw is None:
        raise ValueError("The Go test run wrote no readable coverprofile")
    return raw


def _block_lines(
    request: ProfileRequest, data: bytes
) -> tuple[set[_Location], set[_Location]]:
    from skylos.coverage.parsers import go_coverprofile_blocks

    # A profile can repeat one block for multiple test packages. Merge those
    # counts before deciding whether a line still contains any uncovered block.
    blocks = {}
    for block in go_coverprofile_blocks(data.decode("utf-8-sig").splitlines()):
        raw = block.path.replace("\\", "/").removeprefix("./")
        path = request.sources.get(raw)
        if path and block.statements:
            key = (path, block.start, block.end)
            blocks[key] = blocks.get(key, False) or block.hits > 0

    executed, missed = set(), set()
    for (path, start, end), hit in blocks.items():
        points = request.targets[path]
        for index in range(bisect_left(points, start), bisect_left(points, end)):
            line, column = points[index]
            if not column:
                continue
            destination = executed if hit else missed
            destination.add((path, line))
    return executed, missed


def read_profile(request: ProfileRequest) -> GoCoverage:
    if not request.targets:
        return GoCoverage()
    wanted = {
        (path, line) for path, points in request.targets.items() for line, _ in points
    }
    try:
        executed, missed = _block_lines(request, _read_profile(request))
    except (UnicodeError, OSError):
        return GoCoverage(unknown=wanted, problem="Unreadable Go coverprofile")
    except ValueError as exc:
        return GoCoverage(unknown=wanted, problem=str(exc)[:120])
    return GoCoverage(
        covered=executed - missed,
        missed=missed,
        unknown=wanted - executed - missed,
        partial=len(executed & missed),
    )


def coverage_check(coverage: GoCoverage) -> CheckResult:
    from skylos.done.checks import CheckResult, Finding
    from skylos.done.mutation import RULE_ID, _line_ranges

    by_path: dict[str, list[int]] = {}
    for path, line in sorted(coverage.missed):
        by_path.setdefault(path, []).append(line)
    findings = [
        Finding(
            RULE_ID,
            path,
            lines[0],
            f"Uncovered Go statements on {path}:{_line_ranges(lines)}. Add a test that runs them.",
        )
        for path, lines in by_path.items()
    ]
    covered, missed, unknown = (
        len(coverage.covered),
        len(coverage.missed),
        len(coverage.unknown),
    )
    total = covered + missed + unknown
    summary = "No changed Go statements to check"
    if total:
        summary = (
            coverage.problem
            or f"{covered} of {total} changed Go lines covered (execution only)"
        )
    if unknown:
        summary += f" · {unknown} unmeasured"
    return CheckResult(
        id="changed_lines_checked",
        rule=RULE_ID,
        status="fail" if missed else "incomplete" if unknown else "pass",
        summary=summary,
        evidence={
            "backend": "go-coverprofile",
            "changed_lines": total,
            "not_run_by_tests": missed - coverage.partial,
            "partially_covered": coverage.partial,
            "not_checked": unknown,
            "covered_only": covered,
            "mutants": 0,
            "summary": summary[:120],
        },
        findings=findings,
        unverified=sorted(coverage.missed),
    )
