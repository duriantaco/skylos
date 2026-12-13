"""Check every rule against every way a value can reach it.

A matrix file pairs code shapes with uses. In a security matrix a shape is how
request data arrives, or how the program makes it safe, and a use is one
dangerous call per rule. In a dead-code matrix a use is a kind of definition and
a shape is how the rest of the file mentions it. Each pair is one small program
with one right answer, so a shape that one rule handles and another misses shows
up as a wrong cell.
"""

from __future__ import annotations

import json
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from skylos.benchmarks import dead_code, security
from skylos.benchmarks._analysis_validation import analysis_issues

WRONG_KINDS = ("missed", "false_alarm")


@dataclass
class MatrixResult:
    language: str
    cells: int = 0
    wrong: dict[str, set[str]] = field(
        default_factory=lambda: {kind: set() for kind in WRONG_KINDS}
    )
    known: dict[str, set[str]] = field(
        default_factory=lambda: {kind: set() for kind in WRONG_KINDS}
    )
    issues: list[str] = field(default_factory=list)

    def new(self, kind: str) -> list[str]:
        return sorted(self.wrong[kind] - self.known[kind])

    def fixed(self, kind: str) -> list[str]:
        return sorted(self.known[kind] - self.wrong[kind])

    @property
    def unchanged(self) -> bool:
        return not self.issues and self.wrong == self.known


def load_matrix(path: str | Path) -> dict[str, Any]:
    matrix = json.loads(Path(path).read_text(encoding="utf-8"))
    cells = _cells(matrix)
    paths = {
        Path(matrix["file"].replace("{cell}", f"{use}__{shape}"))
        for use, shape in cells.values()
    }
    if len(paths) != len(cells):
        raise ValueError(f"{path}: each cell needs a distinct program file")
    for kind in WRONG_KINDS:
        unknown = set(matrix["known_wrong"][kind]) - cells.keys()
        if unknown:
            raise ValueError(f"{path}: unknown cells: {sorted(unknown)}")
    reports = {matrix["shapes"][shape]["report"] for _, shape in cells.values()}
    if reports != {True, False}:
        raise ValueError(f"{path}: needs shapes to report and shapes to leave alone")
    return matrix


def _cells(matrix: dict[str, Any]) -> dict[str, tuple[str, str]]:
    return {
        f"{use}/{shape}": (use, shape)
        for use, details in matrix["uses"].items()
        for shape in matrix["shapes"]
        if shape not in details.get("not_for", ())
    }


def _finds_dead_code(matrix: dict[str, Any]) -> bool:
    return matrix.get("finds") == "dead_code"


def cell_source(matrix: dict[str, Any], use: str, shape: str) -> str:
    lines = matrix["shapes"][shape]["code"]
    if _finds_dead_code(matrix):
        return _definition_source(matrix, use, shape, lines)
    call = matrix["use_prefix"] + matrix["uses"][use]["code"]
    if any("@" in line for line in lines):
        body = [line.replace("@", call) for line in lines]
    else:
        body = [*lines, call]
    text = "\n".join(matrix["indent"] + line for line in body)
    return (
        matrix["program"].replace("{cell}", f"{use}__{shape}").replace("{body}", text)
    )


def _definition_source(matrix, use, shape, lines) -> str:
    """Fill in ``<ref>``, the expression for the definition, and its ``<name>``."""
    details = matrix["uses"][use]
    body = "\n".join(matrix["indent"] + line for line in lines)
    values = {
        "{body}": body,
        "{define}": "\n".join(details["define"]),
        "<ref>": details["ref"],
        "<name>": details["name"],
        "{cell}": f"{use}__{shape}",
    }
    program = matrix["program"]
    for placeholder, value in values.items():
        program = program.replace(placeholder, value)
    return program


def write_programs(matrix: dict[str, Any], folder: Path) -> dict[str, str]:
    """Write one program per cell and return ``{relative path: cell}``."""
    for name, content in matrix["extra_files"].items():
        target = folder / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    paths = {}
    cells = _cells(matrix)
    for cell, (use, shape) in cells.items():
        relative = matrix["file"].replace("{cell}", f"{use}__{shape}")
        target = folder / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(cell_source(matrix, use, shape), encoding="utf-8")
        paths[relative] = cell
    if "index" in matrix:
        line = matrix["index"]["line"]
        loads = [line.replace("{cell}", cell.replace("/", "__")) for cell in cells]
        (folder / matrix["index"]["file"]).write_text(
            "\n".join(loads) + "\n", encoding="utf-8"
        )
    return paths


def run_matrix(path: str | Path) -> MatrixResult:
    matrix = load_matrix(path)
    cells = _cells(matrix)
    result = MatrixResult(matrix["language"], cells=len(cells))
    for kind in WRONG_KINDS:
        result.known[kind] = set(matrix["known_wrong"][kind])
    with tempfile.TemporaryDirectory(prefix="skylos-shapes-") as scratch:
        folder = Path(scratch) / "app"
        folder.mkdir()
        paths = write_programs(matrix, folder)
        if _finds_dead_code(matrix):
            report = dead_code._scan_case(folder, {})
        else:
            report = security._scan_case(folder)
    result.issues = analysis_issues(report, scanner="skylos")
    if _finds_dead_code(matrix):
        reported = _unused_targets(report, matrix, paths, folder)
    else:
        reported = _dangerous_cells(report, matrix, cells, paths)
    for cell, (_use, shape) in cells.items():
        found = cell in reported
        expected = matrix["shapes"][shape]["report"]
        if expected and not found:
            result.wrong["missed"].add(cell)
        elif found and not expected:
            result.wrong["false_alarm"].add(cell)
    return result


def _dangerous_cells(report, matrix, cells, paths) -> set[str]:
    found = set()
    for finding in report.get("danger", []):
        cell = paths.get(finding["file"])
        # A non-blocking review item says the input was not shown to be unsafe.
        unproven = (finding.get("review_item") or {}).get("blocking") is False
        if cell is None or unproven:
            continue
        if finding["rule_id"] in matrix["uses"][cells[cell][0]]["rules"]:
            found.add(cell)
    return found


def _unused_targets(report, matrix, paths, folder) -> set[str]:
    """Cells whose definition is reported under the name the matrix gives it."""
    root = folder.resolve()
    reported = {
        (Path(item["file"]).resolve(), _simple_name(str(item.get("name", ""))))
        for group, items in report.items()
        if group.startswith("unused_") and isinstance(items, list)
        for item in items
    }
    found = set()
    for relative, cell in paths.items():
        use, shape = cell.split("/")
        details = matrix["uses"][use]
        name = details.get("reported_as", details["name"])
        name = name.replace("{cell}", f"{use}__{shape}")
        if (root / relative, name) in reported:
            found.add(cell)
    return found


def _simple_name(name: str) -> str:
    return re.split(r"[.:#\\]+", name)[-1]


def save_known_wrong(path: str | Path, result: MatrixResult) -> None:
    matrix = load_matrix(path)
    for kind in WRONG_KINDS:
        matrix["known_wrong"][kind] = sorted(result.wrong[kind])
    Path(path).write_text(json.dumps(matrix, indent=2) + "\n", encoding="utf-8")


def format_result(result: MatrixResult) -> str:
    wrong = {kind: len(result.wrong[kind]) for kind in WRONG_KINDS}
    lines = [
        f"{result.language}: {result.cells} cells, {wrong['missed']} missed, "
        f"{wrong['false_alarm']} false alarms"
    ]
    lines += [f"  scan problem: {issue}" for issue in result.issues]
    for kind in WRONG_KINDS:
        label = kind.replace("_", " ")
        lines += [f"  new {label}: {cell}" for cell in result.new(kind)]
        lines += [f"  no longer {label}: {cell}" for cell in result.fixed(kind)]
    return "\n".join(lines)
