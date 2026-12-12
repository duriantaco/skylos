"""Re-run benchmark cases after harmless edits and compare the findings.

A case whose result changes when a comment is added or a value gets a name
passes the benchmark by accident. No labels are needed: the unedited case is
the expected answer.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from skylos.benchmarks import dead_code, security
from skylos.benchmarks._analysis_validation import analysis_issues
from skylos.benchmarks.harmless_edits import EDITS

SUITES = {
    "security": Path("benchmarks/security/manifest.json"),
    "dead_code": Path("benchmarks/dead_code/manifest.json"),
}
Findings = Counter


@dataclass(frozen=True)
class Difference:
    suite: str
    case: str
    edit: str
    detail: str

    @property
    def key(self) -> str:
        return f"{self.suite}/{self.case}/{self.edit}"


def _scan(suite: str, folder: Path, case: dict[str, Any]) -> Findings:
    if suite == "security":
        report = security._scan_case(folder, case.get("scan"))
        found = Counter(
            (item["rule_id"], item["file"])
            for group in ("danger", "secrets")
            for item in report.get(group, [])
        )
    else:
        report = dead_code._scan_case(folder, case)
        found = Counter(
            (kind, Path(item["file"]).name, item.get("name"))
            for kind, items in report.items()
            if kind.startswith("unused_") and isinstance(items, list)
            for item in items
            if not str(item.get("name", "")).lower().startswith("unrelated")
        )
    issues = analysis_issues(report, scanner="skylos")
    if issues:
        raise RuntimeError("; ".join(issues))
    return found


def _edit_folder(folder: Path, edit: str) -> bool:
    changed = False
    for path in sorted(folder.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            text = path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            continue
        edited = EDITS[edit](text, path.suffix)
        if edited is not None and edited != text:
            path.write_bytes(edited.encode("utf-8"))
            changed = True
    return changed


def check_case(
    root: str, suite: str, case: dict[str, Any]
) -> list[Difference] | None:
    """None when the case itself cannot be scanned completely."""
    source = (Path(root) / SUITES[suite]).parent / case["path"]
    if not source.is_dir():
        return None
    differences = []
    with tempfile.TemporaryDirectory(prefix="skylos-rewrite-") as scratch:

        def copy(label: str) -> Path:
            target = Path(scratch) / label / source.name
            shutil.copytree(source, target, symlinks=True)
            return target

        try:
            before = _scan(suite, copy("original"), case)
        except RuntimeError:
            return None
        for edit in EDITS:
            folder = copy(edit)
            if not _edit_folder(folder, edit):
                continue
            try:
                after = _scan(suite, folder, case)
            except RuntimeError as error:
                differences.append(
                    Difference(suite, case["id"], edit, f"not scanned: {error}")
                )
                continue
            if after != before:
                lost = sorted(map(str, (before - after).elements()))
                gained = sorted(map(str, (after - before).elements()))
                detail = f"lost {lost}, gained {gained}"
                differences.append(Difference(suite, case["id"], edit, detail))
    return differences


def load_cases(root: Path, suite: str) -> list[dict[str, Any]]:
    return json.loads((root / SUITES[suite]).read_text(encoding="utf-8"))["cases"]


def check_cases(
    root: Path, selected: list[tuple[str, dict[str, Any]]], jobs: int
) -> tuple[list[Difference], list[str]]:
    found: list[Difference] = []
    skipped: list[str] = []
    with ProcessPoolExecutor(max_workers=max(1, jobs)) as pool:
        futures = [
            pool.submit(check_case, str(root), suite, case) for suite, case in selected
        ]
        for (suite, case), future in zip(selected, futures):
            differences = future.result()
            if differences is None:
                skipped.append(f"{suite}/{case['id']}")
            else:
                found.extend(differences)
    return found, skipped
