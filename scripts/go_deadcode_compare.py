#!/usr/bin/env python3
"""Compare unused Go functions with Go's own ``deadcode`` tool.

    go install golang.org/x/tools/cmd/deadcode@latest
    python scripts/go_deadcode_compare.py ~/code/service ~/code/tool

``deadcode`` builds the call graph of a program that compiles, so it is the
reference for what can run. ``extra`` lists functions only Skylos reports: each
is a false alarm until someone shows otherwise. ``missed`` lists what only
``deadcode`` reports: exported functions there may serve other modules. Scan a
copy of the project: Skylos keeps a cache in the folder it scans."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

SKYLOS = "from skylos.cli import main; main()"


def reference(root: Path, tool: str) -> dict[tuple[str, int], str]:
    run = subprocess.run(
        [tool, "-test", "-json", "./..."],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if run.returncode:
        raise SystemExit(f"{tool} could not load {root}:\n{run.stderr.strip()[-1000:]}")
    return {
        place(root, item["Position"]["File"], item["Position"]["Line"]): item["Name"]
        for package in json.loads(run.stdout or "null") or []
        for item in package["Funcs"]
    }


def reported(root: Path) -> dict[tuple[str, int], str]:
    from skylos.benchmarks._analysis_validation import validated_cli_report

    run = subprocess.run(
        [sys.executable, "-c", SKYLOS, str(root), "--format", "json"],
        cwd=REPO_ROOT,
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        capture_output=True,
        text=True,
        check=False,
    )
    try:
        report = validated_cli_report(run)
    except RuntimeError as error:
        raise SystemExit(f"Skylos could not scan {root}: {error}") from error
    return {
        place(root, item["file"], item["line"]): item["name"]
        for item in report.get("unused_functions", [])
        if item["file"].endswith(".go")
    }


def place(root: Path, file: str, line: int) -> tuple[str, int]:
    return os.path.relpath(os.path.realpath(root / file), root), line


def is_test(where: tuple[str, int]) -> bool:
    return where[0].endswith("_test.go")


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare unused Go functions.")
    parser.add_argument("modules", nargs="+", type=Path, help="folders with a go.mod")
    parser.add_argument("--deadcode", default="deadcode", help="path of the tool")
    args = parser.parse_args()
    extra_total = 0
    for module in args.modules:
        root = module.resolve()
        dead, ours = reference(root, args.deadcode), reported(root)
        missed = {key: dead[key] for key in dead.keys() - ours.keys() if not is_test(key)}
        extra = {key: ours[key] for key in ours.keys() - dead.keys() if not is_test(key)}
        extra_total += len(extra)
        print(f"{root.name}: {len(dead)} dead, {len(missed)} missed, {len(extra)} extra")
        for label, rows in (("missed", missed), ("extra", extra)):
            for (file, line), name in sorted(rows.items()):
                print(f"  {label}: {file}:{line} {name}")
    return int(extra_total > 0)


if __name__ == "__main__":
    raise SystemExit(main())
