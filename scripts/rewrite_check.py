#!/usr/bin/env python3
"""Check that harmless edits to benchmark cases leave the findings alone."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from skylos.benchmarks.rewrite_check import (  # noqa: E402
    SUITES,
    check_cases,
    load_cases,
)

KNOWN = REPO_ROOT / "benchmarks" / "rewrite_known_differences.json"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", action="append", choices=sorted(SUITES))
    parser.add_argument("--case", action="append", help="Case ID. Repeatable.")
    parser.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
    parser.add_argument(
        "--update",
        action="store_true",
        help="Record the current differences as known. Review the diff before committing.",
    )
    args = parser.parse_args()
    if args.update and (args.suite or args.case):
        parser.error("--update needs a full run")

    selected = [
        (suite, case)
        for suite in args.suite or sorted(SUITES)
        for case in load_cases(REPO_ROOT, suite)
        if not args.case or case["id"] in args.case
    ]
    if not selected:
        parser.error("no case matches")
    missing = set(args.case or ()) - {case["id"] for _, case in selected}
    if missing:
        parser.error(f"unknown cases: {sorted(missing)}")
    differences, skipped = check_cases(REPO_ROOT, selected, args.jobs)
    found = {item.key: item for item in differences}
    for case in skipped:
        print(f"not checked, incomplete scan or no applicable edit: {case}")
    if skipped:
        return 2
    if args.update:
        KNOWN.write_text(json.dumps(sorted(found), indent=2) + "\n", encoding="utf-8")
        print(f"{len(selected)} cases, {len(found)} differences recorded")
        return 0

    checked = {f"{suite}/{case['id']}/" for suite, case in selected}
    known = {
        key
        for key in json.loads(KNOWN.read_text(encoding="utf-8"))
        if not (args.suite or args.case) or key[: key.rindex("/") + 1] in checked
    }
    for key in sorted(found.keys() - known):
        print(f"new difference: {key}: {found[key].detail}")
    for key in sorted(known - found.keys()):
        print(f"no longer differs, remove it from {KNOWN.name}: {key}")
    print(f"{len(selected)} cases, {len(found)} differences, {len(known)} known")
    return int(found.keys() != known)


if __name__ == "__main__":
    raise SystemExit(main())
