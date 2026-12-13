#!/usr/bin/env python3
"""Run the shape matrices and fail when any cell changes its answer."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from skylos.benchmarks.shape_matrix import (  # noqa: E402
    format_result,
    run_matrix,
    save_known_wrong,
)

FOLDER = REPO_ROOT / "benchmarks" / "shape_matrix"


def main() -> int:
    languages = sorted(path.stem for path in FOLDER.glob("*.json"))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", action="append", choices=languages)
    parser.add_argument(
        "--update",
        action="store_true",
        help="Record the current wrong cells as known. Review the diff before committing.",
    )
    args = parser.parse_args()
    if not languages:
        parser.error(f"no matrices found in {FOLDER}")
    changed = False
    for language in args.language or languages:
        path = FOLDER / f"{language}.json"
        result = run_matrix(path)
        print(format_result(result))
        if args.update and not result.issues:
            save_known_wrong(path, result)
        else:
            changed = changed or not result.unchanged
    return int(changed)


if __name__ == "__main__":
    raise SystemExit(main())
