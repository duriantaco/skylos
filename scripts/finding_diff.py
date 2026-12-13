#!/usr/bin/env python3
"""List every finding that appears or disappears between two Skylos checkouts.

    python scripts/finding_diff.py --before ../skylos-main --after . ~/code/app ~/code/api

Each folder is copied first, because a scan writes a cache into its target.
The copy leaves out ``.env`` files, installed packages and Git history. No code
from a scanned folder is run, and dependency lookups stay off."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

SKIPPED = shutil.ignore_patterns(
    ".git",
    ".hg",
    ".skylos",
    ".env",
    ".env.*",
    ".venv",
    "venv",
    "node_modules",
    "site-packages",
    "__pycache__",
    ".tox",
    ".mypy_cache",
)
NOT_REPORTED = frozenset(
    {
        "suppressed",
        "whitelisted",
        "definitions",
        "dead_code_evidence",
        "dead_code_rescues",
        "dead_code_abstentions",
    }
)
RUN = (
    "import os, sys, skylos\n"
    "root = os.path.realpath(sys.argv[1])\n"
    "assert os.path.realpath(skylos.__file__).startswith(root + os.sep), skylos.__file__\n"
    "from skylos.cli import main\n"
    "sys.argv = ['skylos', *sys.argv[2:]]\n"
    "main()\n"
)


def reported_findings(value, target, group=""):
    """``(rule, file, line, name)`` for everything the scan reports."""
    found = set()
    if isinstance(value, list):
        for item in value:
            found |= reported_findings(item, target, group)
        return found
    if not isinstance(value, dict):
        return found
    line = value.get("line")
    rule = value.get("rule_id") or (group if value.get("name") else None)
    if rule and line is not None:
        path = str(value.get("file", ""))
        if os.path.isabs(path):
            path = os.path.relpath(os.path.realpath(path), target)
        name = str(value.get("name") or "") if group else ""
        found.add((rule, path, int(line), name))
        return found
    for key, item in value.items():
        if key not in NOT_REPORTED:
            next_group = key if key.startswith("unused_") else group
            found |= reported_findings(item, target, next_group)
    return found


def scan(checkout, target, flags, python, timeout):
    from skylos.benchmarks._analysis_validation import validated_cli_report

    shutil.rmtree(Path(target) / ".skylos", ignore_errors=True)
    command = [python, "-c", RUN, str(checkout), str(target), *flags, "--format", "json"]
    environment = {**os.environ, "PYTHONPATH": str(checkout)}
    result = subprocess.run(
        command,
        cwd=checkout,
        env=environment,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return reported_findings(validated_cli_report(result), os.path.realpath(target))


def source_line(target, finding):
    try:
        with open(Path(target) / finding[1], encoding="utf-8", errors="replace") as handle:
            for number, text in enumerate(handle, 1):
                if number == finding[2]:
                    return text.strip()[:160]
    except OSError:
        return ""
    return ""


def compare(source, args):
    source = Path(source).expanduser().resolve()
    with tempfile.TemporaryDirectory(prefix="skylos-diff-") as scratch:
        target = Path(scratch) / source.name
        shutil.copytree(source, target, ignore=SKIPPED, symlinks=True)
        before = scan(args.before, target, args.flags, args.python, args.timeout)
        after = scan(args.after, target, args.flags, args.python, args.timeout)

        def rows(findings):
            return [
                {
                    "rule": item[0],
                    "file": item[1],
                    "line": item[2],
                    "name": item[3],
                    "code": source_line(target, item),
                }
                for item in sorted(findings)
            ]

        return {
            "folder": source.name,
            "before": len(before),
            "after": len(after),
            "appeared": rows(after - before),
            "disappeared": rows(before - after),
        }


def safe_compare(source, args):
    try:
        return compare(source, args)
    except (OSError, RuntimeError, subprocess.TimeoutExpired, shutil.Error) as error:
        return {"folder": Path(source).name, "error": str(error)[:600]}


def print_report(result):
    if "error" in result:
        print(f"{result['folder']}: NOT COMPARED: {result['error']}")
        return
    print(
        f"{result['folder']}: {result['before']} before, {result['after']} after, "
        f"{len(result['appeared'])} appeared, {len(result['disappeared'])} disappeared"
    )
    for label, sign in (("disappeared", "-"), ("appeared", "+")):
        for row in result[label]:
            name = f" {row['name']}" if row["name"] else ""
            print(f"  {sign} {row['rule']}{name} {row['file']}:{row['line']}  {row['code']}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--before", required=True, type=Path, help="Old Skylos checkout.")
    parser.add_argument("--after", required=True, type=Path, help="New Skylos checkout.")
    parser.add_argument(
        "--flag",
        dest="flags",
        action="append",
        help="Scan flag to pass on (default: --danger --secrets). Repeatable.",
    )
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=1800, help="Seconds per scan.")
    parser.add_argument("--json", type=Path, help="Also write the full report here.")
    parser.add_argument("folders", nargs="+")
    args = parser.parse_args()
    args.before, args.after = args.before.resolve(), args.after.resolve()
    args.flags = args.flags or ["--danger", "--secrets"]

    results = []
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        for result in pool.map(lambda folder: safe_compare(folder, args), args.folders):
            print_report(result)
            sys.stdout.flush()
            results.append(result)
    if args.json:
        args.json.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    changed = any(r.get("appeared") or r.get("disappeared") for r in results)
    failed = any("error" in r for r in results)
    return 2 if failed else int(changed)


if __name__ == "__main__":
    raise SystemExit(main())
