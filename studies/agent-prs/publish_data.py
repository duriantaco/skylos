"""Write the public data file: machine results only, no repository, person, path or source code.

    python publish_data.py RUNS_DIR reviews.jsonl results.jsonl

Each pull request is identified by its two commit hashes, which is enough to rebuild it with
`resolve.py` and `replay_run.py`. `repo` is a code that is equal for two rows from one repository.
"""

import hashlib
import json
import sys
from pathlib import Path

LINE = ("kind", "in_except", "noticed", "ran", "older_tests_noticed")
NAMES = ("ImportError", "ModuleNotFoundError", "AttributeError", "NameError", "unexpected keyword", "missing")


def how_caught(row):
    """Did a check fail, or did the old code simply lack a name the test uses?"""
    messages = []
    for test, state in row["without_fix"].items():
        if state == "absent":
            messages.append("missing")
        elif state in ("failed", "error"):
            cases = row["runs"]["unfixed"][0]["results"].get(test, [])
            messages += [m for s, m in cases if s in ("failed", "error")]
    names = messages and all(any(n in m for n in NAMES) and "'NoneType' object" not in m for m in messages)
    return "name did not exist" if names else "a check failed"


def every_test_passes(row):
    """Did every test in the files this pull request touched pass here, older ones included?"""
    runs = row["runs"]["fixed"]
    fine = all(state in ("passed", "xfail") for r in runs for cases in r["results"].values() for state, _ in cases)
    return fine and not any(r["collect_errors"] for r in runs)


def public(row, reviews=None):
    out = {k: row.get(k) for k in ("group", "head", "merge_base", "verdict")}
    out["repo"] = hashlib.sha256(f"agent-prs|{row['pr'].split('#')[0]}".encode()).hexdigest()[:12]
    if row.get("group") == "agent":
        out["agent"] = row["cohort"]
    if row["verdict"] == "CAUGHT":
        out["caught_how"] = how_caught(row)
    if reviews and row["pr"] in reviews:
        out["review"] = reviews[row["pr"]]
    if "test_files" in row:
        new = len(row["new_test_files"])
        out["test_files"] = "new" if new == len(row["test_files"]) else "mixed" if new else "existing"
        out["every_test_passes"] = every_test_passes(row)
    lines = row.get("lines") or {}
    if "eligible" in lines:
        out |= {"lines_eligible": lines["eligible"], "lines_planned": lines.get("planned", 0)}
    if lines.get("skipped") or lines.get("verdict"):
        out["lines_skipped"] = lines.get("skipped") or "the harness failed"
    elif "tried" in lines:
        out["lines"] = [{k: e[k] for k in LINE if k in e} for e in lines["tried"]]
    return out


def main():
    reviews = {r["pr"]: r["review"] for r in map(json.loads, Path(sys.argv[2]).read_text().splitlines())}
    rows = [public(json.loads(f.read_text()), reviews) for f in Path(sys.argv[1]).glob("*.json")]
    rows.sort(key=lambda r: r["head"])
    Path(sys.argv[3]).write_text("".join(json.dumps(r) + "\n" for r in rows))
    print(len(rows), "pull requests")


if __name__ == "__main__":
    main()
