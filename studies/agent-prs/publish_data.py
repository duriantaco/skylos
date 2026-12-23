"""Write the public data file: machine results only, no repository, person, path or source code.

    python publish_data.py RUNS_DIR results.jsonl

Each pull request is identified by its two commit hashes, which is enough to rebuild it with
`resolve.py` and `replay_run.py`. `repo` is a code that is equal for two rows from one repository.
"""

import hashlib
import json
import sys
from pathlib import Path

LINE = ("kind", "in_except", "own_tests_noticed", "own_tests_ran_it", "whole_suite_noticed")


def public(row):
    out = {k: row.get(k) for k in ("group", "head", "merge_base", "verdict")}
    out["repo"] = hashlib.sha256(f"agent-prs|{row['pr'].split('#')[0]}".encode()).hexdigest()[:12]
    if row.get("group") == "agent":
        out["agent"] = row["cohort"]
    if "without_fix" in row:
        out["tests_without_fix"] = sorted(row["without_fix"].values())
    lines = row.get("lines") or {}
    if "tried" in lines:
        out["lines_eligible"] = lines["eligible"]
        out["lines"] = [{k: e[k] for k in LINE if k in e} for e in lines["tried"]]
    if "suite" in lines:
        out["wider_tests_usable"] = lines["suite"]["usable"]
    return out


rows = [public(json.loads(f.read_text())) for f in Path(sys.argv[1]).glob("*.json")]
rows.sort(key=lambda r: r["head"])
Path(sys.argv[2]).write_text("".join(json.dumps(r) + "\n" for r in rows))
print(len(rows), "pull requests")
