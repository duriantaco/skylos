"""Draw the study's pull requests. Same rules for every group, in seeded order.

    python sample.py frames-dir queue.jsonl [--exclude exclude.json]

Groups:
  agent      opened by a coding agent's own GitHub App (Copilot, Devin, Claude, Cursor or Jules)
  human2026  opened from a personal account in the same repositories and months, no AI mark
             in the title, description, commits or branch name
  human2022  opened from a personal account on 8 random days before ChatGPT (30 Nov 2022)

Rules for all: merged, public, "fix" in the title, Python repository with 10+ stars, not a
fork or archived, 1 to 49 files, changes Python source and adds lines to a Python test file,
at most 2 per repository. The queue takes one from each group in turn, so any prefix of it is
a random sample of each group.
"""

import argparse
import glob
import itertools
import json
import re
from collections import Counter
from pathlib import Path

from common import AI_MARKS, draw, is_py_test, key, load
from delete_a_line import is_source

SEED = "agent-pr-study-2026-12-23"
BRANCH = re.compile(r"^(codex|claude|cursor|copilot|devin|jules|cline|openhands|agent|ai)[/-]", re.I)


def eligible(pr):
    files = pr["files"]
    return (
        pr["changedFiles"] < 50
        and any(is_source(f["path"]) for f in files)
        and any(is_py_test(f["path"]) and f["additions"] > 0 for f in files)
    )


def marked_ai(pr):
    text = " ".join([pr["title"], pr["body"] or "", *pr["commits"]])
    return bool(AI_MARKS.search(text) or BRANCH.match(pr.get("headRefName") or ""))


def person(pr):
    return (pr["author"] or {}).get("__typename") == "User"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("frames", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--exclude", type=Path)
    a = ap.parse_args()
    skip = json.loads(a.exclude.read_text()) if a.exclude else {"repos": [], "owners": [], "prs": []}
    repos, owners, seen = set(skip["repos"]), set(skip["owners"]), set(skip["prs"])

    def frame(pattern):
        rows = [pr for f in sorted(glob.glob(str(a.frames / pattern))) for pr in load(f)]
        names = [pr["baseRepository"]["nameWithOwner"].lower() for pr in rows]
        return [
            pr for pr, n in zip(rows, names)
            if n not in repos and n.split("/")[0] not in owners and key(pr) not in seen
        ]  # fmt: skip

    groups = {
        "agent": frame("frame-agents*.jsonl*"),
        "human2026": [p for p in frame("frame-same-*.jsonl*") if person(p) and not marked_ai(p)],
        "human2022": [p for p in frame("frame-human-2022-*.jsonl*") if person(p)],
    }
    queues = []
    for name, prs in groups.items():
        fit = [pr for pr in prs if eligible(pr)]
        picked = draw(fit, f"{SEED}|{name}", len(fit), per_repo=2)
        for pr in picked:
            pr["group"] = name
        queues.append(picked)
        print(f"{name}: {len(prs)} listed, {len(fit)} eligible, {len(picked)} after 2 per repository",
              dict(Counter(p["cohort"] for p in picked)))  # fmt: skip
    with a.out.open("w") as f:
        for row in itertools.zip_longest(*queues):
            f.writelines(json.dumps(pr) + "\n" for pr in row if pr)


if __name__ == "__main__":
    main()
