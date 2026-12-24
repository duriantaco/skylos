"""Find the pull request behind a commit hash and print it in the form replay_run.py reads.

    python resolve.py results.jsonl [HASH ...] > queue.jsonl

Uses your own `gh` login. Hashes are full commit ids from the `head` field.
"""

import json
import subprocess
import sys
import time


def gh(*args):
    for _ in range(6):
        p = subprocess.run(["gh", "api", *args], capture_output=True, text=True, check=False)
        if p.returncode == 0:
            return json.loads(p.stdout)
        if "rate limit" not in (p.stdout + p.stderr).lower():
            break
        time.sleep(20)
    sys.exit(f"GitHub did not answer: {(p.stderr or p.stdout).strip()[:300]}")


def resolve(row):
    found = gh("-X", "GET", "search/issues", "-f", f"q={row['head']} is:pr is:merged")
    for item in found["items"]:
        pr = gh(item["pull_request"]["url"].removeprefix("https://api.github.com/"))
        if pr["merged_at"] and pr["head"]["sha"] == row["head"]:
            return {
                "baseRepository": {"nameWithOwner": pr["base"]["repo"]["full_name"]}, "number": pr["number"],
                "title": pr["title"], "headRefOid": row["head"], "baseRefOid": pr["base"]["sha"],
                "mergedAt": pr["merged_at"], "cohort": row.get("agent", row["group"]), "group": row["group"],
            }  # fmt: skip
    return None


wanted = set(sys.argv[2:])
with open(sys.argv[1]) as f:
    for line in f:
        row = json.loads(line)
        if wanted and row["head"] not in wanted:
            continue
        pr = resolve(row)
        time.sleep(2)  # GitHub allows 30 searches a minute
        if pr:
            print(json.dumps(pr), flush=True)
        else:
            print("not found:", row["head"], file=sys.stderr)
