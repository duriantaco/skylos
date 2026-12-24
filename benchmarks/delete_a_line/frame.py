"""List merged bug-fix pull requests from GitHub search, one JSON line each.

    python frame.py --cohort agents --start 2026-10-01 --end 2026-12-20 --out frame-agents.jsonl

Needs an authenticated `gh`. Search returns at most 1,000 results per query,
so every day is its own query. Nothing is cloned or run here.
"""

import argparse
import concurrent.futures as cf
import datetime as dt
import json
import subprocess
import sys
import time

AGENTS = {
    "copilot": "copilot-swe-agent",
    "devin": "devin-ai-integration",
    "claude": "claude",
    "jules": "google-labs-jules",
    "cursor": "cursor",
}

QUERY = """
query($q:String!,$after:String){
  search(type:ISSUE,query:$q,first:40,after:$after){
    issueCount
    pageInfo{hasNextPage endCursor}
    nodes{... on PullRequest{
      number title body createdAt mergedAt headRefOid baseRefOid headRefName
      changedFiles additions deletions
      mergeCommit{oid}
      author{login __typename}
      baseRepository{nameWithOwner stargazerCount isFork isArchived}
      files(first:50){nodes{path additions deletions changeType}}
      commits(first:20){nodes{commit{message}}}
    }}
  }
}
"""


def gh(q, after, tries=6):
    cmd = ["gh", "api", "graphql", "-f", f"query={QUERY}", "-f", f"q={q}"]
    if after:
        cmd += ["-f", f"after={after}"]
    for attempt in range(tries):
        p = subprocess.run(cmd, capture_output=True, text=True)
        try:
            data = json.loads(p.stdout)
        except json.JSONDecodeError:
            data = {}
        if data.get("data", {}).get("search"):
            return data["data"]["search"]
        time.sleep(3 * 2**attempt)
    raise RuntimeError(f"search failed: {q}: {p.stderr[:200]}")


def days(start, end, step):
    day = dt.date.fromisoformat(start)
    last = dt.date.fromisoformat(end)
    while day <= last:
        stop = min(day + dt.timedelta(days=step - 1), last)
        yield day, stop
        day = stop + dt.timedelta(days=1)


def one_slice(cohort, qualifier, start, stop, stars):
    q = (
        f"is:pr is:merged is:public language:Python fix in:title {qualifier} "
        f"merged:{start}..{stop} sort:created-asc"
    )
    rows, after, total = [], None, 0
    while True:
        page = gh(q, after)
        total = page["issueCount"]
        for node in page["nodes"]:
            repo = node and node.get("baseRepository")
            if not repo or repo["isFork"] or repo["isArchived"]:
                continue
            if repo["stargazerCount"] < stars or not node.get("files"):
                continue
            node["cohort"] = cohort
            node["files"] = node["files"]["nodes"]
            node["commits"] = [c["commit"]["message"] for c in node["commits"]["nodes"]]
            rows.append(node)
        if not page["pageInfo"]["hasNextPage"]:
            return rows, total
        after = page["pageInfo"]["endCursor"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--start", required=True)
    ap.add_argument("--end", required=True)
    ap.add_argument("--step", type=int, default=1, help="days per query")
    ap.add_argument("--stars", type=int, default=10)
    ap.add_argument("--qualifier", help="extra search text for a non-agent cohort")
    ap.add_argument("--repos", help="file with one owner/name per line: one query per repository")
    ap.add_argument("--cohort", default="agents")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    if a.cohort == "agents":
        cohorts = {name: f"author:app/{login}" for name, login in AGENTS.items()}
    else:
        cohorts = {a.cohort: a.qualifier or ""}
    todo = [
        (name, qual, s, e)
        for name, qual in cohorts.items()
        for s, e in days(a.start, a.end, a.step)
    ]
    if a.repos:
        with open(a.repos) as f:
            names = f.read().split()
        todo = [(a.cohort, f"repo:{n} {a.qualifier or ''}", a.start, a.end) for n in names]
    seen, capped, listed = set(), [], 0
    with open(a.out, "w") as out, cf.ThreadPoolExecutor(a.jobs) as pool:
        jobs = {pool.submit(one_slice, *t, a.stars): t for t in todo}
        for job in cf.as_completed(jobs):
            rows, total = job.result()
            listed += total
            if total > 1000:
                capped.append(jobs[job])
            for row in rows:
                key = (row["baseRepository"]["nameWithOwner"], row["number"])
                if key not in seen:
                    seen.add(key)
                    out.write(json.dumps(row) + "\n")
    print(f"{listed} listed, {len(seen)} kept, {len(capped)} slices over 1,000", file=sys.stderr)


if __name__ == "__main__":
    main()
