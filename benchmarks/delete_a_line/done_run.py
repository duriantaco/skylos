"""Run the released `skylos done` on each drawn pull request, inside Docker.

    python done_run.py pilot-a.jsonl out-dir --jobs 2

Each container gets public URLs and commit ids only: no token, no mounts except
one read-only script, no added capabilities, and it is deleted afterwards.
Resumable: a pull request with a result file is skipped.
"""

import argparse
import concurrent.futures as cf
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

from common import key, load

HERE = Path(__file__).resolve().parent
SANDBOX = [
    "docker", "run", "--rm", "--cap-drop=ALL", "--security-opt=no-new-privileges",
    "--memory=1500m", "--memory-swap=1500m", "--cpus=2", "--pids-limit=256",
]  # fmt: skip


def merge_base(pr):
    repo = pr["baseRepository"]["nameWithOwner"]
    ref = f"repos/{repo}/compare/{pr['baseRefOid']}...{pr['headRefOid']}"
    p = subprocess.run(
        ["gh", "api", ref, "--jq", ".merge_base_commit.sha"], capture_output=True, text=True
    )
    return p.stdout.strip() if p.returncode == 0 else None


def wait_for_disk(min_mb):
    while shutil.disk_usage(Path.home()).free < min_mb * 1_000_000:
        time.sleep(10)


def run(pr, out, min_mb):
    target = out / (key(pr).replace("/", "__").replace("#", "__") + ".json")
    if target.exists():
        return key(pr), "cached"
    base = merge_base(pr)
    row = {"pr": key(pr), "cohort": pr["cohort"], "merge_base": base, "head": pr["headRefOid"]}
    if base:
        wait_for_disk(min_mb)
        cmd = SANDBOX + [
            "-v", f"{HERE / 'done_inside.sh'}:/run.sh:ro", "skylos-study:5.13.0",
            "sh", "/run.sh", f"https://github.com/{pr['baseRepository']['nameWithOwner']}",
            base, pr["headRefOid"],
        ]  # fmt: skip
        t = time.time()
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            row["exit"], row["stderr"] = p.returncode, p.stderr[-1500:]
            start = p.stdout.find("{")
            row["receipt"] = json.loads(p.stdout[start:]) if start >= 0 else None
        except subprocess.TimeoutExpired:
            row["exit"] = "timeout"
        except json.JSONDecodeError:
            row["receipt"], row["stdout"] = None, p.stdout[-1500:]
        row["seconds"] = round(time.time() - t, 1)
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(row))
    os.replace(tmp, target)
    return key(pr), row.get("exit")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("prs")
    ap.add_argument("out", type=Path)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--min-free-mb", type=int, default=3000)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    with cf.ThreadPoolExecutor(a.jobs) as pool:
        for name, status in pool.map(lambda pr: run(pr, a.out, a.min_free_mb), load(a.prs)):
            print(status, name, flush=True)


if __name__ == "__main__":
    main()
