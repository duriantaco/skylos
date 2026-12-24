"""Take the fix out, keep the tests, and see if the tests notice. One container per pull request.

    python replay_run.py sample.jsonl out-dir --jobs 2

The container has the network while dependencies install. It is then disconnected
from every network before any test runs. No token, no host files except
these read-only scripts, no added capabilities. It is deleted afterwards. Resumable.
"""

import argparse
import concurrent.futures as cf
import json
import os
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path

from common import key, load
from done_run import merge_base, wait_for_disk

HERE = Path(__file__).resolve().parent
IMAGE = "agent-prs:latest"


def docker(*args, timeout=60):
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, errors="replace", timeout=timeout
    )


EVICTED = set()
FAILED = []
STOPPING = threading.Event()


def free_mb():
    return shutil.disk_usage(Path.home()).free / 1_000_000


def guard_disk(floor_mb):
    """Stop the newest container when the host runs low. Its pull request is tried again later."""
    while True:
        time.sleep(3)
        if free_mb() < floor_mb:
            newest = docker("ps", "-q", "--no-trunc", "--filter", "label=agent-prs").stdout.split()
            if newest:
                EVICTED.add(newest[0])
                docker("rm", "-f", newest[0])
                time.sleep(20)


def result(p):
    lines = [x for x in p.stdout.splitlines() if x.startswith("RESULT ")]
    return json.loads(lines[-1][7:]) if lines else {"verdict": "ERROR", "log": (p.stdout + p.stderr)[-1500:]}


def replay(pr, base, python):
    if STOPPING.is_set():
        time.sleep(60)
    url = f"https://github.com/{pr['baseRepository']['nameWithOwner']}"
    box = docker(
        "run", "-d", "--rm", "--init", "--label", "agent-prs", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--memory=1500m", "--memory-swap=1500m", "--cpus=1", "--pids-limit=512", "-e", f"STUDY_PYTHONS={python}",
        "-v", f"{HERE / 'replay_inside.py'}:/study/replay_inside.py:ro",
        "-v", f"{HERE / 'lines_inside.py'}:/study/lines_inside.py:ro",
        "-v", f"{HERE / 'delete_a_line.py'}:/study/delete_a_line.py:ro",
        "-v", f"{HERE / 'common.py'}:/study/common.py:ro", IMAGE, "sleep", "7200",
    ).stdout.strip()  # fmt: skip
    if not box:
        FAILED.append(key(pr))
        if len(FAILED) >= 5:
            print("STOPPED: Docker cannot start containers any more", flush=True)
            stop()
        return {"verdict": "ERROR", "log": "no container"}
    FAILED.clear()
    script = ["exec", box, "python", "/study/replay_inside.py"]
    try:
        cutoff = pr["mergedAt"]
        setup = result(docker(*script, "install", url, base, pr["headRefOid"], cutoff, timeout=900))
        if box in EVICTED:
            return {"verdict": "EVICTED"}
        if setup.get("stage") == "no_new_tests":
            return {"verdict": "NO_NEW_TESTS"}
        if setup.get("stage") == "too_big":
            return {"verdict": "TOO_BIG"}
        if setup.get("stage") != "ok":
            return {"verdict": "NOT_BUILT", "setup": setup}
        cut = docker("network", "disconnect", "bridge", box)
        if cut.returncode:
            return {"verdict": "ERROR", "log": cut.stderr[-1500:] or "the network could not be cut"}
        row = result(docker(*script, "test", base, pr["headRefOid"], timeout=3000))
        if row.get("verdict") in ("CAUGHT", "SURVIVED"):
            try:
                lines = docker("exec", box, "python", "/study/lines_inside.py", base, pr["headRefOid"], timeout=3000)
                row["lines"] = result(lines)
            except subprocess.TimeoutExpired:
                row["lines"] = {"skipped": "took too long"}
        return {"verdict": "EVICTED"} if box in EVICTED else row | {"setup": setup}
    except subprocess.TimeoutExpired:
        return {"verdict": "TIMEOUT"}
    finally:
        docker("rm", "-f", box)


def docker_broke(row):
    """True when Docker itself failed, which says nothing about the pull request."""
    logs = [part.get("log") or "" for part in (row, row.get("lines") or {}, row.get("setup") or {}) if part.get("verdict") == "ERROR"]
    return any(sign in log for log in logs for sign in ("OCI runtime", "Error response from daemon", "no container", "Read-only file system"))


def run(pr, out, min_mb, python):
    target = out / (key(pr).replace("/", "__").replace("#", "__") + ".json")
    if target.exists():
        return key(pr), "cached"
    t = time.time()
    row = {"pr": key(pr), "cohort": pr["cohort"], "group": pr.get("group"), "title": pr["title"], "head": pr["headRefOid"]}
    row["merge_base"] = merge_base(pr)
    if row["merge_base"]:
        order = "3.10 3.12 3.13" if pr.get("group") == "human2022" else python
        while row.get("verdict") in (None, "EVICTED"):
            wait_for_disk(min_mb)
            try:
                row |= replay(pr, row["merge_base"], order)
            except (subprocess.SubprocessError, OSError, ValueError) as e:
                row |= {"verdict": "ERROR", "log": repr(e)[:500]}
    else:
        row["verdict"] = "NO_BASE"
    row["seconds"] = round(time.time() - t, 1)
    tmp = target.with_suffix(".tmp")
    tmp.write_text(json.dumps(row))
    os.replace(tmp, target)
    return key(pr), row["verdict"]


def stop(*_):
    """Leave no container behind when the run is interrupted."""
    STOPPING.set()
    for _ in range(3):
        ids = docker("ps", "-q", "--filter", "label=agent-prs").stdout.split()
        if ids:
            docker("rm", "-f", *ids)
        time.sleep(3)
    os._exit(1)


def main():
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    ap = argparse.ArgumentParser()
    ap.add_argument("prs")
    ap.add_argument("out", type=Path)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--min-free-mb", type=int, default=2200, help="start no container below this")
    ap.add_argument("--floor-mb", type=int, default=1200, help="stop the newest container below this")
    ap.add_argument("--python", default="3.13 3.12 3.14 3.10", help="versions to try, in order")
    ap.add_argument("--again", action="store_true", help="first forget the rows where Docker itself failed")
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    for file in a.out.glob("*.json") if a.again else []:
        if docker_broke(json.loads(file.read_text())):
            file.unlink()
    threading.Thread(target=guard_disk, args=(a.floor_mb,), daemon=True).start()
    with cf.ThreadPoolExecutor(a.jobs) as pool:
        jobs = [pool.submit(run, pr, a.out, a.min_free_mb, a.python) for pr in load(a.prs)]
        for job in cf.as_completed(jobs):
            name, status = job.result()
            print(status, name, flush=True)


if __name__ == "__main__":
    main()
