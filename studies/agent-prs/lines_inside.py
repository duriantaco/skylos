"""Delete the lines a pull request wrote, one at a time, and see whether any test notices.

    lines_inside.py BASE HEAD

Runs in the sandbox after `replay_inside.py test`, which leaves its answer in judged.json.

Every line costs two runs of the tests, whatever the answer, and the number of lines is fixed
before the first one goes. So slow tests can make the sample smaller but cannot tilt it.
"""

import json
import os
import random
import sys
from pathlib import Path

sys.path.insert(0, "/study")
from common import is_py_test  # noqa: E402  (mounted next to this file)
from delete_a_line import candidates, is_source, replace  # noqa: E402
from replay_inside import HOME, REPO, VENV, answered, git, merge, pytest, restore  # noqa: E402

SEED = "agent-pr-study-2026-12-23"
MAX_LINES = int(os.environ.get("STUDY_MAX_LINES", "5"))
OWN_SECONDS = 400
SUITE_SECONDS = 300
SUITE_LIMIT = 90


def passing(run):
    return {t for t, cases in run["results"].items() if merge(cases) == "passed"}


def not_broken(run):
    """Tests that passed or skipped. A deleted line that only makes a test skip keeps the build green."""
    return {t for t, cases in run["results"].items() if merge(cases) in ("passed", "skipped")}


def also_installed(path):
    """True when site-packages holds a module with the same import path: the tests may use that one."""
    file = REPO / path
    parts, folder = [file.name], file.parent
    while folder != REPO and (folder / "__init__.py").exists():
        parts.insert(0, folder.name)
        folder = folder.parent
    return any(site.joinpath(*parts).exists() for site in VENV.glob("lib/python*/site-packages"))


def other_tests(tests):
    """Test files in the same test folders, without the pull request's own."""
    tops = set()
    for t in tests:
        parts = Path(t).parts[:-1]
        named = [i for i, part in enumerate(parts) if part.lower() in ("test", "tests")]
        tops.add("/".join(parts[: named[0] + 1] if named else parts))
    return [
        p for p in git("ls-files")[1].splitlines()
        if is_py_test(p) and p not in tests and any(not top or p.startswith(top + "/") for top in tops)
    ]  # fmt: skip


def without(statement, new, files, mode, label, seconds, *extra):
    """Run the tests with one statement replaced. pytest() puts the file back afterwards."""
    path = REPO / statement[0]
    path.write_text(replace(path.read_text(errors="replace"), statement, new))
    return pytest(files, label, mode, seconds, *extra)


def ask(statement, own, tests, mode):
    """Two runs. A line is noticed when a test breaks both times."""
    path, first, last, _, kind, handler = statement
    entry = {"path": path, "line": first, "end": last, "kind": kind, "in_except": handler, "noticed": None}
    one = without(statement, "pass", tests, mode, "line", 300)
    lost = own - not_broken(one)
    if answered(one) and not lost:
        entry["noticed"] = False
        ran = without(statement, '__import__("os")._exit(77)', tests, mode, "ran", 300)
        entry["ran"] = ran["exit"] == 77 or bool(own - passing(ran))
        source = (REPO / path).read_text(errors="replace").split("\n")
        entry["code"] = "\n".join(source[first - 1 : last])[:600]
        entry["around"] = "\n".join(source[max(0, first - 26) : last + 12])[:5000]
        return entry
    two = without(statement, "pass", tests, mode, "line", 300)
    if answered(one) and answered(two) and lost & (own - not_broken(two)):
        entry["noticed"] = True
    entry["exits"] = [one["exit"], two["exit"]]
    return entry


def ask_older_tests(row, by_place, tests, mode):
    """Would the project's other tests in the same folders have noticed?"""
    files, go_on = other_tests(tests), "--continue-on-collection-errors"
    row["older"] = {"files": len(files), "usable": False}
    unnoticed = [e for e in row["tried"] if e["noticed"] is False]
    if not files or not unnoticed:
        return
    before = pytest(files, "older", mode, SUITE_LIMIT, go_on)
    base = passing(before)
    row["older"] |= {"exit": before["exit"], "passing": len(base), "seconds": before["seconds"]}
    if not answered(before) or not base:
        return
    row["older"]["usable"] = True
    count = max(1, int(SUITE_SECONDS / (2 * before["seconds"])))
    for entry in unnoticed[:count]:
        statement, limit = by_place[entry["path"], entry["line"]], 2 * SUITE_LIMIT
        runs = []
        for _ in range(2):
            runs.append(without(statement, "pass", files, mode, "older", limit, go_on))
            if not answered(runs[-1]) or not base - not_broken(runs[-1]):
                break
        lost = [base - not_broken(r) for r in runs]
        if all(map(answered, runs)):
            entry["older_tests_noticed"] = bool(lost[0]) and len(runs) == 2 and bool(lost[0] & lost[1])


def lines(base, head):
    judged = json.loads((HOME / "judged.json").read_text())
    if not judged["all_touched_pass"]:
        return {"skipped": "not every new or edited test passed here"}
    tests, mode, changed = judged["test_files"], judged["mode"], judged["reverted"]
    restore(head, changed)
    now = {p: (REPO / p).read_text(errors="replace") for p in changed if is_source(p) and (REPO / p).exists()}
    before = {p: git("show", f"{base}:{p}")[1] for p in changed if is_source(p) and git("cat-file", "-e", f"{base}:{p}")[0] == 0}
    row = {"installed_copy": [p for p in now if also_installed(p)], "tried": []}
    now = {p: text for p, text in now.items() if p not in row["installed_copy"]}
    pool = candidates(git("diff", "-U0", "-w", "-M", "--no-color", base, head)[1], now, before)
    pool = [s for s in pool if replace(now[s[0]], s, "pass")]
    row["eligible"] = len(pool)
    if not pool:
        return row | {"skipped": "no statement to delete"}
    fixed = judged["runs"]["fixed"]
    control = pytest(tests, "control", mode)
    own = passing(fixed[0]) & passing(fixed[1])
    if not own <= passing(control):
        return row | {"skipped": "unchanged code failed the control run"}
    slowest = max(r["seconds"] for r in [*fixed, control])
    row["planned"] = min(MAX_LINES, len(pool), max(1, int(OWN_SECONDS / (2 * slowest))))
    random.Random(f"{SEED}|{head}").shuffle(pool)
    row["tried"] = [ask(s, own, tests, mode) for s in pool[: row["planned"]]]
    if not own <= passing(pytest(tests, "control", mode)):
        return row | {"skipped": "unchanged code failed the control run at the end"}
    ask_older_tests(row, {(s[0], s[1]): s for s in pool}, tests, mode)
    return row


if __name__ == "__main__":
    print("\nRESULT " + json.dumps(lines(sys.argv[1], sys.argv[2])))
