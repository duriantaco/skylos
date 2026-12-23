"""Delete the lines a pull request wrote, one at a time, and see whether any test notices.

    lines_inside.py BASE HEAD

Runs in the sandbox after `replay_inside.py test`, which leaves its answer in judged.json.
The unit is one simple statement that the pull request wrote in full. Statements that no test is
expected to notice are left out: imports, docstrings, logging, printing, bare returns and hints.
"""

import json
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, "/study")
from common import is_py_source, is_py_test  # noqa: E402  (mounted next to this file)
from delete_a_line import added_lines, replace, statements  # noqa: E402
from replay_inside import HOME, REPO, VENV, git, merge, pytest  # noqa: E402

SEED = "agent-pr-study-2026-12-23"
MAX_LINES = 8
OWN_SECONDS = 200
SUITE_SECONDS = 240
SUITE_LIMIT = 90


def passing(run):
    return {t for t, cases in run["results"].items() if merge(cases) == "passed"}


def also_installed(path):
    """A second copy in site-packages means the tests may not be using the repository's file."""
    tail = "/".join(Path(path).parts[-2:])
    return any(p.as_posix().endswith("/" + tail) for p in VENV.glob(f"lib/python*/site-packages/**/{Path(path).name}"))


def suite_files(tests):
    """Every test file in the test folders this pull request's own tests live in."""
    tops = set()
    for t in tests:
        parts = Path(t).parts[:-1]
        named = [i for i, part in enumerate(parts) if part.lower() in ("test", "tests")]
        tops.add("/".join(parts[: named[0] + 1] if named else parts))
    return [
        p for p in git("ls-files")[1].splitlines()
        if is_py_test(p) and any(not top or p.startswith(top + "/") for top in tops)
    ]  # fmt: skip


def lines(base, head):
    judged = json.loads((HOME / "judged.json").read_text())
    tests, mode = judged["test_files"], judged["mode"]
    for path in judged.get("reverted", []):
        if git("checkout", "-q", head, "--", path)[0] != 0:
            (REPO / path).unlink(missing_ok=True)
    own = set.intersection(*[passing(r) for r in judged["runs"]["fixed"]])
    pool, row = [], {"installed_copy": [], "eligible": 0, "tried": []}
    for path in sorted(p for p in judged.get("reverted", []) if is_py_source(p) and (REPO / p).exists()):
        text = (REPO / path).read_text(errors="replace")
        try:
            found = statements(text, added_lines(git("diff", "-U0", "--no-color", base, head, "--", path)[1]))
        except SyntaxError:
            continue
        if found and also_installed(path):
            row["installed_copy"].append(path)
            continue
        pool += [(path, s) for s in found]
    row["eligible"] = len(pool)
    random.Random(f"{SEED}|{head}").shuffle(pool)

    def attempt(files, path, statement, new, label, seconds=300, *extra):
        original = (REPO / path).read_text(errors="replace")
        changed = replace(original, statement, new)
        if changed is None:
            return None
        (REPO / path).write_text(changed)
        try:
            return pytest(files, label, mode, seconds, *extra)
        finally:
            (REPO / path).write_text(original)

    end = time.time() + OWN_SECONDS
    for path, statement in pool:
        if len(row["tried"]) >= MAX_LINES or time.time() > end:
            break
        run = attempt(tests, path, statement, "pass", "line")
        if run is None:
            continue
        entry = {"path": path, "line": statement[0], "end": statement[1], "kind": statement[3], "in_except": statement[4]}
        entry["own_tests_noticed"] = bool(own - passing(run))
        if not entry["own_tests_noticed"]:
            ran = attempt(tests, path, statement, '__import__("os")._exit(77)', "ran")
            entry["own_tests_ran_it"] = ran["exit"] == 77 or bool(own - passing(ran))
            source = (REPO / path).read_text(errors="replace").splitlines()
            entry["code"] = "\n".join(source[statement[0] - 1 : statement[1]])[:600]
            entry["around"] = "\n".join(source[max(0, statement[0] - 26) : statement[1] + 12])[:5000]
        row["tried"].append(entry)
    unnoticed = [e for e in row["tried"] if not e["own_tests_noticed"]]
    if not unnoticed:
        return row
    tracked, go_on = suite_files(tests), "--continue-on-collection-errors"
    end = time.time() + SUITE_SECONDS
    before = pytest(tracked, "suite", mode, SUITE_LIMIT, go_on)
    row["suite"] = {"files": len(tracked), "exit": before["exit"], "passing": len(passing(before))}
    if before["exit"] == "timeout" or not own <= passing(before):
        row["suite"]["usable"] = False
        return row
    row["suite"]["usable"] = True
    by_place = {(p, s[0]): s for p, s in pool}
    for entry in unnoticed:
        if time.time() > end:
            break
        run = attempt(tracked, entry["path"], by_place[entry["path"], entry["line"]], "pass", "suite-line", SUITE_LIMIT, go_on)
        entry["whole_suite_noticed"] = bool(passing(before) - passing(run))
    return row


if __name__ == "__main__":
    print("\nRESULT " + json.dumps(lines(sys.argv[1], sys.argv[2])))
