#!/usr/bin/env python3
"""Delete the lines your branch added, one at a time, and see if your tests notice.

    python delete_a_line.py --base main -- pytest -q

Needs only git and Python. Everything after `--` is your own test command. Run it in a clean
checkout: each line is put back before the next one goes, and your tests run with your
permissions, so only use it on code you trust.
"""

import argparse
import ast
import os
import random
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

LOG = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log", "echo", "print"}
KINDS = (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.Return, ast.Expr, ast.Raise, ast.Delete, ast.Assert)
TEST_DIRS = {"test", "tests", "testing", "__tests__", "fixtures", "testdata"}


def is_source(path):
    p = PurePosixPath(path)
    in_tests = TEST_DIRS & {x.lower() for x in p.parts[:-1]}
    return p.suffix == ".py" and not in_tests and not re.search(r"^test_|_test$|^conftest$", p.stem)


def added_lines(diff):
    out = set()
    for line in diff.splitlines():
        m = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)
        if m:
            start = int(m[1])
            out.update(range(start, start + int(m[2] or 1)))
    return out


def says_nothing(node):
    """True for statements whose removal no test could be expected to notice."""
    if isinstance(node, ast.Return):
        return node.value is None or (isinstance(node.value, ast.Constant) and node.value.value is None)
    if isinstance(node, ast.AnnAssign):
        return node.value is None
    if isinstance(node, ast.Assign):
        return all(isinstance(t, ast.Name) and re.fullmatch(r"__\w+__", t.id) for t in node.targets)
    if isinstance(node, ast.Expr):
        value = node.value.value if isinstance(node.value, ast.Await) else node.value
        if isinstance(value, ast.Constant):
            return True
        if isinstance(value, ast.Call):
            name = value.func.attr if isinstance(value.func, ast.Attribute) else getattr(value.func, "id", "")
            return name in LOG
    return False


def statements(text, added):
    """(first line, last line, column, kind, inside an except block) for every deletable statement."""
    found, per_line = [], {}

    def walk(node, handler):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.If) and "TYPE_CHECKING" in ast.dump(child.test):
                continue
            if isinstance(child, ast.stmt):
                per_line[child.lineno] = per_line.get(child.lineno, 0) + 1
                span = range(child.lineno, child.end_lineno + 1)
                if isinstance(child, KINDS) and added.issuperset(span) and not says_nothing(child):
                    found.append((child.lineno, child.end_lineno, child.col_offset, type(child).__name__, handler))
            walk(child, handler or isinstance(child, ast.ExceptHandler))

    walk(ast.parse(text), False)
    return [s for s in found if per_line[s[0]] == 1]


def replace(text, statement, new):
    first, last, column, *_ = statement
    lines = text.splitlines(keepends=True)
    indent = lines[first - 1].encode()[:column].decode()
    if indent.strip():
        return None
    out = "".join([*lines[: first - 1], indent + new + "\n", *["\n"] * (last - first), *lines[last:]])
    try:
        ast.parse(out)
    except SyntaxError:
        return None
    return out


def git(*args):
    p = subprocess.run(["git", *args], capture_output=True, text=True, check=False)
    if p.returncode:
        sys.exit(f"git {args[0]} failed: {p.stderr.strip()}")
    return p.stdout


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="main", help="branch to compare with (default: main)")
    ap.add_argument("--max", type=int, default=20, help="lines to try, picked at random (default: 20)")
    ap.add_argument("--timeout", type=int, default=600, help="seconds per test run")
    ap.add_argument("command", nargs="+", help="your test command, after --")
    a = ap.parse_args()
    root = Path(git("rev-parse", "--show-toplevel").strip())
    if git("status", "--porcelain", "--untracked-files=no").strip():
        sys.exit("Commit or stash your changes first. This script edits files and puts them back.")

    # Two edits within a second can share a size and a time stamp, which makes Python reuse stale bytecode.
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}

    def tests_pass():
        try:
            return subprocess.run(a.command, capture_output=True, timeout=a.timeout, env=env, check=False).returncode == 0
        except subprocess.TimeoutExpired:
            return False

    base = git("merge-base", a.base, "HEAD").strip()
    pool = []
    for path in filter(is_source, git("-C", str(root), "diff", "--name-only", "--diff-filter=AM", base, "HEAD").splitlines()):
        text = (root / path).read_text()
        pool += [(path, s) for s in statements(text, added_lines(git("-C", str(root), "diff", "-U0", base, "HEAD", "--", path)))]
    if not pool:
        sys.exit("No Python statements to try on this branch.")
    if not tests_pass():
        sys.exit("Your tests do not pass as they are, so nothing can be learned from deleting a line.")
    random.shuffle(pool)
    pool = sorted(pool[: a.max])
    missed = 0
    for path, statement in pool:
        original = (root / path).read_bytes()
        changed = replace(original.decode(), statement, "pass")
        if changed is None:
            continue
        code = original.decode().splitlines()[statement[0] - 1].strip()
        try:
            (root / path).write_bytes(changed.encode())
            noticed = not tests_pass()
        finally:
            (root / path).write_bytes(original)
        missed += not noticed
        print(f"{'noticed    ' if noticed else 'NOT NOTICED'}  {path}:{statement[0]}  {code[:90]}", flush=True)
    print(f"\n{missed} of {len(pool)} lines can be deleted and your tests still pass.")


if __name__ == "__main__":
    main()
