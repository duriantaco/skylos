#!/usr/bin/env python3
"""Delete the lines your branch added, one at a time, and see if your tests notice.

    python delete_a_line.py --base origin/main -- pytest -q

Needs only git and Python. Everything after `--` is your own test command. Leave the checkout alone
while it runs: each line is put back before the next one goes. Your tests run with your
permissions, so only use it on code you trust. If your tests are flaky, so are the answers.
"""

import argparse
import ast
import os
import random
import re
import shlex
import signal
import subprocess
import sys
from collections import Counter
from itertools import islice
from pathlib import Path, PurePosixPath

KINDS = (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.Return, ast.Expr, ast.Raise, ast.Delete)
TEST_DIR = re.compile(r"^(testing|__tests__|fixtures|testdata|e2e|(.*[_-])?tests?([_-].*)?)$", re.IGNORECASE)
SIDE_DIR = re.compile(r"^(docs?|examples?|samples?|benchmarks?|migrations|alembic|_?generated)$", re.IGNORECASE)
TEST_FILE = re.compile(r"^(test_.*|.*_tests?|tests|conftest)$")
SIDE_FILE = re.compile(r"^(setup|noxfile|_?version|.*_pb2(_grpc)?)$")
QUIET = re.compile(r"(^|_)(log|logs|logger|logging|console|warnings|stdout|stderr|metrics|statsd|telemetry)$", re.IGNORECASE)


def is_test_support(path):
    p = PurePosixPath(path)
    return any(TEST_DIR.match(x) for x in p.parts[:-1]) or (p.suffix == ".py" and bool(TEST_FILE.match(p.stem)))


def is_source(path):
    """Product code: Python that is not a test, a helper for tests, documentation, or generated."""
    p = PurePosixPath(path)
    side = any(SIDE_DIR.match(x) for x in p.parts[:-1]) or SIDE_FILE.match(p.stem)
    return p.suffix == ".py" and not is_test_support(path) and not side


def added_lines(diff):
    """{path: line numbers} from the output of `git diff -U0 -w -M`."""
    out, path = {}, None
    for line in diff.split("\n"):
        if line.startswith("+++ "):
            path = line[6:].rstrip("\t") if line.startswith("+++ b/") else None
        m = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)
        if m and path:
            start = int(m[1])
            out.setdefault(path, set()).update(range(start, start + int(m[2] or 1)))
    return out


def is_quiet_call(node):
    """Logging, printing and metrics. No test is expected to check those."""
    names, func = [], node.func
    last = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
    while not isinstance(func, ast.Name):
        if isinstance(func, ast.Attribute):
            names.append(func.attr)
            func = func.value
        elif isinstance(func, ast.Call):
            func = func.func
        elif isinstance(func, ast.Subscript):
            func = func.value
        else:
            break
    names = names[1:] + ([func.id] if isinstance(func, ast.Name) and func is not node.func else [])
    return bool(re.fullmatch(r"p?print|s?echo|_*log(_(debug|info|warn|warning|error|exception))?", last)) or any(
        QUIET.search(n) for n in names
    )


def is_set_up_for_quiet(value):
    """`logger = logging.getLogger(__name__)` and `T = TypeVar("T")`: only logging or type hints use them."""
    func = value.func if isinstance(value, ast.Call) else None
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
    return name in {"getLogger", "get_logger", "TypeVar", "ParamSpec", "TypeVarTuple", "NewType"}


def is_constant(node, *values):
    return isinstance(node, ast.Constant) and any(node.value is v for v in values)


def says_nothing(node):
    """True for statements whose removal no test could be expected to notice."""
    if isinstance(node, ast.Return):
        return node.value is None or is_constant(node.value, None, False)
    if isinstance(node, (ast.Assign, ast.AnnAssign)):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        dunder = all(isinstance(t, ast.Name) and re.fullmatch(r"__\w+__", t.id) for t in targets)
        return node.value is None or is_constant(node.value, None) or dunder or is_set_up_for_quiet(node.value)
    if isinstance(node, ast.Expr):
        value = node.value.value if isinstance(node.value, ast.Await) else node.value
        return isinstance(value, ast.Constant) or (isinstance(value, ast.Call) and is_quiet_call(value))
    return False


def simple_statements(text):
    """(node, inside an except block) for each simple statement that has its line to itself."""
    found, per_line = [], Counter()

    def walk(node, handler):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.If) and "TYPE_CHECKING" in ast.dump(child.test):
                continue
            if isinstance(child, ast.stmt):
                per_line[child.lineno] += 1
                if isinstance(child, KINDS):
                    found.append((child, handler))
            walk(child, handler or isinstance(child, ast.ExceptHandler))

    walk(ast.parse(text), False)
    return [(n, h) for n, h in found if per_line[n.lineno] == 1]


def copies(texts):
    """How often each statement appears, ignoring layout. Tells new code from moved code."""
    out = Counter()
    for text in texts:
        try:
            out.update(ast.unparse(n) for n, _ in simple_statements(text))
        except (SyntaxError, ValueError):
            continue
    return out


def candidates(diff, now, before):
    """Statements this change wrote. `now` and `before` map the changed source files to their text.

    Returns [(path, first line, last line, column, kind, inside an except block)].
    """
    added, new, old = added_lines(diff), copies(now.values()), copies(before.values())
    out = []
    for path in sorted(now):
        try:
            found = simple_statements(now[path])
        except (SyntaxError, ValueError):
            continue
        for n, handler in found:
            span, text = range(n.lineno, n.end_lineno + 1), ast.unparse(n)
            if added.get(path, set()).issuperset(span) and not says_nothing(n) and new[text] > old[text]:
                out.append((path, n.lineno, n.end_lineno, n.col_offset, type(n).__name__, handler))
    return out


def replace(text, statement, new):
    """The file with one statement replaced, every other line where it was. None if it cannot be."""
    _, first, last, column, *_ = statement
    lines = text.split("\n")
    indent = lines[first - 1].encode()[:column].decode()
    if indent.strip():
        return None
    out = "\n".join([*lines[: first - 1], indent + new, *[""] * (last - first), *lines[last:]])
    try:
        ast.parse(out)
    except SyntaxError:
        return None
    return out


def git(*args, missing=None):
    p = subprocess.run(["git", "-c", "core.quotepath=false", *args], capture_output=True, check=False)
    if p.returncode and missing is None:
        sys.exit(f"git {args[0]} failed: {p.stderr.decode(errors='replace').strip()}")
    return missing if p.returncode else p.stdout.decode(errors="replace")


def readable(path):
    """The text of a source file, or None with a note when this Python cannot read it."""
    try:
        text = Path(path).read_bytes().decode()
        ast.parse(text)
        return text
    except (SyntaxError, ValueError):
        print(f"skipping {path}: not plain UTF-8, or not valid for this version of Python")
        return None


def your_lines(base):
    """Every statement the branch wrote, in the repository the script runs in."""
    plain = ("--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/")
    diff = git("diff", "-U0", "-w", "-M", *plain, base, "HEAD")
    paths = [p for p in git("diff", "--no-renames", "--name-only", base, "HEAD").splitlines() if is_source(p)]
    now = {p: text for p in paths if Path(p).is_file() and not Path(p).is_symlink() and (text := readable(p)) is not None}
    return candidates(diff, now, {p: git("show", f"{base}:{p}", missing="") for p in paths})


def tests_pass(command, folder, seconds):
    """True, False, or None when the time ran out."""
    # Two edits within a second can share a size and a time stamp, which makes Python reuse stale bytecode.
    env, quiet = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, subprocess.DEVNULL
    try:
        p = subprocess.Popen(command, cwd=folder, env=env, stdout=quiet, stderr=quiet, start_new_session=True)
    except OSError as e:
        sys.exit(f"Could not run {command[0]!r}: {e.strerror}. Write the command after -- as you would type it, without quotes around all of it.")
    try:
        STOP.waiting = True
        if STOP.asked:
            STOP.now()
        return p.wait(seconds) == 0
    except subprocess.TimeoutExpired:
        return None
    finally:
        STOP.waiting = False
        stop(p)


class STOP:
    """Ctrl+C ends a test run at once. While a file is being written it waits, so no file is left half written."""

    asked = waiting = False

    @classmethod
    def now(cls):
        cls.waiting = False
        sys.exit("\nStopped. Your files are as they were.")

    @classmethod
    def on_signal(cls, *_):
        cls.asked = True
        if cls.waiting:
            cls.now()


def stop(process):
    """End the test command and whatever it started."""
    if hasattr(os, "killpg"):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    elif process.poll() is None:
        process.kill()
    process.wait()


def with_changes(changes, check):
    """Write {path: new bytes}, run check(), then put the old bytes back.

    A file that somebody else saved in the meantime is left as it is.
    """
    before = {path: path.read_bytes() for path in changes}
    try:
        for path, new in changes.items():
            path.write_bytes(new)
        return check()
    finally:
        touched = [path for path, new in changes.items() if path.exists() and path.read_bytes() not in (new, before[path])]
        for path in before.keys() - set(touched):
            path.write_bytes(before[path])
        if touched:
            names = ", ".join(map(str, touched))
            sys.exit(f"\nStopped: {names} was saved by something else during a test run. That version is kept, and code can be missing from it. Compare it with `git diff`.")


def without(statement):
    """The file with `pass` in place of the statement, or None where that is not possible."""
    return replace(Path(statement[0]).read_bytes().decode(), statement, "pass")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="origin/main", help="branch to compare with (default: origin/main)")
    ap.add_argument("--max", type=int, default=20, help="lines to try, picked at random (default: 20)")
    ap.add_argument("--seed", type=int, help="pick the same lines again")
    ap.add_argument("--timeout", type=int, default=600, help="seconds per test run (default: 600)")
    ap.add_argument("command", nargs="+", help="your test command, after --")
    a = ap.parse_args()
    if a.max < 1:
        ap.error("--max needs to be 1 or more")
    for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), STOP.on_signal)
    started_in = Path.cwd()
    os.chdir(git("rev-parse", "--show-toplevel").strip())
    if git("status", "--porcelain", "--untracked-files=no").strip():
        sys.exit("Commit or stash your changes first. This script edits files and puts them back.")

    def check():
        return tests_pass(a.command, started_in, a.timeout)

    base = git("merge-base", a.base, "HEAD", missing="").strip()
    if not base:
        sys.exit(f"git finds no common start for {a.base} and this branch. Name another branch, for example --base main")
    pool = your_lines(base)
    if not pool:
        sys.exit("No Python statements to try on this branch. Tests, docs, examples and folders named like them are left out.")
    print("Running your tests as they are.", flush=True)
    passed = check()
    if passed is None:
        sys.exit(f"Your tests did not finish within {a.timeout} seconds. Give them longer with --timeout, or name fewer tests.")
    if not passed:
        sys.exit("Your tests do not pass as they are, so nothing can be learned from taking a line out. Run this to see why:\n  " + shlex.join(a.command))
    broken = b"raise RuntimeError('delete_a_line.py broke this file on purpose')\n"
    print("Running them again with every file you changed broken. They should fail.", flush=True)
    if with_changes({Path(s[0]): broken for s in pool}, check):
        sys.exit(
            "Your tests still pass when every file you changed is broken. Either they never load that code,\n"
            "or they use an installed copy of it. In that case try `pip install -e .` first."
        )
    seed = random.randrange(10000) if a.seed is None else a.seed
    random.Random(seed).shuffle(pool)
    picked = list(islice((s for s in pool if without(s)), a.max))
    if not picked:
        sys.exit("None of your lines can be taken out alone. Each one shares its line with other code.")
    print(f"Trying {len(picked)} of {len(pool)} lines, one test run each. (--seed {seed})\n", flush=True)
    tried = missed = late = 0
    for statement in sorted(picked):
        path = Path(statement[0])
        text = path.read_bytes().decode()
        passed = with_changes({path: without(statement).encode()}, check)
        tried, missed, late = tried + 1, missed + (passed is True), late + (passed is None)
        answer = {True: "NOT NOTICED", False: "noticed", None: "timed out"}[passed]
        code = text.split("\n")[statement[1] - 1].strip()
        print(f"{answer:<11}  {path}:{statement[1]}  {code[:90]}", flush=True)
    print(f"\nYour tests still pass without {missed} of the {tried} lines tried.")
    if late:
        print(f"{late} ran longer than {a.timeout} seconds, so there is no answer for those.")


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="replace")
    try:
        main()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)
