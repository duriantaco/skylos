"""Runs inside the sandbox: do a pull request's own tests notice when its fix is removed?

Two phases, so the network can be cut between them:
  install URL BASE HEAD CUTOFF   fetch both trees, build an environment (network on)
  test                           run the tests on both versions (network off)

`fixed` is the pull request as merged. `unfixed` keeps every test and test-support
file from the pull request and puts every other changed file back to the merge base.
Only tests the pull request added or edited are judged.
"""

import ast
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

from pip._vendor.packaging.specifiers import InvalidSpecifier, SpecifierSet

sys.path.insert(0, "/study")
from common import is_py_test, is_tool_config
from delete_a_line import is_test_support

HOME = Path.home()
REPO, VENV = HOME / "repo", HOME / "venv"
PY = VENV / "bin/python"
MAX_MB = 1500
SCRATCH = [Path(x) for x in os.environ.get("STUDY_SCRATCH", "/tmp:/var/tmp:/dev/shm").split(":")]
PACKAGE_OF = {
    "yaml": "pyyaml", "PIL": "pillow", "cv2": "opencv-python-headless", "sklearn": "scikit-learn", "bs4": "beautifulsoup4",
    "dateutil": "python-dateutil", "attr": "attrs", "dotenv": "python-dotenv", "jwt": "pyjwt", "Crypto": "pycryptodome",
    "serial": "pyserial", "skimage": "scikit-image", "git": "gitpython", "pkg_resources": "setuptools<80",
}  # fmt: skip
RUN_HOME, RUN_TMP = Path(f"/tmp/study-home-{HOME.name}"), Path(f"/tmp/study-tmp-{HOME.name}")
EXTRAS = re.compile(r"^(test|tests|testing|dev|develop|development|ci|all|unittest|pytest)$", re.I)
REQS = re.compile(r"(^|/)(requirements[\w.-]*|(test|dev)[\w-]*requirements)\.(txt|in)$", re.I)
NOT_REQS = re.compile(r"doc|gpu|cuda|train|lint|deploy|benchmark|example", re.I)
PLUGINS = ["pytest", "pytest-asyncio", "pytest-mock", "pytest-timeout", "anyio"]


class TooBig(Exception):
    """The project and its packages need more disk than one container may use."""


def used_mb():
    p = subprocess.run(["du", "-sm", str(HOME)], capture_output=True, text=True)
    return int(p.stdout.split()[0]) if p.stdout else 0


def sh(*cmd, timeout=600, env=None, cwd=REPO, watch=False):
    with tempfile.TemporaryFile("w+", errors="replace") as out:
        p = subprocess.Popen(
            [str(c) for c in cmd], cwd=cwd, stdout=out, stderr=subprocess.STDOUT,
            env={**os.environ, "UV_NO_CONFIG": "1", **(env or {})}, start_new_session=True,
        )  # fmt: skip
        end = time.time() + timeout
        while True:
            try:
                left = max(0.1, end - time.time())
                p.wait(min(4, left) if watch else left)
                break
            except subprocess.TimeoutExpired:
                big = watch and used_mb() > MAX_MB
                if big or time.time() >= end:
                    os.killpg(p.pid, signal.SIGKILL)
                    p.wait()
                    if big:
                        raise TooBig from None
                    return "timeout", ""
        out.seek(0)
        return p.returncode, out.read()


def git(*args):
    return sh("git", "-c", "core.quotepath=false", *args)


def must_git(*args):
    """For a step the answer depends on. If it fails there is no answer, instead of a wrong one."""
    code, text = git(*args)
    if code != 0:
        raise RuntimeError(f"git {args[0]} failed: {text[-300:]}")


def changes(base, head):
    _, text = git("diff", "--no-renames", "--name-status", base, head)
    return [line.split("\t") for line in text.splitlines() if "\t" in line]


def requires_python(root):
    text = ""
    for name in ("pyproject.toml", "setup.py", "setup.cfg"):
        if (root / name).exists():
            text += (root / name).read_text(errors="replace")
    m = re.search(r"(?:requires-python|python_requires)\s*=\s*[\"']?([^\"'\n]+)", text)
    try:
        return SpecifierSet(m[1].strip()) if m else SpecifierSet()
    except InvalidSpecifier:
        return SpecifierSet()


def pick_python(root):
    order = os.environ.get("STUDY_PYTHONS", "3.13 3.12 3.14 3.10").split()
    allowed = requires_python(root)
    return next((v for v in order if allowed.contains(f"{v}.9")), order[0])


def project_roots(tests):
    """The repository root, then the nearest package folder above each test file."""
    roots = [REPO]
    for path in tests:
        for parent in (REPO / path).parents:
            if parent == REPO:
                break
            if any((parent / f).exists() for f in ("pyproject.toml", "setup.py", "requirements.txt")):
                roots.append(parent)
                break
    return list(dict.fromkeys(roots))[:4]


def read_project(root):
    """Declared dependencies: (main, extras by name, groups by name), as requirement strings."""
    try:
        data = tomllib.loads((root / "pyproject.toml").read_text())
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError):
        return [], {}, {}
    project, tool = data.get("project", {}), data.get("tool", {})
    poetry = tool.get("poetry", {})
    main = list(project.get("dependencies", [])) + [d for d in poetry.get("dependencies", {}) if d != "python"]
    extras = dict(project.get("optional-dependencies", {}))
    groups = {g: [d for d in v if isinstance(d, str)] for g, v in data.get("dependency-groups", {}).items()}
    groups |= {g: [d for d in v.get("dependencies", {}) if d != "python"] for g, v in poetry.get("group", {}).items()}
    groups["poetry-dev"] = list(poetry.get("dev-dependencies", {}))
    groups["uv-dev"] = list(tool.get("uv", {}).get("dev-dependencies", []))
    keep = {k: v for k, v in groups.items() if EXTRAS.match(k) or k in ("poetry-dev", "uv-dev")}
    return main, {k: v for k, v in extras.items() if EXTRAS.match(k)}, keep


def install(url, base, head, cutoff):
    REPO.mkdir()
    git("init", "-q")
    git("remote", "add", "origin", url)
    code, text = git("fetch", "-q", "--depth", "1", "origin", base, head)
    if code != 0:
        return {"stage": "fetch", "log": text[-800:]}
    _, tests, touched = touched_tests(base, head)
    if not touched:
        return {"stage": "no_new_tests"}
    git("checkout", "-q", head)
    roots, log = project_roots(tests), []
    python = pick_python(roots[-1])
    code, text = sh("uv", "venv", "-q", "--python", python, VENV, cwd=HOME)
    if code != 0:
        return {"stage": "venv", "log": text[-800:]}
    started = time.time()

    def pip(*args, cwd=REPO):
        if time.time() - started > 600:
            log.append("install budget used up")
            return False
        code, text = sh(
            "uv", "pip", "install", "--python", PY, "--exclude-newer", cutoff, "--torch-backend", "cpu",
            *args, timeout=300, cwd=cwd, watch=True,
        )  # fmt: skip
        log.append(f"$ pip install {' '.join(map(str, args))[:200]} -> {code}\n{text[-400:] if code else ''}")
        return code == 0

    def each(specs, cwd):
        """All together, or one by one so that a single unbuildable package does not lose the rest."""
        specs = [s for s in specs if s]
        if specs and not pip(*specs, cwd=cwd):
            for spec in specs[:80]:
                pip(spec, cwd=cwd)

    pip(*PLUGINS)
    for root in reversed(roots):
        main, extras, groups = read_project(root)
        if (root / "pyproject.toml").exists() or (root / "setup.py").exists():
            if not pip("-e", f".[{','.join(extras)}]" if extras else ".", cwd=root):
                each(main, root)
                for specs in extras.values():
                    each(specs, root)
                pip("--no-deps", "-e", ".", cwd=root)
        for specs in groups.values():
            each(specs, root)
        for r in sorted(f for f in root.rglob("*") if f.is_file() and len(f.relative_to(root).parts) <= 2):
            name = str(r.relative_to(root))
            if REQS.search(name) and not NOT_REQS.search(name) and not pip("-r", r, cwd=root):
                lines = [x.split(" #")[0].strip() for x in r.read_text(errors="replace").splitlines()]
                each([x for x in lines if x and x[0] not in "#-"], root)
    pip(*PLUGINS)
    git("add", "-u")
    tried = set()
    while len(tried) < 15:
        found = re.findall(r"No module named '([^'.]+)", pytest(tests, "collect", "plain", 90, "--collect-only")["tail"])
        missing = [m for m in dict.fromkeys(found) if m not in tried]
        if not missing:
            break
        tried.update(missing)
        for module in missing:
            pip(PACKAGE_OF.get(module, module))
    return {"stage": "ok", "python": python, "log": "\n".join(log)[-6000:]}


def functions(source):
    """Test functions in a file: {"Class::name" or "name": normalised body}."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return {}
    out = {}

    def walk(node, prefix):
        for child in getattr(node, "body", []):
            if isinstance(child, ast.ClassDef):
                walk(child, prefix + child.name + "::")
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) and child.name.startswith("test"):
                out[prefix + child.name] = ast.dump(child)

    walk(tree, "")
    return out


def untracked():
    return set(git("ls-files", "-o")[1].splitlines())


def around():
    """What is in the machine's shared temporary folders."""
    return {path for folder in SCRATCH if folder.is_dir() for path in folder.iterdir()}


def tidy(before, outside):
    """Undo what a test run left behind, so that no run can influence the next."""
    for target in [REPO / path for path in untracked() - before] + sorted(around() - outside):
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target, ignore_errors=True)
        else:
            target.unlink(missing_ok=True)
    code, text = git("diff", "--name-only")
    if code != 0:
        raise RuntimeError(f"git diff failed: {text[-300:]}")
    changed = text.splitlines()
    if changed:
        must_git("checkout", "-q", "--", *changed)


def answered(run):
    """False when pytest ran out of time or was killed: that is not a test result."""
    return run["answered"]


def pytest(files, label, mode, seconds=300, *extra):
    before, outside, started = untracked(), around(), time.time()
    for folder in (RUN_HOME, RUN_TMP):
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
    run = pytest_once(files, label, mode, seconds, *extra)
    tidy(before, outside)
    return run | {"seconds": round(time.time() - started, 1)}


def pytest_once(files, label, mode, seconds, *extra):
    roots = project_roots(files)
    cwd = roots[1] if len(roots) == 2 and all((REPO / f).is_relative_to(roots[1]) for f in files) else REPO
    prefix = cwd.relative_to(REPO)
    xml = HOME / f"{label}.xml"
    xml.unlink(missing_ok=True)
    options = ["-o", "addopts="] if mode == "plain" else []
    code, text = sh(
        PY, "-m", "pytest", *[(REPO / f).relative_to(cwd) for f in files], "-q", "--tb=short", *options, *extra,
        "-p", "no:cacheprovider", "--timeout=60", f"--rootdir={cwd}", f"--junitxml={xml}",
        "-o", "junit_family=xunit1", timeout=seconds, cwd=cwd,
        env={"PYTHONDONTWRITEBYTECODE": "1", "CI": "1", "HOME": str(RUN_HOME), "TMPDIR": str(RUN_TMP), "PYTHONPATH": f"{cwd}:{cwd / 'src'}:{REPO}"},
    )  # fmt: skip
    results, errors = {}, []
    if xml.exists():
        for case in ET.parse(xml).getroot().iter("testcase"):
            bad = case.find("failure") if case.find("failure") is not None else case.find("error")
            state = "passed"
            skip = case.find("skipped")
            if skip is not None:
                state = "xfail" if skip.get("type") == "pytest.xfail" else "skipped"
            elif bad is not None:
                state = "failed" if bad.tag == "failure" else "error"
            message = (bad.get("message") or "")[:300] if bad is not None else ""
            name = re.sub(r"\[.*", "", case.get("name", ""))
            file = case.get("file")
            if not file:
                errors.append(message or case.get("name", ""))
                continue
            stem = ".".join(Path(file).with_suffix("").parts)
            inner = case.get("classname", "")
            inner = inner[len(stem) :].strip(".") if inner.startswith(stem) else ""
            test = f"{prefix / file}::{inner.replace('.', '::') + '::' if inner else ''}{name}"
            results.setdefault(test, []).append([state, message])
    return {"exit": code, "answered": xml.exists() or (isinstance(code, int) and code > 0), "results": results, "collect_errors": errors, "tail": text[-2500:]}


def merge(cases):
    states = {s for s, _ in cases}
    for s in ("error", "failed", "passed"):
        if s in states:
            return s
    return "skipped"


def touched_tests(base, head):
    changed = changes(base, head)
    tests = [p for s, p in changed if is_py_test(p) and s != "D"]
    touched = {}
    for path in tests:
        now = functions(git("show", f"{head}:{path}")[1])
        code, old = git("show", f"{base}:{path}")
        before = functions(old) if code == 0 else {}
        for name, body in now.items():
            if before.get(name) != body:
                touched[f"{path}::{name}"] = "edited" if name in before else "added"
    return changed, tests, touched


def state(run, test):
    if not answered(run):
        return "no answer"
    return merge(run["results"][test]) if test in run["results"] else "absent"


def take_back(changed, base):
    """Put every changed file that is neither a test nor a test setting back to the merge base."""
    reverted = [(s, p) for s, p in changed if not is_test_support(p) and not is_tool_config(p)]
    for status, path in reverted:
        if status == "A":
            must_git("rm", "-q", "-f", "--", path)
        else:
            must_git("checkout", "-q", base, "--", path)
    return [p for _, p in reverted]


def judge(base, head):
    changed, tests, touched = touched_tests(base, head)
    row = {"touched": touched, "test_files": tests, "new_test_files": [p for s, p in changed if s == "A" and p in tests]}
    tries = {}
    for mode in ("plain", "project options"):
        tries[mode] = pytest(tests, "fixed-1", mode)
        if all(state(tries[mode], t) == "passed" for t in touched):
            break
    mode = max(tries, key=lambda m: sum(state(tries[m], t) == "passed" for t in touched))
    runs = {"fixed": [tries[mode], pytest(tests, "fixed-2", mode)]}
    row |= {"mode": mode, "runs": runs}
    good = [t for t in touched if all(state(r, t) == "passed" for r in runs["fixed"])]
    row |= {"passing_with_fix": good, "all_touched_pass": len(good) == len(touched)}
    if not good:
        return row | {"verdict": "NOT_RUNNABLE"}
    row["reverted"] = reverted = take_back(changed, base)
    runs["unfixed"] = [pytest(tests, "unfixed-1", mode), pytest(tests, "unfixed-2", mode)]
    outcome = {}
    for t in good:
        first, second = (state(r, t) for r in runs["unfixed"])
        outcome[t] = first if first == second else "flaky"
    row["without_fix"] = outcome
    passed = {
        t for t in runs["fixed"][0]["results"]
        if t not in touched and all(state(r, t) == "passed" for r in runs["fixed"])
    }  # fmt: skip
    row["older_tests_that_noticed"] = sorted(
        t for t in passed if all(state(r, t) in ("failed", "error", "absent") for r in runs["unfixed"])
    )
    if any(s in ("failed", "error", "absent") for s in outcome.values()):
        verdict = "CAUGHT"
    elif all(s == "passed" for s in outcome.values()):
        verdict = "SURVIVED"
    else:
        verdict = "UNCLEAR"
    if verdict == "SURVIVED":
        row["loads_changed_code"] = loads_changed_code(head, reverted, tests, good, mode)
    return row | {"verdict": verdict}


def restore(head, paths):
    for path in paths:
        if git("checkout", "-q", head, "--", path)[0] != 0:
            must_git("rm", "-q", "-f", "--ignore-unmatch", "--", path)


def loads_changed_code(head, reverted, tests, good, mode):
    """Break each changed source file on purpose. A test that never notices never loaded it.

    Guards against judging an installed copy of the package instead of the repository's files.
    """
    seen = {}
    restore(head, reverted)
    for path in [p for p in reverted if p.endswith(".py") and (REPO / p).exists()][:4]:
        (REPO / path).write_text("raise RuntimeError('agent-prs: changed file loaded')\n")
        run = pytest(tests, "sabotage", mode)
        seen[path] = sorted(t for t in good if state(run, t) != "passed")
    return seen


if __name__ == "__main__":
    if sys.argv[1] == "install":
        try:
            setup = install(*sys.argv[2:6])
        except TooBig:
            setup = {"stage": "too_big"}
        print("\nRESULT " + json.dumps(setup))
    else:
        answer = judge(sys.argv[2], sys.argv[3])
        (HOME / "judged.json").write_text(json.dumps(answer))
        print("\nRESULT " + json.dumps(answer))
