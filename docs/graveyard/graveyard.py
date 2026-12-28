# /// script
# requires-python = ">=3.11"
# dependencies = ["skylos>=5.13.0"]
# ///
"""A graveyard for the dead code in your repository.

    uv run --no-config https://raw.githubusercontent.com/duriantaco/skylos/launch/agent-pr-study/docs/graveyard/graveyard.py

Skylos finds functions and classes that nothing uses. Your Git history says when each one
was written and when the last line that used it went away. You get tombstones in the
terminal and a page, graveyard.html, that you can open and share.

This script reads your code. It does not run or change it, and nothing is uploaded. The page is the
only new file. uv itself starts the Python in a .venv folder when it finds one, so for a repository
you do not trust, stay outside it and give the path:

    uv run --no-config https://raw.githubusercontent.com/duriantaco/skylos/launch/agent-pr-study/docs/graveyard/graveyard.py path/to/repo
"""

import sys

if __name__ == "__main__":
    sys.path.pop(0)  # so that a file next to this one, such as html.py, is not imported by mistake

import argparse
import ast
import datetime as dt
import html
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import tokenize
import tomllib
import warnings
from pathlib import Path

warnings.simplefilter("ignore", SyntaxWarning)  # Python has opinions about the code it reads for us

CODE = (
    "py pyi pyx js jsx ts tsx mjs cjs vue svelte go java kt rs php rb cs swift dart scala "
    "html j2 jinja jinja2 toml cfg ini yml yaml sh bash ps1 bat mk mts cts"
).split()
TEST = re.compile(r"(^|/)(tests?|testing|__tests__|spec)/|(^|/)(test_[^/]*|conftest)\.py$|_test\.\w+$|\.(test|spec)\.\w+$")
TESTLIKE = re.compile(r"(^|/)[\w-]+[_-]tests?/", re.I)  # typing_tests/, integration-tests/
SAMPLES = r"examples?|samples?|snippets?|demos?|fixtures?|testdata|evals?"
THIRD = r"_?vendor(ed)?|third[_-]?party|3rdparty|node_modules|site-packages"
VENDORED = re.compile(rf"(^|/)({THIRD})/", re.I)
SAMPLE = re.compile(rf"(^|/)({SAMPLES})/", re.I)
WORD = re.compile(r"\w+")
ASIDE = re.compile(rf"tests?|testing|__tests__|docs?|{THIRD}|{SAMPLES}", re.I)
HASH = "py pyi pyx rb".split()
MARKUP = "html vue svelte j2 jinja jinja2".split()
SHELL = "sh bash ps1 bat mk yml yaml toml cfg ini".split()  # config files have shell commands in them
MADE_BY = '<meta name="generator" content="Skylos graveyard">'
DEFINES = r"(?:\b(?:def|class|function|func|fn|const|let|var|interface|type|enum|struct|trait)\s+(?:\([^)]*\)\s*)?{n}\b)|(?:^\s*{n}\s*(?::[^=]+)?=[^=])"


# Names that a platform looks up: pytest hooks, Jupyter's _repr_html_, AWS Lambda and WSGI servers, Ansible, Hugging Face, Google Apps Script, GDB printers, Falcon, Django and Scrapy middleware
PLATFORM = re.compile(
    r"pytest_\w+|_\w+_|(lambda_)?handler|application|(Filter|Test|Vars)Module|EndpointHandler|on(Open|Edit|Install|SelectionChange|FormSubmit)|do(Get|Post)"
    r"|to_string|children|display_hint"
    r"|process_(request|resource|response|startup|shutdown|view|exception|template_response|item|spider_\w+)(_ws)?(_async)?"
)
SIGNATURES = (["event", "context"], ["environ", "start_response"])  # AWS Lambda and WSGI, whatever the function is called
ROUTED = re.compile(r"(^|/)(pages|routes|app|screens|functions|api)/")
KEPT = re.compile(r"\btests?\b|compat|deprecat|legacy|\bold\b|\bexternal|\bplugins?\b|\bkept (only )?(for|so|to)\b|\b(do not|don.t|never) (remove|delete)\b", re.I)


def program(name):
    """A program from PATH, and never one from the current folder, where Windows looks first."""
    name += ".exe" if os.name == "nt" else ""
    hits = (shutil.which(os.path.join(folder, name)) for folder in os.get_exec_path() if os.path.isabs(folder))
    return next(filter(None, hits), None)


GIT = [program("git") or "git", "-c", "core.fsmonitor=false"]


def git(root, *args):
    p = subprocess.run([*GIT, "-C", str(root), *args], capture_output=True)
    if p.returncode not in (0, 1):
        sys.exit("git: " + p.stderr.decode("utf8", "replace").strip()[:300])
    return p.stdout.decode("utf8", "replace")


def scan(root, folder="."):
    """Functions and classes that Skylos calls unused, outside test folders."""
    here = Path(sys.executable).with_name("skylos.exe" if os.name == "nt" else "skylos")
    tool = str(here) if here.exists() else program("skylos")
    if not tool:
        sys.exit("Skylos is not installed. Run this file with `uv run`, or `pip install skylos` first.")
    # Tests, docs, samples and vendored folders are left out of the scan, which saves a lot of time.
    # Whatever they name still counts later, when every line of the repository is searched.
    folders = {part for path in git(root, "ls-files").splitlines() for part in path.split("/")[:-1]}
    skip = [arg for f in sorted(folders) if ASIDE.fullmatch(f) for arg in ("--exclude", f)]
    # No custom rules from Skylos Cloud and no version lookup, even for people who are logged in.
    quiet = {**os.environ, "SKYLOS_CUSTOM_RULES": "[]", "SKYLOS_NO_TELEMETRY": "1"}
    with tempfile.TemporaryFile() as answer, tempfile.TemporaryFile() as notes:
        started, said = time.monotonic(), 0
        with subprocess.Popen([tool, folder, "--format", "json", "--no-upload", *skip], cwd=root, env=quiet, stdout=answer, stderr=notes) as p:
            while p.poll() is None:
                time.sleep(0.2)
                if time.monotonic() - started > said + 20:
                    said += 20
                    print(f"  still reading the code, {said} seconds", file=sys.stderr)
        answer.seek(0)
        notes.seek(0)
        text = answer.read().decode("utf8", "replace")
        try:
            found = json.loads(text[text.index("{") :])
        except ValueError:
            sys.exit("Skylos gave no result. On a big project it can run out of memory, so try one folder, such as src/.\n" + notes.read().decode("utf8", "replace")[-600:])
    out = []
    for kind in ("unused_functions", "unused_classes"):
        for item in found.get(kind) or []:
            path = os.path.relpath(os.path.realpath(os.path.join(root, item["file"])), root)
            name = (item.get("simple_name") or item["name"]).split(".")[-1]
            if path.startswith("..") or any(rx.search(path) for rx in (TEST, TESTLIKE, VENDORED, SAMPLE)) or not re.fullmatch(r"\w+", name):
                continue
            out.append({"name": name, "path": path, "line": item["line"], "kind": item.get("type", "function")})
    return out


def language(path):
    name = path.rsplit("/", 1)[-1]
    return "mk" if name in ("Makefile", "makefile", "GNUmakefile") else name.rsplit(".", 1)[-1]


def without_comment(line, path):
    """The line up to its comment. A # or // inside quotes stays."""
    kind, text = language(path), line.lstrip()
    if kind in SHELL:
        return line  # ${#name} is no comment, and only a shell can tell. So any mention counts as use
    hashes = kind in HASH
    if text.startswith("#" if hashes else ("//", "/*", "*", "<!--")):
        return ""
    if kind in MARKUP:
        return line
    mark, quote, skip = "#" if hashes else "//", None, False
    for i, ch in enumerate(line):
        if skip:
            skip = False
        elif ch == "\\":
            skip = True
        elif quote:
            quote = None if ch == quote else quote
        elif ch in "'\"`":
            quote = ch
        elif line.startswith(mark, i) and line[i - 1] in " \t;,{}()[]":
            return line[:i]
    return line


def comment_lines(source):
    """The lines of a Python file that really have a comment, which a # inside a long string is not."""
    try:
        return {t.start[0] for t in tokenize.generate_tokens(io.StringIO(source).readline) if t.type == tokenize.COMMENT}
    except (tokenize.TokenError, SyntaxError, ValueError):
        return set()


class Names:
    """Tells the line that defines a name from a line that uses it."""

    def __init__(self, names):
        self.all = set(names)
        self.defines = {n: re.compile(DEFINES.format(n=re.escape(n))) for n in names}

    def inside(self, text):
        return self.all.intersection(WORD.findall(text))

    def read(self, line, path):
        if not self.inside(line):
            return
        line = without_comment(line, path)
        for name in self.inside(line):
            if VENDORED.search(path):
                yield name, "vendored"  # a copy of somebody else's code, with a life of its own
            elif self.defines[name].search(line):
                yield name, "defs"
            else:
                yield name, "tests" if TEST.search(path) else "uses"


def count_now(root, graves):
    """How many lines define and use each name today, whether any other kind of file names it, and which files are pages like ours.

    Docs, C sources, notebooks, shell scripts: a name that shows up there may be public or be
    called from there, so it gets no stone."""
    names = Names({g["name"] for g in graves})
    now = {g["name"]: dict.fromkeys(("defs", "uses", "tests", "vendored"), 0) for g in graves}
    elsewhere, pages = set(), []
    own = set(git(root, "ls-files", "-z").split("\0"))
    for path in own | set(git(root, "ls-files", "--recurse-submodules", "-z").split("\0")):
        file = Path(root) / path
        if not path or file.is_symlink() or not file.is_file():
            continue
        text = file.read_bytes()
        if text[:2] in (b"\xff\xfe", b"\xfe\xff"):
            text = text.decode("utf-16", "replace").encode()  # PowerShell likes to write these
        if b"\0" in text[:8000]:
            continue
        if MADE_BY.encode() in text[:2000]:
            pages.append(path)
            continue
        text = text.decode("utf8", "replace")
        found = names.inside(text)
        if not found:
            continue
        if language(path) not in CODE or path not in own:
            elsewhere |= found
            continue
        real = comment_lines(text) if path.endswith((".py", ".pyi")) else None
        for number, line in enumerate(text.split("\n"), 1):
            for name, what in names.read(line, path):
                now[name][what] += 1
            if real is not None and number not in real:
                elsewhere |= names.inside(line) - names.inside(without_comment(line, path))
    return now, elsewhere, pages


def lives(root, graves, pages=()):
    """Walk the history of the current branch once and keep count of every name."""
    names = Names({g["name"] for g in graves})
    count = {n: dict.fromkeys(("defs", "uses", "tests", "vendored"), 0) for n in names.defines}
    story = {n: {"born": None, "ever": False, "left": None, "copied": False} for n in count}
    cmd = [*GIT, "-C", str(root), "-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false", "-c", "diff.interHunkContext=0",
           "-c", "core.quotePath=false", "-c", "log.showSignature=false", "log", "--src-prefix=a/", "--dst-prefix=b/", "--first-parent", "-m", "-p", "-U0", "--no-renames", "--no-color",
           "--no-ext-diff", "--no-textconv", "--reverse", "--format=%x01%h|%cs|%s", "--", *(f"*.{ext}" for ext in CODE), "*akefile", ":(exclude,glob)**/graveyard.html",
           *(f":(exclude,literal){page}" for page in pages)]  # fmt: skip
    commit, path, touched, ours = None, {"-": "", "+": ""}, {}, set()

    def close():
        for name, before in touched.items():
            c, s = count[name], story[name]
            if c["defs"] and not before["defs"]:
                s.update(born=commit, left=None)
            if c["uses"] > 0:
                s["ever"], s["left"] = True, None
            elif before["uses"] > 0 and s["ever"]:
                s["left"] = commit
        touched.clear()

    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as p:
        for raw in p.stdout:
            line = raw.decode("utf8", "replace").rstrip("\r\n")
            if line[:1] == "\x01":
                close()
                commit = line[1:].split("|", 2)
            elif line[:4] in ("--- ", "+++ ") and (line[4:6] in ("a/", "b/") or line[4:] == "/dev/null"):
                path[line[0]] = line[6:].rstrip("\t")  # Git ends a path that has a space with a tab
            elif MADE_BY in line:
                ours.add(path.get(line[0]))  # an old page like the one we make: its names come after this line
            elif line[:1] in "+-" and line and path[line[0]] not in ours and names.inside(line):
                for name, what in names.read(line[1:], path[line[0]]):
                    touched.setdefault(name, dict(count[name]))
                    story[name]["copied"] |= what == "vendored"
                    count[name][what] += 1 if line[0] == "+" else -1
        close()
    return story, count


PLAIN_BASES = {"object", "Generic", "ABC", "Exception", "RuntimeError", "ValueError", "TypeError", "KeyError",
               "UserWarning", "Warning", "NamedTuple", "TypedDict", "Enum", "str", "int", "dict", "list", "tuple"}  # fmt: skip


def has_parent(cls):
    """A class with a parent can be found or called through it: plugins, commands, visitors."""
    for base in cls.bases:
        base = base.value if isinstance(base, ast.Subscript) else base
        if (base.attr if isinstance(base, ast.Attribute) else getattr(base, "id", "?")) not in PLAIN_BASES:
            return True
    return bool(cls.keywords)


def called_from_java(cls):
    """Py4J: a class with an inner class Java that names the interfaces it implements is called from Java."""
    return any(
        isinstance(n, ast.ClassDef) and n.name == "Java" and any(getattr(t, "id", "") == "implements" for x in n.body if isinstance(x, ast.Assign) for t in x.targets)
        for n in cls.body
    )


def looks_up_names(tree):
    """What the file can reach by a name it builds while it runs: (functions and classes, methods).

    globals()[word] can return anything in the file. getattr(thing, word) only returns what belongs
    to that thing, so it can reach a method, and a plain function only if the thing is a module."""
    anything = methods = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in ("modules", "import_module", "Fire"):  # fire.Fire() makes a command of everything
            anything = True
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in ("globals", "locals", "vars", "eval", "exec", "import_module", "__import__", "Fire"):
                anything = True
            if node.func.id == "getattr" and len(node.args) > 1 and not isinstance(node.args[1], ast.Constant):
                methods = True
    return anything, methods


ANY = "\0"


def pattern(node):
    """A string the code puts together, "do_" + word or f"do_{word}": do_ and then ANY."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else ANY
    if isinstance(node, ast.JoinedStr):
        return "".join(pattern(part) for part in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return pattern(node.left) + pattern(node.right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant):
        return re.sub(r"%\w", ANY, str(node.left.value))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        if isinstance(node.func.value, ast.Constant):
            return re.sub(r"\{[^{}]*\}", ANY, str(node.func.value.value))
    return ANY


def fits(name, text):
    if ANY not in text:
        return name == text
    first, *middle, last = text.split(ANY)
    at, end = len(first), len(name) - len(last)
    if at > end or not name.startswith(first) or not name.endswith(last):
        return False
    for part in middle:
        at = name.find(part, at, end)
        if at < 0:
            return False
        at += len(part)
    return True


def build_backends(root):
    """The module that pyproject.toml names as its build backend. pip calls the functions in it."""
    found = []
    for path in git(root, "ls-files", "-z", "--", "pyproject.toml", "*/pyproject.toml").split("\0"):
        try:
            backend = tomllib.loads((Path(root) / path).read_text("utf8")).get("build-system", {}).get("build-backend", "")
            found.append(str(backend).split(":")[0].replace(".", "/"))
        except (OSError, ValueError, AttributeError):
            continue
    return tuple(filter(None, found))


def built_names(root):
    """Patterns of the names that any Python file here builds and then looks up."""
    found = set()
    for path in git(root, "ls-files", "-z", "--", "*.py").split("\0"):
        file = Path(root) / path
        if not path or file.is_symlink() or not file.is_file():
            continue
        source = file.read_bytes()
        if not re.search(rb"\bgetattr\(|\bglobals\(|\bimport_module\b|\bhasattr\(|\b__dict__\b|\bvars\(", source):
            continue
        try:
            nodes = list(ast.walk(ast.parse(source)))
        except (SyntaxError, ValueError, RecursionError):
            continue
        for node in nodes:
            if isinstance(node, (ast.JoinedStr, ast.BinOp, ast.Call)):
                try:
                    text = pattern(node)
                except RecursionError:
                    continue
                fixed = text.replace(ANY, "")
                if re.fullmatch(r"\w+", fixed) and re.search(r"[A-Za-z_]{3}", fixed):
                    found.add(text)
    return found


def remark(root, grave):
    """The comments above a definition, next to it and inside it, and its first line."""
    path = grave["path"]
    lines = (Path(root) / path).read_text("utf8", "replace").splitlines()
    first = above = grave["line"] - 1
    if first >= len(lines):
        return "", ""
    while above > 0 and (not lines[above - 1].strip() or lines[above - 1].lstrip().startswith(("#", "//", "/*", "*"))):
        above -= 1
    body = lines[first : first + size(root, grave)]
    return "\n".join(lines[above:first] + [line[len(without_comment(line, path)) :] for line in body]), lines[first]


def reachable_some_other_way(root, grave, trees):
    """True when reading names cannot settle it. Such code gets no stone, dead or not."""
    path = grave["path"]
    said, line = remark(root, grave)
    if KEPT.search(said):
        return True  # a comment that talks about tests, old versions or old callers says why it is still there
    if not path.endswith((".py", ".pyi")):
        if grave["kind"] != "function":
            return True
        # A framework can look for a named export, such as loader. A default export is reached through its file, so
        # reading names only settles it when the file has the same name and is not in a folder that a router reads.
        exported = re.match(r"\s*export\s+(default\b)?", line)
        return bool(exported) and not (exported[1] and Path(path).stem == grave["name"] and not ROUTED.search(path))
    if path not in trees:
        try:
            tree = ast.parse((Path(root) / path).read_bytes())
        except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
            tree = None
        trees[path] = tree, *(looks_up_names(tree) if tree else (True, True))
    tree, anything, methods = trees[path]
    if anything:
        return True
    kinds, typing_only = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef), set()
    for parent in ast.walk(tree):
        for node in ast.iter_child_nodes(parent):
            if isinstance(node, ast.If) and any("TYPE_CHECKING" in (getattr(n, "id", ""), getattr(n, "attr", "")) for n in ast.walk(node.test)):
                typing_only.update(id(inner) for inner in ast.walk(node))
            if isinstance(node, kinds) and node.name == grave["name"]:
                if id(node) in typing_only:
                    return True  # written for the type checker, which is what uses it
                if node.decorator_list or KEPT.search(ast.get_docstring(node) or ""):
                    return True
                if has_parent(node) if isinstance(node, ast.ClassDef) else [a.arg for a in node.args.args[:2]] in SIGNATURES:
                    return True
                return isinstance(parent, ast.ClassDef) and (methods or has_parent(parent) or bool(parent.decorator_list) or called_from_java(parent))
    return True


def size(root, grave):
    """Lines of the definition, by indentation or by brackets."""
    try:
        text = (Path(root) / grave["path"]).read_text("utf8", "replace").splitlines()[grave["line"] - 1 :]
    except OSError:
        return 1
    if not text:
        return 1
    indent, last = len(text[0]) - len(text[0].lstrip()), 1
    for n, line in enumerate(text[1:2000], 2):
        if line.strip():
            if len(line) - len(line.lstrip()) <= indent and not line.strip().startswith((")", "}", "]")):
                break
            last = n
    return last


def plain(subject):
    """Commit titles without the names of people or their branches."""
    subject = re.sub(r"^Merge pull request (#\d+) from \S+.*", r"Merge pull request \1", subject)
    subject = re.sub(r"^Merge (remote-tracking )?branch .*", "Merge a branch", subject)
    subject = re.sub(r"<?[\w.+-]+@[\w-]+\.[\w.-]+>?|(?<=by )@[\w-]+", "(someone)", subject)
    return subject if len(subject) <= 72 else subject[:69].rstrip() + "..."


def in_order(*dates):
    """True for real dates, none of them before the one in front of it. A commit can carry any date at all."""
    try:
        days = [dt.date.fromisoformat(d) for d in dates]
    except ValueError:
        return False
    return days == sorted(days)


def years(start, end):
    days = (dt.date.fromisoformat(end) - dt.date.fromisoformat(start)).days
    if days >= 731:
        return f"{days // 365.25:.0f} years"
    if days >= 60:
        return f"{days // 30.44:.0f} months"
    return f"{days} day" + ("" if days == 1 else "s")


def half_a_history(root):
    """A shallow clone, or one made with --filter, where Git would download every old file one by one."""
    return git(root, "rev-parse", "--is-shallow-repository").strip() == "true" or bool(
        git(root, "config", "--get-regexp", r"^remote\..*\.(promisor|partialclonefilter)$").strip()
    )


def dig(root, today, folder="."):
    suspects = scan(root, folder)
    if not suspects:
        return [], 0
    now, elsewhere, pages = count_now(root, suspects)
    built, hooks = built_names(root), build_backends(root)
    seen, graves, trees = set(), [], {}
    for g in suspects:
        n = now[g["name"]]
        if n["uses"] or n["vendored"] or n["defs"] != 1 or g["name"] in seen or g["name"] in elsewhere:
            continue
        if n["tests"] and not g["name"].startswith("_"):
            continue  # public and tested: it may be there for people outside this repository
        if PLATFORM.fullmatch(g["name"]) or any(fits(g["name"], text) for text in built):
            continue
        if os.path.splitext(g["path"])[0].removesuffix("/__init__").endswith(hooks):
            continue
        if re.search(r"\.config\.\w+$", g["path"]):
            continue  # a tool reads its own vite.config.js
        if not reachable_some_other_way(root, g, trees):
            seen.add(g["name"])
            graves.append(g)
    if graves:
        story, count = ({}, {}) if half_a_history(root) else lives(root, graves, pages)
        for g in graves:
            s, n = story.get(g["name"]), now[g["name"]]
            sure = s and s["born"] and not s["copied"] and count[g["name"]] == n
            sure = sure and in_order(s["born"][1], *([s["left"][1]] if s["left"] else []), today)
            g.update(lines=size(root, g), visitors=n["tests"], born=None, died=None, by=None, never=False)
            if sure:
                g["born"] = s["born"][1]
                g["never"] = not s["ever"]
                if s["left"]:
                    g["by"], g["died"] = {"commit": s["left"][0], "title": plain(s["left"][2])}, s["left"][1]
            since = g["died"] or (g["never"] and g["born"])
            g["dead_for"] = years(since, today) if since else None
            g["days"] = (dt.date.fromisoformat(today) - dt.date.fromisoformat(since)).days if since else -1
            g["epitaph"] = epitaph(g)
    graves.sort(key=lambda g: (-g["days"], -g["lines"], g["name"]))
    return graves, len(suspects) - len(graves)


def epitaph(g):
    if g["visitors"]:
        return "Only its own tests still visit."
    if g["never"] and g["days"] > 5 * 365:
        return f"Waited {g['days'] // 365.25:.0f} years to be used."
    if g["never"] and g["lines"] >= 40:
        return f"{g['lines']} lines. Never used."
    if g["never"]:
        return "Written. Never used."
    if not g["died"]:
        return "Date of death unknown."
    if re.search(rf"\b(remove|drop|delete)\w*\b.*\b{re.escape(g['name'])}\b", g["by"]["title"], re.I):
        return "Survived its own removal."
    if g["born"] == g["died"]:
        return "Died the day it was born."
    if g["days"] > 5 * 365:
        return f"Stayed {g['days'] // 365.25:.0f} years too long."
    return "Outlived the last code that used it."


def stone(g, width=30):
    dates = f"{g['born'][:4]} - {g['died'][:4]}" if g["died"] else f"since {g['born'][:4]}" if g["born"] else "date unknown"
    name = g["name"] if len(g["name"]) <= width - 4 else g["name"][: width - 7] + "..."
    words, rows = g["epitaph"].split(), [""]
    for w in words:
        if len(rows[-1]) + len(w) + 1 > width - 4:
            rows.append("")
        rows[-1] = (rows[-1] + " " + w).strip()
    body = ["R.I.P.", "", name, dates, "", *(rows + [""])[:2]]
    top = [" " + "_" * (width - 4) + " ", "/" + " " * (width - 4) + "\\"]
    out = ["  " + top[0][:-1] + " ", " " + top[1] + " "]
    out += ["|" + r.center(width - 2) + "|" for r in body] + ["|" + "_" * (width - 2) + "|"]
    return [r.ljust(width) for r in out]


def front(graves, n):
    """The first graves to show: as many different stories as there are, once used ones first."""
    seen, first, later = set(), [], []
    for g in sorted(graves, key=lambda g: not g["died"]):
        story = re.sub(r"\d+", "", g["epitaph"])
        (later if story in seen else first).append(g)
        seen.add(story)
    return sorted((first + later)[:n], key=graves.index)


def plain_text(words):
    """Without the control characters that a file name can hold and a terminal would obey."""
    return "".join(c if c.isprintable() else "?" for c in words)


def short(place, room):
    room, place = max(room, 16), plain_text(place)
    return place if len(place) <= room else "..." + place[3 - room :]


def show(name, graves, rest, page):
    total = sum(g["lines"] for g in graves)
    print(f"\n  The graveyard of {plain_text(name)}\n")
    columns = shutil.get_terminal_size((100, 24)).columns
    fit = min(3, max(1, (columns + 1) // 33))
    for row in zip(*(stone(g) for g in front(graves, fit))):
        print("  " + "   ".join(row).rstrip())
    print()
    wide = min(38, max(len(g["name"]) for g in graves[:15]))
    for g in graves[:15]:
        dead = f"{'never used, ' if g['never'] else 'dead '}{g['dead_for']}" if g["dead_for"] else "date unknown"
        print(f"  {g['name'][:38]:{wide}s}  {dead:21s}  {short(g['path'] + ':' + str(g['line']), columns - wide - 28)}")
    if len(graves) > 15:
        print(f"  and {len(graves) - 15} more on the page")
    print(f"\n  {len(graves)} dead, {total:,} lines. Nothing in this repository uses {'it' if len(graves) == 1 else 'them'}, tests aside.")
    if rest:
        print(f"  {rest} more look unused but got no stone, because something might still reach them. See: skylos .")
    never = sum(g["never"] for g in graves)
    if never:
        print(f"  {never} {'was' if never == 1 else 'were'} never used. Some frameworks call code by its name, so check {'it' if never == 1 else 'those'} first.")
    print("  If other people import this project, they may use some of it. Look before you delete.")
    print(f"\n  Your page to open and share: {plain_text(str(page))}\n")


def page_html(name, graves, today):
    data = {"repo": name, "today": today, "graves": graves, "front": [graves.index(g) for g in front(graves, 5)]}
    text = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")
    return PAGE.replace("__TITLE__", html.escape(f"The graveyard of {name}")).replace("__DATA__", text)


def is_ours(path):
    try:
        return MADE_BY in path.read_text("utf8", "replace")[:2000]
    except OSError:
        return False


def main():
    ap = argparse.ArgumentParser(description="Tombstones for the dead code in a Git repository.")
    ap.add_argument("path", nargs="?", default=".", help="the repository, or one folder in it")
    ap.add_argument("--out", default="graveyard.html", help="where to write the page")
    ap.add_argument("--json", action="store_true", help="print the graves as JSON and write no page")
    a = ap.parse_args()
    if not program("git"):
        sys.exit("This needs Git.")
    root = Path(git(a.path, "rev-parse", "--show-toplevel").strip() or sys.exit("This is not a Git repository."))
    if half_a_history(root):
        print("Only part of the history is here, so there will be no dates. They need a full clone.", file=sys.stderr)
    hidden = [entry[2:] for entry in git(root, "ls-files", "-v", "-z").split("\0") if entry[:1] in ("S", "s")]
    if hidden:
        sys.exit(f"{len(hidden):,} files of this repository are not checked out, and they may use the code. Run `git sparse-checkout disable` first.")
    inner = [entry.split("\t")[1] for entry in git(root, "ls-files", "-s", "-z").split("\0") if entry.startswith("160000 ")]
    empty = [path for path in inner if not (Path(root) / path / ".git").exists()]
    if empty:
        print(f"Not checked out, so what they use is not counted: {plain_text(', '.join(empty)[:300])}", file=sys.stderr)
    out = Path(a.out)
    if not a.json and (out.is_symlink() or (out.exists() and not is_ours(out))):
        sys.exit(f"{plain_text(a.out)} is already there and is not a page this made. Pick another name with --out.")
    if not a.json and not os.access(out.parent, os.W_OK):
        sys.exit(f"Cannot write to {plain_text(str(out.parent))}.")
    today = dt.date.today().isoformat()
    print("Digging. This reads the code and the whole Git history. Big projects take several minutes.", file=sys.stderr)
    folder = os.path.relpath(os.path.realpath(a.path), os.path.realpath(root)) if a.path != "." else "."
    graves, rest = dig(root, today, folder)
    if a.json:
        print(json.dumps(graves, indent=1))
        return
    if not graves:
        print("\n  No graves here. Skylos found nothing that is surely unused. It works best on Python.\n")
        return
    out.write_text(page_html(root.name, graves, today), "utf8")
    show(root.name, graves, rest, a.out)


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>__TITLE__</title>
<meta name="generator" content="Skylos graveyard">
<!--HEAD-->
<style>
:root{--sky:#0d1220;--sky2:#24304a;--ink:#e9e6da;--dim:#a7aec0;--stone:#8d94a3;--glow:#f4e9b8;--line:#33405c}
*{box-sizing:border-box}
body{margin:0;background:linear-gradient(var(--sky),var(--sky2) 60rem) no-repeat var(--sky2);color:var(--ink);font:17px/1.5 Georgia,"Iowan Old Style",serif;min-height:100vh}
main{max-width:70rem;margin:0 auto;padding:3.5rem 1.25rem 4rem}
h1{font-size:clamp(2rem,6vw,3.6rem);line-height:1.08;margin:0 0 .6rem;font-weight:400;max-width:18ch;text-wrap:balance}
p{max-width:62ch;margin:.5rem 0}
.moon{position:absolute;top:2.6rem;right:max(1.5rem,calc(50vw - 33rem));width:clamp(3.4rem,9vw,6.5rem);aspect-ratio:1;border-radius:50%;background:radial-gradient(circle at 38% 36%,#fffbe6,var(--glow) 62%,#d9cb92);box-shadow:0 0 5rem 1rem #f4e9b833}
.sum{color:var(--dim);font-size:1.1rem}
.yard{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(11.5rem,45%),1fr));gap:2.2rem 1.1rem;margin:2.6rem 0 1rem;align-items:end}
.yard button{all:unset;cursor:pointer;display:block;border-radius:.6rem}
.yard button:focus-visible{outline:3px solid var(--glow);outline-offset:4px}
.yard svg{display:block;width:100%;height:auto;transition:transform .18s}
.yard button:hover svg{transform:translateY(-4px)}
.yard button[aria-pressed=true] .slab{fill:#b3b9c6}
.info{grid-column:1/-1;background:#0b101cd9;border:1px solid var(--line);border-radius:.7rem;padding:1rem 1.2rem;min-height:7.4rem}
.info h2{margin:0 0 .3rem;font:600 1.05rem ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}
.info p{margin:.15rem 0;color:var(--dim)}
.go{display:flex;flex-wrap:wrap;gap:.7rem;align-items:center;margin:1.3rem 0}
.go button,.go a{font:inherit;font-size:1rem;border-radius:.5rem;border:1px solid var(--glow);background:var(--glow);color:#1b1a12;padding:.55rem 1rem;cursor:pointer;text-decoration:none}
pre{background:#0b101c;border:1px solid var(--line);border-radius:.6rem;padding:.9rem 1rem;overflow-x:auto;font:14.5px/1.5 ui-monospace,Menlo,Consolas,monospace;margin:.6rem 0}
a{color:var(--glow)}
.wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:.95rem}
th,td{text-align:left;padding:.45rem .9rem .45rem 0;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--dim);font-weight:400}
td:first-child{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.88rem;overflow-wrap:anywhere}
summary{cursor:pointer;color:var(--dim);margin-top:1.4rem}
footer{margin-top:2.6rem;color:var(--dim);font-size:.95rem}
h2.part{font-weight:400;font-size:1.7rem;margin:3rem 0 .4rem}
@media(max-width:600px){.moon{top:1.1rem;right:1.2rem}main{padding-top:5.4rem}}
@media(prefers-reduced-motion:reduce){.yard svg{transition:none}}
</style>
</head>
<body>
<div class="moon" aria-hidden="true"></div>
<main>
<h1 id="title"></h1>
<div id="lead"></div>
<p class="sum" id="sum"></p>
<div class="yard" id="yard"></div>
<div class="go"><button id="save" type="button">Save as a picture</button></div>
<!--MORE-->
<details><summary>All graves as a list</summary><div class="wrap"><table><thead><tr><th>Name</th><th>Where</th><th>Born</th><th>Last used</th><th>Lines</th></tr></thead><tbody id="rows"></tbody></table></div></details>
<footer id="foot"></footer>
</main>
<script id="data" type="application/json">__DATA__</script>
<script>
const D=JSON.parse(document.getElementById("data").textContent),G=D.graves,$=i=>document.getElementById(i);
const esc=s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const el=(t,s)=>{const e=document.createElement(t);if(s!=null)e.textContent=s;return e};
const wrap=(s,n)=>{const r=[""];for(const w of s.split(" ")){if((r.at(-1)+" "+w).trim().length>n)r.push("");r[r.length-1]=(r.at(-1)+" "+w).trim()}return r};
const cut=(s,n)=>s.length>n?s.slice(0,n-1)+"…":s;
const span=g=>g.born?(g.never||!g.died?"since "+g.born.slice(0,4):g.born.slice(0,4)+" – "+g.died.slice(0,4)):"date unknown";
function halves(n){
  if(n.length<18)return[n];
  const at=[...n.matchAll(/_(?=[^_])|[a-z0-9](?=[A-Z])/g)].map(m=>m.index+1),mid=n.length/2;
  if(!at.length)return[n];
  const k=at.reduce((a,b)=>Math.abs(b-mid)<Math.abs(a-mid)?b:a);
  return[n.slice(0,k),n.slice(k)]}
function stone(g,i){
  const old=Math.min(1,Math.max(0,g.days)/3650),tall=Math.min(46,Math.log2(1+g.lines)*8),y=62-tall,tilt=((i*37)%7-3)*(.35+old*.5);
  const parts=halves(g.name);
  const fs=Math.min(17,172/(Math.max(...parts.map(p=>p.length))*.62)),ep=wrap(g.epitaph,22).slice(0,2);
  let s=`<g transform="rotate(${tilt.toFixed(2)} 110 270)"><path class="slab" d="M20 270V${y+72}Q20 ${y} 110 ${y}T200 ${y+72}V270Z" fill="${old>.5?"#7f8a86":"#8f96a5"}" stroke="#5b6374" stroke-width="3"/>`;
  s+=`<path d="M32 270V${y+76}Q32 ${y+12} 110 ${y+12}" fill="none" stroke="#fff" stroke-opacity=".16" stroke-width="3"/>`;
  if(old>.3)s+=`<path d="M188 270v${-Math.round(26+old*20)}q-14 6-10 16q-15 4-11 14q-13 5-9 ${Math.round(old*20)-4}z" fill="#4d6b4a" opacity=".6"/>`;
  s+=`<g text-anchor="middle" fill="#171b26" font-family="Georgia,serif"><text x="110" y="108" font-size="15" letter-spacing="3">R.I.P.</text>`;
  parts.forEach((p,k)=>{s+=`<text x="110" y="${(parts.length>1?133:141)+k*20}" font-size="${fs.toFixed(1)}" font-weight="700" font-family="ui-monospace,Menlo,Consolas,monospace">${esc(cut(p,26))}</text>`});
  s+=`<text x="110" y="180" font-size="16">${esc(span(g))}</text>`;
  ep.forEach((p,k)=>{s+=`<text x="110" y="${207+k*19}" font-size="15" font-style="italic">${esc(p)}</text>`});
  if(g.place)s+=`<text x="110" y="255" font-size="13">${esc(g.place)}</text>`;
  return s+`</g></g><path d="M4 281v-7q14-16 28-4q12-14 26-1q16-14 30 0q14-15 28 0q16-13 28 1q14-14 28-1q18-14 32 5v7z" fill="#26382d"/>`}
const box=el("div");box.className="info";box.setAttribute("aria-live","polite");
function tell(g){
  const b=box;b.replaceChildren(el("h2",g.name));const add=t=>b.append(el("p",t));
  add((g.place?g.place+", ":"")+g.path+(g.line?":"+g.line:"")+", "+g.lines+(g.lines==1?" line":" lines"));
  if(g.never)add("Written "+g.born+". No code has used it since.");
  else if(g.died)add("Written "+g.born+". The last code that used it went away on "+g.died+(g.by.title?", in “"+g.by.title+"”.":"."));
  else add("The history here does not say when it died.");
  if(g.visitors)add("Tests still name it "+(g.visitors==1?"once":g.visitors+" times")+".");
  if(g.buried)add("Buried "+g.buried+", dead for "+g.dead_for+".");else if(g.dead_for)add("Dead for "+g.dead_for+".");
  if(g.url){const p=el("p"),a=el("a","See the pull request that buried it");a.href=g.url;p.append(a);b.append(p)}}
$("title").textContent=D.title||"The graveyard of "+D.repo;
for(const t of D.lead||[])$("lead").append(el("p",t));
const total=G.reduce((n,g)=>n+g.lines,0),oldest=G.find(g=>g.dead_for),fact=D.sum||G.length+(G.length==1?" grave, ":" graves, ")+total.toLocaleString("en")+" lines of dead code"+(oldest?". The oldest has been dead for "+oldest.dead_for+".":".");
$("sum").textContent=fact;
G.forEach((g,i)=>{const b=el("button");b.type="button";b.setAttribute("aria-label",g.name+", "+g.epitaph);b.setAttribute("aria-pressed","false");b.innerHTML=`<svg viewBox="0 0 220 282" aria-hidden="true">${stone(g,i)}</svg>`;
  b.onclick=()=>{open(b,g);box.scrollIntoView({block:"nearest"})};$("yard").append(b);
  const r=el("tr");[g.name,(g.place?g.place+" ":"")+g.path,g.born||"unknown",g.never?"never":g.died||"unknown",g.lines].forEach(v=>r.append(el("td",v)));$("rows").append(r)});
function open(b,g){
  const all=[...document.querySelectorAll(".yard button")];all.forEach(x=>x.setAttribute("aria-pressed",x==b));tell(g);box.remove();
  const low=b.getBoundingClientRect().bottom,row=all.filter(x=>Math.abs(x.getBoundingClientRect().bottom-low)<8);row.at(-1).after(box)}
open(document.querySelector(".yard button"),G[0]);
let wide=innerWidth;addEventListener("resize",()=>{if(innerWidth==wide)return;wide=innerWidth;const i=[...document.querySelectorAll(".yard button")].findIndex(x=>x.getAttribute("aria-pressed")=="true");open(document.querySelectorAll(".yard button")[i],G[i])});
const f=$("foot");
if(!D.lead){f.append(el("p","Skylos found these by reading the code. The dates come from the Git history of this branch: the day the last line of code that used the name went away. Tests do not count as use. A tool can be wrong, so look before you delete."));}
const line=el("p","Dig up your own: ");line.append(el("code","uv run --no-config https://raw.githubusercontent.com/duriantaco/skylos/launch/agent-pr-study/docs/graveyard/graveyard.py"));f.append(line);
const who=el("p"),link=el("a","Skylos on GitHub");link.href="https://github.com/duriantaco/skylos/tree/launch/agent-pr-study";who.append(link);f.append(who);
function picture(){
  const pick=(D.front||[0,1,2,3,4]).map(i=>G[i]).filter(Boolean),w=220,x0=(1200-pick.length*w)/2;
  let s=`<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630"><defs><linearGradient id="k" x2="0" y2="1"><stop stop-color="#0d1220"/><stop offset="1" stop-color="#2b3856"/></linearGradient></defs><rect width="1200" height="630" fill="url(#k)"/><circle cx="1075" cy="105" r="52" fill="#f4e9b8"/>`;
  s+=`<g font-family="Georgia,serif" fill="#e9e6da"><text x="60" y="100" font-size="${Math.min(52,1500/(D.title||"The graveyard of "+D.repo).length)}">${esc(D.title||"The graveyard of "+D.repo)}</text><text x="60" y="150" font-size="25" fill="#b9c0d0">${esc(fact)}</text></g><path d="M0 536q300-22 600-10t600-6v110H0z" fill="#26382d"/>`;
  pick.forEach((g,i)=>{s+=`<g transform="translate(${x0+i*w} 252) scale(1.04)">${stone(g,i)}</g>`});
  return s+`<text x="60" y="600" font-family="Georgia,serif" font-size="21" fill="#e9e6da">Dig up yours: <tspan font-family="ui-monospace,Menlo,Consolas,monospace" font-size="18" fill="#f4e9b8">github.com/duriantaco/skylos/tree/launch/agent-pr-study</tspan></text></svg>`}
$("save").onclick=()=>{const im=new Image();im.onload=()=>{const c=document.createElement("canvas");c.width=2400;c.height=1260;c.getContext("2d").drawImage(im,0,0,2400,1260);c.toBlob(b=>{const a=document.createElement("a");a.href=URL.createObjectURL(b);a.download="graveyard.png";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000)})};im.src="data:image/svg+xml;charset=utf-8,"+encodeURIComponent(picture())};
</script>
</body>
</html>
"""

if __name__ == "__main__":
    main()
