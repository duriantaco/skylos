"""The graveyard page script: small Git histories with a known answer. The Skylos scan is replaced by a fixed list."""

import datetime as dt
import importlib.util
import os
import json
import re
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "docs" / "graveyard" / "graveyard.py"
spec = importlib.util.spec_from_file_location("graveyard", SCRIPT)
graveyard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(graveyard)

TODAY = "2026-12-25"


class Repo:
    def __init__(self, root):
        self.root = root
        self.git("init", "-qb", "main", ".")

    def git(self, *args, day="2020-01-01"):
        env = {
            "PATH": __import__("os").environ["PATH"],
            "HOME": str(self.root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "a",
            "GIT_AUTHOR_EMAIL": "a@example.invalid",
            "GIT_COMMITTER_NAME": "a",
            "GIT_COMMITTER_EMAIL": "a@example.invalid",
            "GIT_AUTHOR_DATE": f"{day}T12:00:00Z",
            "GIT_COMMITTER_DATE": f"{day}T12:00:00Z",
        }
        subprocess.run(["git", *args], cwd=self.root, env=env, check=True, capture_output=True)

    def commit(self, day, title, **files):
        for name, text in files.items():
            path = self.root / name.replace("__", "/").replace("_py", ".py").replace("_md", ".md").replace("_c", ".c")
            if text is None:
                path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
        self.git("add", "-A")
        self.git("commit", "-qm", title, day=day)

    def dig(self, monkeypatch, *found):
        listed = []
        for name, path, kind in found:
            lines = (self.root / path).read_text().splitlines()
            line = next(i for i, text in enumerate(lines, 1) if re.search(rf"(def|class) {name}\b", text))
            listed.append({"name": name, "path": path, "line": line, "kind": kind})
        monkeypatch.setattr(graveyard, "scan", lambda root, folder: listed)
        graves, rest = graveyard.dig(self.root, TODAY)
        return {g["name"]: g for g in graves}, rest


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path)


DEF = "def old(x):\n    return x\n"


def test_birth_last_use_and_the_commit_that_ended_it(repo, monkeypatch):
    repo.commit("2020-01-01", "start", app_py=DEF, use_py="from app import old\nprint(old(1))\n")
    repo.commit("2021-03-04", "stop using it", use_py="print(1)\n")
    repo.commit("2022-01-01", "later", other_py="x = 1\n")
    grave = repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    assert (grave["born"], grave["died"], grave["never"]) == ("2020-01-01", "2021-03-04", False)
    assert grave["by"]["title"] == "stop using it"
    assert (grave["dead_for"], grave["lines"]) == ("5 years", 2)


def test_a_use_that_is_commented_out_ends_that_day(repo, monkeypatch):
    repo.commit("2020-01-01", "start", app_py=DEF + "old(1)\n")
    repo.commit("2020-06-01", "comment it out", app_py=DEF + "# old(1)\n")
    repo.commit("2021-06-01", "drop the comment", app_py=DEF)
    assert repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["died"] == "2020-06-01"


def test_a_mention_in_a_comment_at_the_end_of_a_line_is_no_use(repo, monkeypatch):
    repo.commit("2020-01-01", "start", app_py=DEF + "old(1)\n")
    repo.commit("2020-06-01", "only a comment left", app_py=DEF + "x = 1  # was old(1)\n")
    assert repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["died"] == "2020-06-01"


@pytest.mark.parametrize(
    "use",
    ["d = dict(\n    **old({}),\n)\n", 'page = f"""\n# {old(1)}\n"""\n', 'css = f"""\na {{ color: #fff }} {old(1)}\n"""\n'],
)
def test_a_use_that_looks_like_a_comment_still_counts(repo, monkeypatch, use):
    repo.commit("2024-01-01", "start", app_py=DEF, use_py="from app import *\n" + use)
    assert repo.dig(monkeypatch, ("old", "app.py", "function")) == ({}, 1)


def test_no_dates_for_code_that_came_out_of_a_vendored_folder(repo, monkeypatch):
    repo.commit("2018-01-01", "vendor it", app__vendor__lib_py=DEF + "old(1)\n")
    repo.commit("2021-01-01", "vendored use goes", app__vendor__lib_py=DEF)
    repo.commit("2023-01-01", "our own copy, theirs goes", app__vendor__lib_py=None, app__util_py=DEF + "old(1)\n")
    repo.commit("2024-01-01", "stop using ours", app__util_py=DEF)
    grave = repo.dig(monkeypatch, ("old", "app/util.py", "function"))[0]["old"]
    assert (grave["born"], grave["died"], grave["never"]) == (None, None, False)


def test_git_settings_of_the_user_change_nothing(repo, monkeypatch):
    repo.commit("2020-01-01", "start", app_py=DEF.replace("old", "_old"), tests__test_app_py="from app import _old\n")
    repo.git("config", "diff.noprefix", "true")
    grave = repo.dig(monkeypatch, ("_old", "app.py", "function"))[0]["_old"]
    assert (grave["born"], grave["never"], grave["visitors"]) == ("2020-01-01", True, 1)


def test_no_dates_from_half_a_history(repo, monkeypatch, tmp_path_factory):
    repo.commit("2015-01-01", "start", app_py=DEF + "old(1)\n")
    repo.commit("2025-01-01", "stop", app_py=DEF)
    copy = Repo(tmp_path_factory.mktemp("copy"))
    copy.git("fetch", "-q", "--depth", "1", f"file://{repo.root}", "main")
    copy.git("reset", "-q", "--hard", "FETCH_HEAD")
    grave = copy.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    assert (grave["born"], grave["died"], grave["never"], grave["dead_for"]) == (None, None, False, None)
    assert grave["epitaph"] == "Date of death unknown."


def test_no_stone_for_what_pip_or_jupyter_calls(repo, monkeypatch):
    repo.commit(
        "2024-01-01",
        "start",
        backend_py="def build_wheel(d):\n    pass\n",
        view_py="class View:\n    def _repr_html_(self):\n        return ''\n",
    )
    (repo.root / "pyproject.toml").write_text('[build-system]\nbuild-backend = "backend"\nbackend-path = ["."]\n')
    repo.git("add", "-A")
    assert repo.dig(monkeypatch, ("build_wheel", "backend.py", "function"), ("_repr_html_", "view.py", "method")) == ({}, 2)


@pytest.mark.parametrize(
    "path, source, name",
    [
        ("plugin.py", "def pytest_collectreport(report):\n    pass\n", "pytest_collectreport"),
        ("some.config.js", "export function setup(env) {\n}\n", "setup"),
    ],
)
def test_no_stone_for_what_a_tool_calls_by_convention(repo, monkeypatch, path, source, name):
    (repo.root / path).write_text(source)
    repo.git("add", "-A")
    repo.git("commit", "-qm", "start")
    monkeypatch.setattr(graveyard, "scan", lambda root, folder: [{"name": name, "path": path, "line": 1, "kind": "function"}])
    assert graveyard.dig(repo.root, TODAY) == ([], 1)


@pytest.mark.parametrize("link", [False, True])
def test_never_writes_over_something_it_did_not_make(repo, monkeypatch, link):
    repo.commit("2024-01-01", "start", app_py=DEF)
    other = repo.root / "notes.txt"
    other.write_text("mine")
    page = repo.root / "graveyard.html"
    page.symlink_to(other) if link else page.write_text("mine")
    monkeypatch.chdir(repo.root)
    monkeypatch.setattr("sys.argv", ["graveyard.py"])
    with pytest.raises(SystemExit, match="not a page this made"):
        graveyard.main()
    assert page.read_text() == "mine"


def test_never_used(repo, monkeypatch):
    repo.commit("2020-01-01", "start", app_py=DEF)
    grave = repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    assert grave["never"] and grave["died"] is None
    assert grave["epitaph"] == "Waited 6 years to be used."


def test_a_move_to_another_file_keeps_the_dates(repo, monkeypatch):
    repo.commit("2020-01-01", "start", app_py=DEF + "old(1)\n")
    repo.commit("2020-02-01", "stop", app_py=DEF)
    repo.commit("2023-01-01", "move", app_py="x = 1\n", new_py=DEF)
    grave = repo.dig(monkeypatch, ("old", "new.py", "function"))[0]["old"]
    assert (grave["born"], grave["died"]) == ("2020-01-01", "2020-02-01")


def test_never_is_not_said_when_the_name_was_used_before(repo, monkeypatch):
    repo.commit("2019-01-01", "another old", lib_py=DEF + "old(1)\n")
    repo.commit("2019-06-01", "gone", lib_py="x = 1\n")
    repo.commit("2024-01-01", "a new old", app_py=DEF)
    grave = repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    assert (grave["born"], grave["died"], grave["never"]) == ("2024-01-01", None, False)


def test_the_commit_that_came_to_remove_it(repo, monkeypatch):
    repo.commit("2024-01-01", "start", app_py=DEF + "old(1)\n")
    repo.commit("2024-02-01", "Remove old helper", app_py=DEF)
    assert repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["epitaph"] == "Survived its own removal."


def test_only_its_own_tests_use_it(repo, monkeypatch):
    private = DEF.replace("old", "_old")
    repo.commit("2024-01-01", "start", app_py=private, tests__test_app_py="from app import _old\nassert _old(1)\n")
    grave = repo.dig(monkeypatch, ("_old", "app.py", "function"))[0]["_old"]
    assert (grave["visitors"], grave["never"], grave["epitaph"]) == (2, True, "Only its own tests still visit.")


@pytest.mark.parametrize(
    "extra",
    [
        {"use_py": "from app import old\n"},
        {"names_py": "__all__ = ['old']\n"},
        {"readme_md": "Call `old` to start.\n"},
        {"tests__test_app_py": "from app import old\n"},
        {"native_c": 'PyObject_CallMethod(m, "old", 0);\n'},
    ],
)
def test_no_stone_when_anything_else_names_it(repo, monkeypatch, extra):
    repo.commit("2024-01-01", "start", app_py=DEF, **extra)
    assert repo.dig(monkeypatch, ("old", "app.py", "function")) == ({}, 1)


@pytest.mark.parametrize(
    "source, name, kind",
    [
        ("class Old(Plugin):\n    pass\n", "Old", "class"),
        ("class Shell(Cmd):\n    def old(self):\n        pass\n", "old", "method"),
        ("@register\ndef old():\n    pass\n", "old", "function"),
        ("def old():\n    pass\n\ndef run(word):\n    return globals()[word]()\n", "old", "function"),
        ("from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    def old(x): return x\n", "old", "function"),
        ("import sys\ndef old():\n    pass\n\ndef run(w):\n    return getattr(sys.modules[__name__], w)()\n", "old", "function"),
        ("class A:\n    def do_old(self):\n        pass\n    def run(self, w):\n        getattr(self, 'do_' + w)()\n", "do_old", "method"),
    ],
)
def test_no_stone_when_it_can_be_reached_another_way(repo, monkeypatch, source, name, kind):
    repo.commit("2024-01-01", "start", app_py=source)
    assert repo.dig(monkeypatch, (name, "app.py", kind)) == ({}, 1)


@pytest.mark.parametrize("built", ['"load_" + x', 'f"load_{x}"', '"load_%s" % x', '"load_{}".format(x)'])
def test_no_stone_when_another_file_builds_the_name(repo, monkeypatch, built):
    code = "def load_red():\n    return 1\n"
    repo.commit("2024-01-01", "start", app_py=code, use_py=f"import app\ndef run(x):\n    return getattr(app, {built})()\n")
    assert repo.dig(monkeypatch, ("load_red", "app.py", "function")) == ({}, 1)


def test_getattr_on_a_value_cannot_reach_a_plain_function(repo, monkeypatch):
    repo.commit("2024-01-01", "start", app_py=DEF + "def row(x, keys):\n    return [getattr(x, k) for k in keys]\n")
    assert "old" in repo.dig(monkeypatch, ("old", "app.py", "function"))[0]


def test_a_page_from_last_time_changes_nothing(repo, monkeypatch):
    repo.commit("2020-01-01", "start", app_py=DEF + "old(1)\n")
    repo.commit("2021-01-01", "stop", app_py=DEF)
    before = repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    (repo.root / "graveyard.html").write_text(graveyard.page_html("r", [before], TODAY))
    repo.commit("2022-01-01", "keep the page")
    assert repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"] == before


def test_people_are_not_named_in_merge_titles():
    title = "Merge pull request #12 from someone/their-branch"
    assert graveyard.plain(title) == "Merge pull request #12"


def test_the_page_cannot_be_broken_by_a_name(repo):
    grave = {"name": "</script><b>", "epitaph": "x", "days": 1, "lines": 1, "died": None}
    page = graveyard.page_html("<i>repo", [grave], TODAY)
    data = re.search(r'<script id="data" type="application/json">(.*?)</script>', page, re.S).group(1)
    assert json.loads(data)["graves"][0]["name"] == "</script><b>"
    assert "<i>repo" not in page.replace(data, "")


def test_years_never_round_up():
    start = dt.date(2020, 1, 1)
    for days, text in ((1, "1 day"), (59, "59 days"), (730, "23 months"), (1095, "2 years"), (1096, "3 years")):
        assert graveyard.years(start.isoformat(), (start + dt.timedelta(days=days)).isoformat()) == text


def put(repo, day, title, files):
    for path, text in files.items():
        (repo.root / path).parent.mkdir(parents=True, exist_ok=True)
        (repo.root / path).write_text(text)
    repo.commit(day, title)


def test_a_folder_with_a_space_in_its_name(repo, monkeypatch):
    put(repo, "2015-01-01", "start", {"my folder/app.py": DEF + "# old(1)\n"})
    put(repo, "2024-01-01", "comment goes", {"my folder/app.py": DEF})
    grave = repo.dig(monkeypatch, ("old", "my folder/app.py", "function"))[0]["old"]
    assert (grave["born"], grave["never"]) == ("2015-01-01", True)


@pytest.mark.parametrize("path, before", [("run.sh", ""), (".github/workflows/ci.yml", "run: |\n  ")])
def test_a_call_after_a_hash_in_a_shell_command_counts(repo, monkeypatch, path, before):
    call = "if [ ${#1} -gt 0 ]; then python -c 'import app; app.old(1)'; fi\n"
    put(repo, "2024-01-01", "start", {"app.py": DEF, path: before + call})
    assert repo.dig(monkeypatch, ("old", "app.py", "function")) == ({}, 1)


def test_an_old_page_that_was_deleted_is_no_use(repo, monkeypatch):
    put(repo, "2020-01-01", "start", {"app.py": DEF})
    grave = repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    put(repo, "2021-01-01", "share", {"dead.html": graveyard.page_html("x", [grave], TODAY)})
    (repo.root / "dead.html").unlink()
    repo.commit("2022-01-01", "unshare")
    assert repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["never"] is True


def test_stops_when_files_are_not_checked_out(repo, monkeypatch):
    put(repo, "2024-01-01", "start", {"app.py": DEF, "use.py": "from app import old\n"})
    repo.git("update-index", "--skip-worktree", "use.py")
    monkeypatch.chdir(repo.root)
    monkeypatch.setattr("sys.argv", ["graveyard.py"])
    with pytest.raises(SystemExit, match="not checked out"):
        graveyard.main()


@pytest.mark.parametrize("path", ["run.sh", "tools/Makefile"])
def test_a_script_that_used_it_counts(repo, monkeypatch, path):
    put(repo, "2015-01-01", "start", {"app.py": DEF, path: "python -c 'import app; app.old(1)'\n"})
    put(repo, "2022-01-01", "script goes", {path: "echo\n"})
    grave = repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    assert (grave["died"], grave["never"]) == ("2022-01-01", False)


def test_taken_out_and_put_back(repo, monkeypatch):
    put(repo, "2015-01-01", "start", {"app.py": DEF + "old(1)\n"})
    put(repo, "2020-01-01", "out", {"app.py": "x = 1\n"})
    put(repo, "2020-01-02", "back", {"app.py": DEF})
    assert repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["never"] is False


def test_no_dates_when_git_would_download_every_old_file(repo, monkeypatch):
    put(repo, "2015-01-01", "start", {"app.py": DEF})
    repo.git("config", "remote.origin.promisor", "true")
    monkeypatch.setattr(graveyard, "lives", lambda *a: pytest.fail("read the history"))
    assert repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["born"] is None


def test_no_stone_for_a_method_that_java_calls_through_py4j(repo, monkeypatch):
    listener = "class Listener:\n    def onEnd(self, end):\n        pass\n"
    put(repo, "2024-01-01", "start", {"app.py": listener + '\n    class Java:\n        implements = ["org.example.Listener"]\n', "plain.py": listener.replace("onEnd", "onStop")})
    graves, skipped = repo.dig(monkeypatch, ("onEnd", "app.py", "method"), ("onStop", "plain.py", "method"))
    assert (list(graves), skipped) == (["onStop"], 1)


@pytest.mark.parametrize("name", ["process_request", "process_resource", "process_resource_ws", "process_response_async", "process_startup"])
def test_no_stone_for_falcon_middleware(repo, monkeypatch, name):
    put(repo, "2024-01-01", "start", {"app.py": f"class Timer:\n    def {name}(self, req, resp, resource):\n        pass\n"})
    assert repo.dig(monkeypatch, (name, "app.py", "method")) == ({}, 1)


def test_a_commit_from_the_future_gives_no_date(repo, monkeypatch):
    put(repo, "2090-01-01", "start", {"app.py": DEF})
    assert repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["born"] is None
    assert not graveyard.in_order("99999-01-01", TODAY)


@pytest.mark.parametrize("name", ["pytest_runtest_setup", "_repr_html_", "lambda_handler", "application", "FilterModule", "onOpen"])
def test_no_stone_for_a_name_that_a_platform_looks_up(repo, monkeypatch, name):
    put(repo, "2024-01-01", "start", {"app.py": f"def {name}(a):\n    pass\n"})
    assert repo.dig(monkeypatch, (name, "app.py", "function")) == ({}, 1)


@pytest.mark.parametrize(
    "path, source",
    [
        ("app.py", "def old(event, context):\n    pass\n"),
        ("app.py", "def old(environ, start_response):\n    pass\n"),
        ("app.py", "# for backwards compatibility\ndef old(a):\n    pass\n"),
        ("app.py", 'def old(a):\n    """Should only be used for unit tests."""\n'),
        ("app.py", "def old(a):  # kept for the mobile app\n    pass\n"),
        ("app.py", "def old(a):\n    # do not remove, the vendor calls this\n    pass\n"),
        ("app.py", "# deprecated\n\ndef old(a):\n    pass\n"),
        ("app.py", "import fire\ndef old(a):\n    pass\nfire.Fire()\n"),
        ("page.tsx", "export default function old() {\n}\n"),
        ("src/pages/old.tsx", "export default function old() {\n}\n"),
        ("old.ts", "export function old() {\n}\n"),
        ("page.ts", "/**\n * @deprecated\n */\nexport function old() {\n}\n"),
    ],
)
def test_no_stone_for_code_that_is_there_for_a_reason(repo, monkeypatch, path, source):
    put(repo, "2024-01-01", "start", {path: source})
    line = next(n for n, text in enumerate(source.split("\n"), 1) if "old(" in text)
    monkeypatch.setattr(graveyard, "scan", lambda root, folder: [{"name": "old", "path": path, "line": line, "kind": "function"}])
    assert graveyard.dig(repo.root, TODAY) == ([], 1)


def test_a_default_export_with_the_name_of_its_file_can_have_a_stone(repo, monkeypatch):
    put(repo, "2024-01-01", "start", {"src/old.tsx": "export default function old() {\n}\n"})
    monkeypatch.setattr(graveyard, "scan", lambda root, folder: [{"name": "old", "path": "src/old.tsx", "line": 1, "kind": "function"}])
    assert [g["name"] for g in graveyard.dig(repo.root, TODAY)[0]] == ["old"]


def test_a_use_in_a_submodule_or_in_utf16_counts(repo, monkeypatch, tmp_path_factory):
    put(repo, "2024-01-01", "start", {"app.py": DEF + "def other(x):\n    return x\n"})
    (repo.root / "run.ps1").write_text("python -c 'app.old(1)'", "utf-16")
    inner = Repo(tmp_path_factory.mktemp("inner"))
    put(inner, "2024-01-01", "start", {"tool.py": "from app import other\n"})
    repo.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", str(inner.root), "inner")
    repo.commit("2024-02-01", "add both")
    assert repo.dig(monkeypatch, ("old", "app.py", "function"), ("other", "app.py", "function")) == ({}, 2)


def test_built_names_stay_quick_and_never_crash(repo):
    long = "getattr(x, " + " + ".join(["'a'"] * 3000) + ")\n"
    put(repo, "2024-01-01", "start", {"a.py": "getattr(x, '" + "%s" * 40 + "_log' % y)\n", "b.py": long, "c.py": "getattr(x, f'do_{w}_now')\n"})
    built = graveyard.built_names(repo.root)
    fits = [n for n in ("a" * 60 + "_log", "do_it_now", "do_now", "do_it_later", "a_" * 40) if any(graveyard.fits(n, t) for t in built)]
    assert fits == ["a" * 60 + "_log", "do_it_now"]


def test_a_name_put_together_from_two_plain_pieces(repo, monkeypatch):
    put(repo, "2024-01-01", "start", {"app.py": DEF, "main.py": "import app\napp.__dict__['o' + 'ld'](1)\n"})
    assert repo.dig(monkeypatch, ("old", "app.py", "function")) == ({}, 1)


def test_a_page_saved_under_another_name_is_no_use(repo, monkeypatch):
    put(repo, "2024-01-01", "start", {"app.py": DEF})
    grave = repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    put(repo, "2024-02-01", "share", {"public/dead.html": graveyard.page_html("x", [grave], TODAY)})
    assert repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["never"] is True


def test_no_mail_address_from_a_commit_title():
    assert graveyard.plain("Fix by @alice, ask <bob@example.com>") == "Fix by (someone), ask (someone)"
    assert graveyard.plain("Remove @property") == "Remove @property"


def test_says_so_before_the_scan_when_it_cannot_write(repo, monkeypatch):
    put(repo, "2024-01-01", "start", {"app.py": DEF})
    monkeypatch.chdir(repo.root)
    monkeypatch.setattr("sys.argv", ["graveyard.py", "--out", "nowhere/x.html"])
    monkeypatch.setattr(graveyard, "dig", lambda *a: pytest.fail("scanned"))
    with pytest.raises(SystemExit, match="Cannot write"):
        graveyard.main()


def test_programs_do_not_come_from_the_current_folder(tmp_path, monkeypatch):
    fake = tmp_path / ("git.exe" if os.name == "nt" else "git")
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", os.environ["PATH"]]))
    assert os.path.dirname(graveyard.program("git")) != str(tmp_path)


def test_a_command_in_the_git_settings_is_not_run(repo):
    put(repo, "2024-01-01", "start", {"app.py": DEF})
    hook = repo.root / "hook.sh"
    hook.write_text("#!/bin/sh\ntouch ran\n")
    hook.chmod(0o755)
    repo.git("config", "core.fsmonitor", str(hook))
    graveyard.count_now(repo.root, [{"name": "old"}])
    assert not (repo.root / "ran").exists()


@pytest.mark.skipif(os.name == "nt", reason="the stand-in for Skylos is a shell script")
def test_no_stone_for_code_in_a_folder_of_tests(repo, monkeypatch, tmp_path):
    folders = ["typing_tests", "integration-tests", "contests"]
    repo.commit("2024-01-01", "start", app_py=DEF)
    found = [{"file": f"{n}/api.py", "name": "old", "line": 1, "type": "function"} for n in folders]
    stand_in = tmp_path / "skylos"
    stand_in.write_text("#!/bin/sh\ncat <<'END'\n" + json.dumps({"unused_functions": found}) + "\nEND\n")
    stand_in.chmod(0o755)
    monkeypatch.setattr(graveyard.sys, "executable", str(tmp_path / "python"))
    assert [x["path"] for x in graveyard.scan(str(repo.root))] == ["contests/api.py"]
