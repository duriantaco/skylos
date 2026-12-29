"""``skylos graveyard``: small Git histories with a known answer.

Most tests replace the scan with a fixed list. The ones at the end run the
whole command.
"""

import datetime as dt
import json
import os
import re
import subprocess

import pytest

import skylos.cli as cli
from skylos.commands import graveyard_cmd, scan_cmd
from skylos.graveyard import dig as digging
from skylos.graveyard.history import dates_in_order, spoken_age, title_without_people
from skylos.graveyard.reach import built_name_patterns, name_fits
from skylos.graveyard.render import page_html, terminal_text

TODAY = "2026-12-25"


def quiet(message):
    return None


class Repo:
    def __init__(self, root):
        self.root = root
        self.git("init", "-qb", "main", ".")

    def git(self, *args, day="2020-01-01"):
        env = {
            **os.environ,
            "HOME": str(self.root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "a",
            "GIT_AUTHOR_EMAIL": "a@example.invalid",
            "GIT_COMMITTER_NAME": "a",
            "GIT_COMMITTER_EMAIL": "a@example.invalid",
            "GIT_AUTHOR_DATE": f"{day}T12:00:00Z",
            "GIT_COMMITTER_DATE": f"{day}T12:00:00Z",
        }
        subprocess.run(
            ["git", *args], cwd=self.root, env=env, check=True, capture_output=True
        )

    def put(self, day, title, files):
        for path, text in files.items():
            file = self.root / path
            if text is None:
                file.unlink()
                continue
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(text.encode())
        self.git("add", "-A")
        self.git("commit", "-qm", title, day=day)

    def dig_listed(self, monkeypatch, listed):
        suspects = [digging.Suspect(**item) for item in listed]
        monkeypatch.setattr(
            digging, "find_suspects", lambda root, folder, tell: suspects
        )
        return digging.dig(self.root, ".", TODAY, quiet)

    def dig(self, monkeypatch, *found):
        listed = []
        for name, path, kind in found:
            lines = (self.root / path).read_text().splitlines()
            line = next(
                i
                for i, text in enumerate(lines, 1)
                if re.search(rf"(def|class) {name}\b", text)
            )
            listed.append({"name": name, "path": path, "line": line, "kind": kind})
        graves, rest = self.dig_listed(monkeypatch, listed)
        return {grave.name: grave.as_dict() for grave in graves}, rest


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    return Repo(root)


def run(repo, monkeypatch, *args):
    monkeypatch.chdir(repo.root)
    return graveyard_cmd.run_graveyard_command(list(args))


DEF = "def old(x):\n    return x\n"


def test_birth_last_use_and_the_commit_that_ended_it(repo, monkeypatch):
    repo.put(
        "2020-01-01",
        "start",
        {"app.py": DEF, "use.py": "from app import old\nprint(old(1))\n"},
    )
    repo.put("2021-03-04", "stop using it", {"use.py": "print(1)\n"})
    repo.put("2022-01-01", "later", {"other.py": "x = 1\n"})
    grave = repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    assert (grave["born"], grave["died"], grave["never"]) == (
        "2020-01-01",
        "2021-03-04",
        False,
    )
    assert grave["by"]["title"] == "stop using it"
    assert (grave["dead_for"], grave["lines"]) == ("5 years", 2)


def test_a_use_that_is_commented_out_ends_that_day(repo, monkeypatch):
    repo.put("2020-01-01", "start", {"app.py": DEF + "old(1)\n"})
    repo.put("2020-06-01", "comment it out", {"app.py": DEF + "# old(1)\n"})
    repo.put("2021-06-01", "drop the comment", {"app.py": DEF})
    assert (
        repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["died"]
        == "2020-06-01"
    )


def test_a_mention_in_a_comment_at_the_end_of_a_line_is_no_use(repo, monkeypatch):
    repo.put("2020-01-01", "start", {"app.py": DEF + "old(1)\n"})
    repo.put(
        "2020-06-01", "only a comment left", {"app.py": DEF + "x = 1  # was old(1)\n"}
    )
    assert (
        repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["died"]
        == "2020-06-01"
    )


@pytest.mark.parametrize(
    "use",
    [
        "d = dict(\n    **old({}),\n)\n",
        'page = f"""\n# {old(1)}\n"""\n',
        'css = f"""\na {{ color: #fff }} {old(1)}\n"""\n',
    ],
)
def test_a_use_that_looks_like_a_comment_still_counts(repo, monkeypatch, use):
    repo.put(
        "2024-01-01", "start", {"app.py": DEF, "use.py": "from app import *\n" + use}
    )
    assert repo.dig(monkeypatch, ("old", "app.py", "function")) == ({}, 1)


def test_no_dates_for_code_that_came_out_of_a_vendored_folder(repo, monkeypatch):
    repo.put("2018-01-01", "vendor it", {"app/vendor/lib.py": DEF + "old(1)\n"})
    repo.put("2021-01-01", "vendored use goes", {"app/vendor/lib.py": DEF})
    repo.put(
        "2023-01-01",
        "our own copy, theirs goes",
        {"app/vendor/lib.py": None, "app/util.py": DEF + "old(1)\n"},
    )
    repo.put("2024-01-01", "stop using ours", {"app/util.py": DEF})
    grave = repo.dig(monkeypatch, ("old", "app/util.py", "function"))[0]["old"]
    assert (grave["born"], grave["died"], grave["never"]) == (None, None, False)


def test_git_settings_of_the_user_change_nothing(repo, monkeypatch):
    repo.put(
        "2020-01-01",
        "start",
        {
            "app.py": DEF.replace("old", "_old"),
            "tests/test_app.py": "from app import _old\n",
        },
    )
    repo.git("config", "diff.noprefix", "true")
    grave = repo.dig(monkeypatch, ("_old", "app.py", "function"))[0]["_old"]
    assert (grave["born"], grave["never"], grave["visitors"]) == ("2020-01-01", True, 1)


def test_no_dates_from_half_a_history(repo, monkeypatch, tmp_path_factory):
    repo.put("2015-01-01", "start", {"app.py": DEF + "old(1)\n"})
    repo.put("2025-01-01", "stop", {"app.py": DEF})
    copy = Repo(tmp_path_factory.mktemp("copy"))
    copy.git("fetch", "-q", "--depth", "1", f"file://{repo.root}", "main")
    copy.git("reset", "-q", "--hard", "FETCH_HEAD")
    grave = copy.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    assert (grave["born"], grave["died"], grave["never"], grave["dead_for"]) == (
        None,
        None,
        False,
        None,
    )
    assert grave["epitaph"] == "Date of death unknown."


def test_no_stone_for_what_pip_or_jupyter_calls(repo, monkeypatch):
    repo.put(
        "2024-01-01",
        "start",
        {
            "backend.py": "def build_wheel(d):\n    pass\n",
            "view.py": "class View:\n    def _repr_html_(self):\n        return ''\n",
        },
    )
    (repo.root / "pyproject.toml").write_text(
        '[build-system]\nbuild-backend = "backend"\nbackend-path = ["."]\n'
    )
    repo.git("add", "-A")
    assert repo.dig(
        monkeypatch,
        ("build_wheel", "backend.py", "function"),
        ("_repr_html_", "view.py", "method"),
    ) == ({}, 2)


@pytest.mark.parametrize(
    "path, source, name",
    [
        (
            "plugin.py",
            "def pytest_collectreport(report):\n    pass\n",
            "pytest_collectreport",
        ),
        ("some.config.js", "export function setup(env) {\n}\n", "setup"),
    ],
)
def test_no_stone_for_what_a_tool_calls_by_convention(
    repo, monkeypatch, path, source, name
):
    (repo.root / path).write_text(source)
    repo.git("add", "-A")
    repo.git("commit", "-qm", "start")
    listed = [{"name": name, "path": path, "line": 1, "kind": "function"}]
    assert repo.dig_listed(monkeypatch, listed) == ([], 1)


def test_never_used(repo, monkeypatch):
    repo.put("2020-01-01", "start", {"app.py": DEF})
    grave = repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    assert grave["never"] and grave["died"] is None
    assert grave["epitaph"] == "Waited 6 years to be used."


def test_a_move_to_another_file_keeps_the_dates(repo, monkeypatch):
    repo.put("2020-01-01", "start", {"app.py": DEF + "old(1)\n"})
    repo.put("2020-02-01", "stop", {"app.py": DEF})
    repo.put("2023-01-01", "move", {"app.py": "x = 1\n", "new.py": DEF})
    grave = repo.dig(monkeypatch, ("old", "new.py", "function"))[0]["old"]
    assert (grave["born"], grave["died"]) == ("2020-01-01", "2020-02-01")


def test_never_is_not_said_when_the_name_was_used_before(repo, monkeypatch):
    repo.put("2019-01-01", "another old", {"lib.py": DEF + "old(1)\n"})
    repo.put("2019-06-01", "gone", {"lib.py": "x = 1\n"})
    repo.put("2024-01-01", "a new old", {"app.py": DEF})
    grave = repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    assert (grave["born"], grave["died"], grave["never"]) == ("2024-01-01", None, False)


def test_the_commit_that_came_to_remove_it(repo, monkeypatch):
    repo.put("2024-01-01", "start", {"app.py": DEF + "old(1)\n"})
    repo.put("2024-02-01", "Remove old helper", {"app.py": DEF})
    assert (
        repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["epitaph"]
        == "Survived its own removal."
    )


def test_only_its_own_tests_use_it(repo, monkeypatch):
    private = DEF.replace("old", "_old")
    repo.put(
        "2024-01-01",
        "start",
        {
            "app.py": private,
            "tests/test_app.py": "from app import _old\nassert _old(1)\n",
        },
    )
    grave = repo.dig(monkeypatch, ("_old", "app.py", "function"))[0]["_old"]
    assert (grave["visitors"], grave["never"], grave["epitaph"]) == (
        2,
        True,
        "Only its own tests still visit.",
    )


@pytest.mark.parametrize(
    "extra",
    [
        {"use.py": "from app import old\n"},
        {"names.py": "__all__ = ['old']\n"},
        {"readme.md": "Call `old` to start.\n"},
        {"tests/test_app.py": "from app import old\n"},
        {"native.c": 'PyObject_CallMethod(m, "old", 0);\n'},
    ],
)
def test_no_stone_when_anything_else_names_it(repo, monkeypatch, extra):
    repo.put("2024-01-01", "start", {"app.py": DEF, **extra})
    assert repo.dig(monkeypatch, ("old", "app.py", "function")) == ({}, 1)


@pytest.mark.parametrize(
    "source, name, kind",
    [
        ("class Old(Plugin):\n    pass\n", "Old", "class"),
        ("class Shell(Cmd):\n    def old(self):\n        pass\n", "old", "method"),
        ("@register\ndef old():\n    pass\n", "old", "function"),
        (
            "def old():\n    pass\n\ndef run(word):\n    return globals()[word]()\n",
            "old",
            "function",
        ),
        (
            "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    def old(x): return x\n",
            "old",
            "function",
        ),
        (
            "import sys\ndef old():\n    pass\n\ndef run(w):\n    return getattr(sys.modules[__name__], w)()\n",
            "old",
            "function",
        ),
        (
            "class A:\n    def do_old(self):\n        pass\n    def run(self, w):\n        getattr(self, 'do_' + w)()\n",
            "do_old",
            "method",
        ),
    ],
)
def test_no_stone_when_it_can_be_reached_another_way(
    repo, monkeypatch, source, name, kind
):
    repo.put("2024-01-01", "start", {"app.py": source})
    assert repo.dig(monkeypatch, (name, "app.py", kind)) == ({}, 1)


@pytest.mark.parametrize(
    "built", ['"load_" + x', 'f"load_{x}"', '"load_%s" % x', '"load_{}".format(x)']
)
def test_no_stone_when_another_file_builds_the_name(repo, monkeypatch, built):
    code = "def load_red():\n    return 1\n"
    repo.put(
        "2024-01-01",
        "start",
        {
            "app.py": code,
            "use.py": f"import app\ndef run(x):\n    return getattr(app, {built})()\n",
        },
    )
    assert repo.dig(monkeypatch, ("load_red", "app.py", "function")) == ({}, 1)


def test_getattr_on_a_value_cannot_reach_a_plain_function(repo, monkeypatch):
    repo.put(
        "2024-01-01",
        "start",
        {
            "app.py": DEF
            + "def row(x, keys):\n    return [getattr(x, k) for k in keys]\n"
        },
    )
    assert "old" in repo.dig(monkeypatch, ("old", "app.py", "function"))[0]


def test_a_page_from_last_time_changes_nothing(repo, monkeypatch):
    repo.put("2020-01-01", "start", {"app.py": DEF + "old(1)\n"})
    repo.put("2021-01-01", "stop", {"app.py": DEF})
    before = repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    (repo.root / "graveyard.html").write_text(
        page_html("r", [digging.Grave(**before)], TODAY)
    )
    repo.put("2022-01-01", "keep the page", {})
    assert repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"] == before


def test_people_are_not_named_in_merge_titles():
    title = "Merge pull request #12 from someone/their-branch"
    assert title_without_people(title) == "Merge pull request #12"


def test_years_never_round_up():
    start = dt.date(2020, 1, 1)
    for days, text in (
        (1, "1 day"),
        (59, "59 days"),
        (730, "23 months"),
        (1095, "2 years"),
        (1096, "3 years"),
    ):
        assert (
            spoken_age(start.isoformat(), (start + dt.timedelta(days=days)).isoformat())
            == text
        )


def test_a_folder_with_a_space_in_its_name(repo, monkeypatch):
    repo.put("2015-01-01", "start", {"my folder/app.py": DEF + "# old(1)\n"})
    repo.put("2024-01-01", "comment goes", {"my folder/app.py": DEF})
    grave = repo.dig(monkeypatch, ("old", "my folder/app.py", "function"))[0]["old"]
    assert (grave["born"], grave["never"]) == ("2015-01-01", True)


@pytest.mark.parametrize(
    "path, before", [("run.sh", ""), (".github/workflows/ci.yml", "run: |\n  ")]
)
def test_a_call_after_a_hash_in_a_shell_command_counts(repo, monkeypatch, path, before):
    call = "if [ ${#1} -gt 0 ]; then python -c 'import app; app.old(1)'; fi\n"
    repo.put("2024-01-01", "start", {"app.py": DEF, path: before + call})
    assert repo.dig(monkeypatch, ("old", "app.py", "function")) == ({}, 1)


def test_an_old_page_that_was_deleted_is_no_use(repo, monkeypatch):
    repo.put("2020-01-01", "start", {"app.py": DEF})
    grave = repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    repo.put(
        "2021-01-01",
        "share",
        {"dead.html": page_html("x", [digging.Grave(**grave)], TODAY)},
    )
    (repo.root / "dead.html").unlink()
    repo.put("2022-01-01", "unshare", {})
    assert (
        repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["never"] is True
    )


@pytest.mark.parametrize("path", ["run.sh", "tools/Makefile"])
def test_a_script_that_used_it_counts(repo, monkeypatch, path):
    repo.put(
        "2015-01-01",
        "start",
        {"app.py": DEF, path: "python -c 'import app; app.old(1)'\n"},
    )
    repo.put("2022-01-01", "script goes", {path: "echo\n"})
    grave = repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    assert (grave["died"], grave["never"]) == ("2022-01-01", False)


def test_taken_out_and_put_back(repo, monkeypatch):
    repo.put("2015-01-01", "start", {"app.py": DEF + "old(1)\n"})
    repo.put("2020-01-01", "out", {"app.py": "x = 1\n"})
    repo.put("2020-01-02", "back", {"app.py": DEF})
    assert (
        repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["never"] is False
    )


def test_no_dates_when_git_would_download_every_old_file(repo, monkeypatch):
    repo.put("2015-01-01", "start", {"app.py": DEF})
    repo.git("config", "remote.origin.promisor", "true")
    monkeypatch.setattr(
        digging, "read_history", lambda *a: pytest.fail("read the history")
    )
    assert (
        repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["born"] is None
    )


def test_no_stone_for_a_method_that_java_calls_through_py4j(repo, monkeypatch):
    listener = "class Listener:\n    def onEnd(self, end):\n        pass\n"
    repo.put(
        "2024-01-01",
        "start",
        {
            "app.py": listener
            + '\n    class Java:\n        implements = ["org.example.Listener"]\n',
            "plain.py": listener.replace("onEnd", "onStop"),
        },
    )
    graves, skipped = repo.dig(
        monkeypatch, ("onEnd", "app.py", "method"), ("onStop", "plain.py", "method")
    )
    assert (list(graves), skipped) == (["onStop"], 1)


@pytest.mark.parametrize(
    "name",
    [
        "process_request",
        "process_resource",
        "process_resource_ws",
        "process_response_async",
        "process_startup",
    ],
)
def test_no_stone_for_falcon_middleware(repo, monkeypatch, name):
    repo.put(
        "2024-01-01",
        "start",
        {
            "app.py": f"class Timer:\n    def {name}(self, req, resp, resource):\n        pass\n"
        },
    )
    assert repo.dig(monkeypatch, (name, "app.py", "method")) == ({}, 1)


def test_a_commit_from_the_future_gives_no_date(repo, monkeypatch):
    repo.put("2090-01-01", "start", {"app.py": DEF})
    assert (
        repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["born"] is None
    )
    assert not dates_in_order("99999-01-01", TODAY)


@pytest.mark.parametrize(
    "name",
    [
        "pytest_runtest_setup",
        "_repr_html_",
        "lambda_handler",
        "application",
        "FilterModule",
        "onOpen",
    ],
)
def test_no_stone_for_a_name_that_a_platform_looks_up(repo, monkeypatch, name):
    repo.put("2024-01-01", "start", {"app.py": f"def {name}(a):\n    pass\n"})
    assert repo.dig(monkeypatch, (name, "app.py", "function")) == ({}, 1)


@pytest.mark.parametrize(
    "path, source",
    [
        ("app.py", "def old(event, context):\n    pass\n"),
        ("app.py", "def old(environ, start_response):\n    pass\n"),
        ("app.py", "# for backwards compatibility\ndef old(a):\n    pass\n"),
        ("app.py", 'def old(a):\n    """Should only be used for unit tests."""\n'),
        ("app.py", "def old(a):  # kept for the mobile app\n    pass\n"),
        (
            "app.py",
            "def old(a):\n    # do not remove, the vendor calls this\n    pass\n",
        ),
        ("app.py", "# deprecated\n\ndef old(a):\n    pass\n"),
        ("app.py", "import fire\ndef old(a):\n    pass\nfire.Fire()\n"),
        ("page.tsx", "export default function old() {\n}\n"),
        ("src/pages/old.tsx", "export default function old() {\n}\n"),
        ("old.ts", "export function old() {\n}\n"),
        ("page.ts", "/**\n * @deprecated\n */\nexport function old() {\n}\n"),
    ],
)
def test_no_stone_for_code_that_is_there_for_a_reason(repo, monkeypatch, path, source):
    repo.put("2024-01-01", "start", {path: source})
    line = next(n for n, text in enumerate(source.split("\n"), 1) if "old(" in text)
    listed = [{"name": "old", "path": path, "line": line, "kind": "function"}]
    assert repo.dig_listed(monkeypatch, listed) == ([], 1)


def test_a_default_export_with_the_name_of_its_file_can_have_a_stone(repo, monkeypatch):
    repo.put(
        "2024-01-01", "start", {"src/old.tsx": "export default function old() {\n}\n"}
    )
    listed = [{"name": "old", "path": "src/old.tsx", "line": 1, "kind": "function"}]
    assert [grave.name for grave in repo.dig_listed(monkeypatch, listed)[0]] == ["old"]


def test_a_use_in_a_submodule_or_in_utf16_counts(repo, monkeypatch, tmp_path_factory):
    repo.put("2024-01-01", "start", {"app.py": DEF + "def other(x):\n    return x\n"})
    (repo.root / "run.ps1").write_text("python -c 'app.old(1)'", "utf-16")
    inner = Repo(tmp_path_factory.mktemp("inner"))
    inner.put("2024-01-01", "start", {"tool.py": "from app import other\n"})
    repo.git(
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "-q",
        str(inner.root),
        "inner",
    )
    repo.put("2024-02-01", "add both", {})
    assert repo.dig(
        monkeypatch, ("old", "app.py", "function"), ("other", "app.py", "function")
    ) == ({}, 2)


def test_built_names_stay_quick_and_never_crash(repo):
    long = "getattr(x, " + " + ".join(["'a'"] * 3000) + ")\n"
    repo.put(
        "2024-01-01",
        "start",
        {
            "a.py": "getattr(x, '" + "%s" * 40 + "_log' % y)\n",
            "b.py": long,
            "c.py": "getattr(x, f'do_{w}_now')\n",
        },
    )
    built = built_name_patterns(repo.root)
    fits = [
        n
        for n in ("a" * 60 + "_log", "do_it_now", "do_now", "do_it_later", "a_" * 40)
        if any(name_fits(n, t) for t in built)
    ]
    assert fits == ["a" * 60 + "_log", "do_it_now"]


def test_a_name_put_together_from_two_plain_pieces(repo, monkeypatch):
    repo.put(
        "2024-01-01",
        "start",
        {"app.py": DEF, "main.py": "import app\napp.__dict__['o' + 'ld'](1)\n"},
    )
    assert repo.dig(monkeypatch, ("old", "app.py", "function")) == ({}, 1)


def test_a_page_saved_under_another_name_is_no_use(repo, monkeypatch):
    repo.put("2024-01-01", "start", {"app.py": DEF})
    grave = repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]
    repo.put(
        "2024-02-01",
        "share",
        {"public/dead.html": page_html("x", [digging.Grave(**grave)], TODAY)},
    )
    assert (
        repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["never"] is True
    )


def test_no_mail_address_from_a_commit_title():
    assert (
        title_without_people("Fix by @alice, ask <bob@example.com>")
        == "Fix by (someone), ask (someone)"
    )
    assert title_without_people("Remove @property") == "Remove @property"


def test_a_command_in_the_git_settings_is_not_run(repo):
    repo.put("2024-01-01", "start", {"app.py": DEF})
    hook = repo.root / "hook.sh"
    hook.write_text("#!/bin/sh\ntouch ran\n")
    hook.chmod(0o755)
    repo.git("config", "core.fsmonitor", str(hook))
    digging.read_mentions(repo.root, {"old"})
    assert not (repo.root / "ran").exists()


def grave(**changes):
    fields = {
        "name": "old",
        "path": "app.py",
        "line": 1,
        "kind": "function",
        "lines": 2,
        "visitors": 0,
    }
    return digging.Grave(**{**fields, **changes})


def test_the_page_cannot_be_broken_by_a_name():
    page = page_html(
        "<i>repo", [grave(name="</script><b>", epitaph="x", days=1)], TODAY
    )
    data = re.search(
        r'<script id="data" type="application/json">(.*?)</script>', page, re.S
    )
    assert json.loads(data[1])["graves"][0]["name"] == "</script><b>"
    assert "<i>repo" not in page.replace(data[1], "")


def test_the_list_says_when_it_was_introduced_and_last_used():
    graves = [
        grave(
            born="2011-01-27",
            died="2011-04-18",
            dead_for="15 years",
            days=5680,
            epitaph="x",
        ),
        grave(
            name="idle",
            born="2020-02-01",
            never=True,
            dead_for="6 years",
            days=2300,
            epitaph="y",
        ),
        grave(name="lost", epitaph="z"),
    ]
    rows = [
        line.split() for line in terminal_text("project", graves, 0, 100).split("\n")
    ]
    assert ["introduced", "last", "used", "dead", "for"] in rows
    assert ["old", "Jan", "2011", "Apr", "2011", "15", "years", "app.py:1"] in rows
    assert ["idle", "Feb", "2020", "never", "6", "years", "app.py:1"] in rows
    assert ["lost", "unknown", "unknown", "unknown", "app.py:1"] in rows


def test_a_file_name_cannot_send_commands_to_the_terminal():
    text = terminal_text("a\x1b[2J", [grave(path="b\x1b[2J.py", epitaph="x")], 0, 100)
    assert "\x1b" not in text


@pytest.mark.parametrize("link", [False, True])
def test_never_writes_over_something_it_did_not_make(repo, monkeypatch, capsys, link):
    repo.put("2024-01-01", "start", {"app.py": DEF})
    other = repo.root / "notes.txt"
    other.write_text("mine")
    page = repo.root / "graveyard.html"
    page.symlink_to(other) if link else page.write_text("mine")
    monkeypatch.setattr(graveyard_cmd, "dig", lambda *a: pytest.fail("scanned"))
    assert run(repo, monkeypatch) == 2
    assert "not a page this made" in capsys.readouterr().err
    assert page.read_text() == "mine"


def test_stops_when_files_are_not_checked_out(repo, monkeypatch, capsys):
    repo.put("2024-01-01", "start", {"app.py": DEF, "use.py": "from app import old\n"})
    repo.git("update-index", "--skip-worktree", "use.py")
    assert run(repo, monkeypatch) == 2
    assert "not checked out" in capsys.readouterr().err


def test_says_so_before_the_scan_when_it_cannot_write(repo, monkeypatch, capsys):
    repo.put("2024-01-01", "start", {"app.py": DEF})
    monkeypatch.setattr(graveyard_cmd, "dig", lambda *a: pytest.fail("scanned"))
    assert run(repo, monkeypatch, "--out", "nowhere/x.html") == 2
    assert "Cannot write" in capsys.readouterr().err


@pytest.mark.parametrize(
    "target, reason", [(".", "git: "), ("nowhere", "does not exist")]
)
def test_says_so_outside_a_repository(tmp_path, monkeypatch, capsys, target, reason):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert graveyard_cmd.run_graveyard_command([target]) == 2
    assert reason in capsys.readouterr().err


def test_a_repository_without_a_commit_has_no_dates(repo, monkeypatch):
    (repo.root / "app.py").write_text(DEF)
    repo.git("add", "-A")
    assert (
        repo.dig(monkeypatch, ("old", "app.py", "function"))[0]["old"]["born"] is None
    )


def test_says_what_to_do_when_the_scan_dies(repo, monkeypatch, capsys):
    repo.put("2024-01-01", "start", {"app.py": DEF})
    monkeypatch.setattr(digging, "_SCAN_ENTRY", "import os; os._exit(137)")
    assert run(repo, monkeypatch) == 2
    assert "try one folder, such as: skylos graveyard src/" in capsys.readouterr().err


def test_no_stone_for_code_in_a_folder_of_tests(repo, monkeypatch):
    folders = ["typing_tests", "integration-tests", "contests"]
    found = [{"file": f"{n}/api.py", "name": "old", "line": 1} for n in folders]
    monkeypatch.setattr(digging, "_run_scan", lambda *a: {"unused_functions": found})
    suspects = digging.find_suspects(repo.root, ".", quiet)
    assert [suspect.path for suspect in suspects] == ["contests/api.py"]


def test_the_whole_command_on_a_small_repository(repo, monkeypatch, capsys):
    main = "from app import live\n\nif __name__ == '__main__':\n    print(live(1))\n"
    live = "def live(x):\n    return x\n\n\n"
    repo.put(
        "2015-01-01",
        "start",
        {"app.py": live + DEF, "main.py": main + "    import app\n    app.old(1)\n"},
    )
    repo.put("2018-06-01", "stop using it", {"main.py": main})
    before = {p.name: p.read_bytes() for p in repo.root.iterdir() if p.is_file()}
    monkeypatch.chdir(repo.root)
    monkeypatch.setattr("sys.argv", ["skylos", "graveyard"])
    with pytest.raises(SystemExit) as done:
        cli.main()
    assert done.value.code in (0, None)
    shown = capsys.readouterr().out
    assert re.search(r"old +Jan 2015 +Jun 2018 +\d+ years +app\.py:5", shown)
    assert "live" not in shown
    page = (repo.root / "graveyard.html").read_text()
    assert '"died": "2018-06-01"' in page
    assert (
        before.items()
        <= {p.name: p.read_bytes() for p in repo.root.iterdir() if p.is_file()}.items()
    )


def test_json_writes_no_page(repo, monkeypatch, capsys):
    repo.put("2015-01-01", "start", {"app.py": DEF})
    assert run(repo, monkeypatch, "--json") == 0
    assert [item["name"] for item in json.loads(capsys.readouterr().out)] == ["old"]
    assert not (repo.root / "graveyard.html").exists()


def test_code_in_the_repository_is_not_run(repo, monkeypatch, capsys):
    trap = "open('ran', 'w').close()\n"
    traps = {
        "json.py": trap,
        "skylos.py": trap,
        "sitecustomize.py": trap,
        "conftest.py": trap,
    }
    repo.put("2024-01-01", "start", {"app.py": DEF, **traps})
    assert run(repo, monkeypatch, "--json") == 0
    assert "old" in capsys.readouterr().out
    assert not (repo.root / "ran").exists()


@pytest.mark.parametrize(
    "result, has_git, shown",
    [
        ({"unused_functions": [{"name": "old"}]}, True, True),
        ({"unused_classes": [{"name": "Old"}]}, True, True),
        ({"unused_imports": [{"name": "os"}]}, True, False),
        ({"unused_functions": [{"name": "old"}]}, False, False),
    ],
)
def test_a_scan_points_to_the_graveyard_when_it_can_date_something(
    tmp_path, capsys, result, has_git, shown
):
    if has_git:
        (tmp_path / ".git").mkdir()
    scan_cmd._print_local_next_steps(
        cli.Console(width=200),
        tmp_path,
        dated_code=scan_cmd._can_date_unused_code(result, tmp_path),
    )
    assert ("skylos graveyard" in capsys.readouterr().out) is shown
