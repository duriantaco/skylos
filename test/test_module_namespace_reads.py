"""Functions picked from their own module by a name known only at run time."""

from __future__ import annotations

import json
import textwrap

import pytest

from skylos.analyzer import analyze
from test.fixture_paths import write_fixture

_MODULE = """
{imports}


def cmd_train():
    return 1


def cmd_eval():
    return 2


def helper():
    return 3


if __name__ == "__main__":
    {read}
"""


def _reported(root) -> set[str]:
    result = json.loads(analyze(str(root), conf=60, grep_cache=False))
    return {item["simple_name"] for item in result["unused_functions"]}


def _scan(root, imports: str, read: str) -> set[str]:
    write_fixture(root, "job.py", _MODULE.format(imports=imports, read=read).lstrip())
    return _reported(root)


@pytest.mark.parametrize(
    ("imports", "read"),
    [
        ("import sys", "globals()[sys.argv[1]]()"),
        ("import sys", "globals().get(sys.argv[1])()"),
        ("import sys", "vars()[sys.argv[1]]()"),
        ("import sys", "names = globals(); names[sys.argv[1]]()"),
        ("import sys\nnames = globals()", "names[sys.argv[1]]()"),
        ("import sys", "vars(sys.modules[__name__])[sys.argv[1]]()"),
        ("import sys", "sys.modules[__name__].__dict__[sys.argv[1]]()"),
        ("", "[item() for item in list(globals().values()) if callable(item)]"),
        ("import inspect, sys", "print(inspect.getmembers(sys.modules[__name__]))"),
        (
            "import sys\nfrom inspect import getmembers, isfunction",
            "print(getmembers(sys.modules[__name__], isfunction))",
        ),
        ("import fire", "fire.Fire()"),
        ("from fire import Fire", "Fire(name='job')"),
    ],
)
def test_run_time_names_keep_every_function_of_the_module(tmp_path, imports, read):
    assert _scan(tmp_path, imports, read) == set()


@pytest.mark.parametrize(
    ("imports", "read"),
    [
        ("import sys", "globals()[f'cmd_{sys.argv[1]}']()"),
        ("import sys", "globals()['cmd_' + sys.argv[1]]()"),
        ("import sys", "globals().get('cmd_' + sys.argv[1])()"),
    ],
)
def test_partly_known_names_keep_only_matching_functions(tmp_path, imports, read):
    assert _scan(tmp_path, imports, read) == {"helper"}


@pytest.mark.parametrize(
    ("imports", "read", "used"),
    [
        ("", "globals()['cmd_train']()", {"cmd_train"}),
        ("", "globals().get('cmd_train')()", {"cmd_train"}),
        ("import sys", "globals()[sys.argv[1]] = cmd_train()", {"cmd_train"}),
        ("", "print(globals().keys())", set()),
        ("names = globals()", "names['cmd_train']()", {"cmd_train"}),
        ("names = globals()", "names['cmd_new'] = 1", set()),
        ("import fire", "fire.Fire(cmd_train)", {"cmd_train"}),
        ("import fire", "fire.Fire(component=cmd_train)", {"cmd_train"}),
        ("import inspect, json", "print(inspect.getmembers(json))", set()),
        ("import sys\nglobals = dict", "globals()[sys.argv[1]]()", set()),
        ("import sys", "sys.argv[1]", set()),
    ],
)
def test_other_reads_leave_unused_functions_reported(tmp_path, imports, read, used):
    expected = {"cmd_train", "cmd_eval", "helper"} - used
    assert _scan(tmp_path, imports, read) == expected


_HELPER = """
def pick(name):
    return {lookup}


{calls}
"""
_LOOKUPS = {
    "own": "globals()[name]()",
    "own_get": "globals().get(name)()",
    "other": "getattr(jobs, name)()",
}


def _scan_helper(root, lookup: str, calls: str) -> set[str]:
    helper = _HELPER.format(lookup=_LOOKUPS[lookup], calls=calls)
    jobs = _MODULE.format(imports="", read="print(1)")
    if lookup == "other":
        write_fixture(root, "jobs.py", jobs.lstrip())
        write_fixture(root, "app.py", f"import sys\n\nimport jobs\n\n{helper}")
    else:
        write_fixture(root, "app.py", f"import sys\n{jobs}\n{helper}")
    return _reported(root)


@pytest.mark.parametrize("lookup", _LOOKUPS)
@pytest.mark.parametrize(
    "calls",
    [
        "pick('cmd_train')",
        "pick(name='cmd_train')",
        "def outer(word):\n    return pick(word)\n\n\nouter('cmd_train')",
    ],
)
def test_fixed_names_from_every_caller_keep_only_those(tmp_path, lookup, calls):
    assert _scan_helper(tmp_path, lookup, calls) == {"cmd_eval", "helper"}


@pytest.mark.parametrize("lookup", _LOOKUPS)
@pytest.mark.parametrize(
    "calls",
    [
        "pick('cmd_train')\npick(sys.argv[1])",
        "pick('cmd_train')\npick(*sys.argv[1:])",
        "pick('cmd_train')\npick(**{'name': sys.argv[1]})",
        "pick('cmd_train')\nlist(map(pick, sys.argv[1:]))",
        "pick('cmd_train')\nchoose = pick\nchoose(sys.argv[1])",
        "pick('cmd_train')\nsys.modules[__name__].pick(sys.argv[1])",
        (
            "def outer(word):\n    word = sys.argv[1]\n    return pick(word)\n\n\n"
            "outer('cmd_train')"
        ),
    ],
)
def test_one_unknown_caller_keeps_every_function(tmp_path, lookup, calls):
    assert _scan_helper(tmp_path, lookup, calls) == set()


def test_lookup_in_an_unused_function_keeps_nothing(tmp_path):
    write_fixture(
        tmp_path,
        "job.py",
        "def leaf():\n    return 1\n\n\ndef pick(name):\n    return globals()[name]()\n",
    )
    assert _reported(tmp_path) == {"leaf", "pick"}


@pytest.mark.parametrize("base", ["", "(object)"])
def test_explicit_object_parent_changes_nothing(tmp_path, base):
    source = f"""
        class Basket{base}:
            def total(self):
                return 1

            def forgotten(self):
                return 2


        print(Basket().total(), eval("1"))
    """
    write_fixture(tmp_path, "shop/__init__.py", "")
    write_fixture(tmp_path, "shop/basket.py", textwrap.dedent(source).lstrip())
    assert _reported(tmp_path) == {"forgotten"}


def test_a_project_class_called_object_is_still_a_parent(tmp_path):
    write_fixture(
        tmp_path,
        "shop.py",
        textwrap.dedent(
            """
            class object:
                def run(self):
                    return self.step()

                def step(self):
                    raise NotImplementedError


            class Basket(object):
                def step(self):
                    return 2


            print(Basket().run())
            """
        ).lstrip(),
    )
    assert _reported(tmp_path) == set()


_PICKER = """
def cmd_train():
    return 1


def cmd_eval():
    return 2


def pick(name):
    return globals()[name]()
"""


def _scan_picker(root, caller: str) -> set[str]:
    write_fixture(root, "job.py", _PICKER.lstrip())
    write_fixture(root, "app.py", caller)
    result = json.loads(
        analyze(str(root), conf=60, grep_cache=False, grep_verify=False)
    )
    return {item["simple_name"] for item in result["unused_functions"]}


@pytest.mark.parametrize(
    ("caller", "unused"),
    [
        ("from job import pick as run\nprint(run('cmd_train'))\n", {"cmd_eval"}),
        (
            "from job import pick as run\nprint(run('cmd_train'), run('cmd_eval'))\n",
            set(),
        ),
        (
            "import sys\nfrom job import pick as run\nprint(run(sys.argv[1]))\n",
            set(),
        ),
        (
            "from job import pick as run\nchosen = run\n"
            "print(run('cmd_train'), chosen('cmd_' + 'eval'))\n",
            set(),
        ),
    ],
    ids=["one name", "both names", "computed name", "passed on"],
)
def test_a_renamed_import_is_followed_to_its_calls(tmp_path, caller, unused):
    assert _scan_picker(tmp_path, caller) == unused


@pytest.mark.parametrize(
    ("caller", "unused"),
    [
        (
            "import job\njob.cmd_train = job.cmd_eval\nprint(job.pick('cmd_train'))\n",
            {"cmd_train"},
        ),
        (
            "import job\nprint(job.pick('cmd_train'))\njob.cmd_train = job.cmd_eval\n",
            set(),
        ),
        (
            "import job\nold = job.cmd_train\njob.cmd_train = lambda: old()\n"
            "print(job.pick('cmd_train'), job.pick('cmd_eval'))\n",
            set(),
        ),
        (
            "import job\nimport other\nother.cmd_train = job.cmd_eval\n"
            "print(job.pick('cmd_train'))\n",
            set(),
        ),
    ],
    ids=["before the call", "after the call", "wrapped", "another module"],
)
def test_a_member_replaced_before_every_call_never_runs(tmp_path, caller, unused):
    write_fixture(tmp_path, "other.py", "")
    assert _scan_picker(tmp_path, caller) == unused
