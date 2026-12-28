"""Which lines can refer to a definition, and which only spell its name."""

import json
import logging
import os
from unittest.mock import call, patch

import pytest

from skylos.analyzer import analyze
from skylos.core import python_name_mentions
from skylos.core.grep_verify_common import grep_verification_scope
from skylos.core.python_name_mentions import name_mentions
from skylos.core.python_reference_index import reference_index


def elsewhere(tmp_path, source, *, parameters=True):
    """Lines that spell ``target`` and cannot mean the definition outside."""
    path = tmp_path / "module.py"
    path.write_text(source, encoding="utf-8")
    mentions = name_mentions(str(path))
    return [
        number
        for number, text in enumerate(source.split("\n"), 1)
        if "target" in text and mentions.elsewhere("target", number, parameters=parameters)
    ]


def body(*lines):
    return "\n".join(["def run(on, items):", *(f"    {line}" for line in lines), ""])


@pytest.mark.parametrize(
    "lines",
    [
        ["target = on", "return target"],
        ["target: int = on", "target += 1", "del target"],
        ["for target in items:", "    print(target)"],
        ["with on as target:", "    print(target)"],
        ["try:", "    pass", "except ValueError as target:", "    print(target)"],
        ["return [target for target in items if target]"],
        ["if target := on:", "    return target"],
        ["return [(target := item) for item in items], target"],
        ["match on:", "    case target:", "        return target"],
        ["match on:", "    case [*target]:", "        return target"],
        ["match on:", "    case int() as target:", "        return target"],
        ["target = on", "def inner():", "    return target", "return inner"],
        ["def target():", "    return 1", "return target"],
        ["class target:", "    pass", "return target()"],
        ["return lambda target: target"],
        ["target, rest = items", "return target + rest"],
        ["é = 'é'; target = on", "return é, target"],
    ],
)
def test_a_functions_own_variable_is_not_the_outer_definition(tmp_path, lines):
    source = body(*lines)
    spelled = [n for n, text in enumerate(source.split("\n"), 1) if "target" in text]
    assert elsewhere(tmp_path, source) == spelled


@pytest.mark.parametrize(
    "lines",
    [
        ["return target()"],
        ["return on.target"],
        ["global target", "target = on", "return target"],
        ["from lib import target", "return target"],
        ["import target", "return target"],
        ["return [x for x in target()]"],
        ["def inner(act=target):", "    return act", "return inner"],
        ["@target", "def inner():", "    return 1", "return inner"],
        ["return on(target=1)"],
        ["class Inner:", "    target = 1", "    copy = target", "return Inner"],
        ["return f'{target()}'"],
    ],
)
def test_names_that_can_reach_outside_stay_evidence(tmp_path, lines):
    assert elsewhere(tmp_path, body(*lines)) == []


def test_one_outside_mention_keeps_the_whole_line(tmp_path):
    source = body("target = on.target", "return target")
    assert elsewhere(tmp_path, source) == [3]


def test_a_comprehension_reads_its_first_source_outside(tmp_path):
    assert elsewhere(tmp_path, "done = [target for target in target()]\n") == []
    assert elsewhere(tmp_path, "done = [target for target in items]\n") == [1]


def test_module_level_names_are_never_private(tmp_path):
    source = "target = 1\nfor target in items:\n    print(target)\n"
    assert elsewhere(tmp_path, source) == []


def test_a_parameter_may_be_filled_by_the_function_of_that_name(tmp_path):
    source = "def run(target):\n    return target\n"
    assert elsewhere(tmp_path, source) == [1, 2]
    assert elsewhere(tmp_path, source, parameters=False) == [2]
    method = "class Job:\n    def run(self, target):\n        return target\n"
    assert elsewhere(tmp_path, method, parameters=False) == [2, 3]


def test_docstrings_describe_and_examples_run(tmp_path):
    source = (
        '"""target is documented.\n\n>>> target(1)\n2\n"""\n'
        'TEXT = """\ntarget()\n"""\n'
    )
    assert elsewhere(tmp_path, source) == [1]


def test_form_feeds_do_not_shift_lines(tmp_path):
    assert elsewhere(tmp_path, "x = 1\n\x0c\n" + body("target = on")) == [4]


def unused(folder, *, grep_verify=True):
    logging.getLogger("Skylos").setLevel(logging.WARNING)
    report = json.loads(analyze(str(folder), conf=60, grep_verify=grep_verify))
    return {
        item["name"].rsplit(".", 1)[-1]
        for kind in ("functions", "classes", "variables")
        for item in report[f"unused_{kind}"]
    }


def test_local_variables_do_not_hide_unused_definitions(tmp_path):
    (tmp_path / "lib.py").write_text(
        "def settings():\n    return 1\n\n\ndef summary():\n    return 2\n\n\n"
        "class Report:\n    pass\n\n\nclass Used:\n    def total(self):\n        return 3\n"
    )
    (tmp_path / "app.py").write_text(
        "import lib\n\n\ndef main(items):\n    settings = items\n"
        "    total = [Report for Report in items]\n"
        "    return settings, total, lib.summary(), lib.Used()\n\n\nprint(main([]))\n"
    )
    found = unused(tmp_path)
    assert {"settings", "Report", "total"} <= found
    assert not {"summary", "Used"} & found


def test_incomplete_sibling_walk_keeps_possible_method_reference(tmp_path):
    library = tmp_path / "lib.py"
    library.write_text(
        "def settings():\n    return 1\n\n\ndef summary():\n    return 2\n\n\n"
        "class Report:\n    pass\n\n\nclass Used:\n    def total(self):\n        return 3\n"
    )
    terms = "+".join(["v"] * 700)
    (tmp_path / "app.py").write_text(
        "import lib\n\n\ndef main(items):\n    settings = items\n"
        "    total = [Report for Report in items]\n"
        "    return settings, total, lib.summary(), lib.Used()\n\n\nprint(main([]))\n"
        f"\nv = 1\nTOTAL = {terms}\n"
    )
    assert unused(library) == {"settings", "Report"}


def test_comments_and_strings_do_not_use_up_the_search(tmp_path):
    (tmp_path / "a_lib.py").write_text(
        "def called_late():\n    return 1\n\n\ndef only_described():\n    return 2\n"
    )
    for number in range(40):
        (tmp_path / f"b_{number:02d}.py").write_text(
            "# called_late and only_described\nprint('called_late only_described')\n"
        )
    (tmp_path / "z_app.py").write_text(
        "from importlib import import_module\n\nparts = {'x': import_module('a_lib')}\n"
        "print(parts['x'].called_late())\n"
    )
    assert unused(tmp_path, grep_verify=False) >= {"only_described"}
    found = unused(tmp_path)
    assert "only_described" in found
    assert "called_late" not in found


@pytest.mark.parametrize(
    "lookup",
    [
        "globals()[sys.argv[1]]()",
        "vars()[sys.argv[1]]()",
        "eval(sys.argv[1])",
        "getattr(sys.modules[__name__], sys.argv[1])()",
        "print(__doc__)",
        "fire.Fire()",
    ],
)
def test_a_documented_command_is_found_by_its_name(tmp_path, lookup):
    (tmp_path / "tasks.py").write_text(
        '"""Project tasks.\n\n    python tasks.py build\n"""\n\n'
        "import sys\n\nimport fire\n\n\ndef build():\n    print('build')\n\n\n"
        f"def spare():\n    print('spare')\n\n\n{lookup}\n"
    )
    assert "build" not in unused(tmp_path)


def test_a_documented_function_nobody_looks_up_is_unused(tmp_path):
    (tmp_path / "tasks.py").write_text(
        '"""Project tasks.\n\n    python tasks.py build\n"""\n\n\n'
        "def build():\n    print('build')\n\n\nprint(getattr(build, 'missing', 1) and 2)\n"
    )
    (tmp_path / "other.py").write_text(
        '"""Other tasks.\n\n    python other.py clean\n"""\n\n\n'
        "def clean():\n    print('clean')\n\n\nprint('ready')\n"
    )
    assert "clean" in unused(tmp_path)


PROVIDERS = (
    "class Providers:\n    def settings(self):\n        return 1\n\n"
    "    def leftover(self):\n        return 2\n"
)


def provided(tmp_path, names):
    (tmp_path / "providers.py").write_text(PROVIDERS)
    (tmp_path / "pages.py").write_text("def index(settings):\n    return settings\n")
    (tmp_path / "app.py").write_text(
        "import inspect\nfrom pages import index\nfrom providers import Providers\n\n\n"
        f"def call(fn, source):\n    names = {names}\n"
        "    return fn(*[getattr(source, name)() for name in names])\n\n\n"
        "print(call(index, Providers()))\n"
    )
    return unused(tmp_path)


def test_a_parameter_can_choose_the_method_of_its_name(tmp_path):
    assert "settings" not in provided(tmp_path, "inspect.signature(fn).parameters")


def test_a_parameter_chooses_no_method_without_reading_signatures(tmp_path):
    assert "settings" in provided(tmp_path, "[]")


def test_unrelated_signature_call_does_not_select_provider_methods(tmp_path):
    (tmp_path / "documents.py").write_text(
        "import inspect as ins\n\ndef stamp(document):\n"
        "    return ins.getdoc(document), document.signature()\n"
    )
    assert "settings" in provided(tmp_path, "[]")


@pytest.mark.parametrize(
    ("page", "handler", "inspector"),
    [
        (
            "class Page:\n    def index(self, settings):\n        return settings\n",
            "Page().index",
            "inspect",
        ),
        (
            "def make():\n    def index(settings):\n        return settings\n    return index\n",
            "make()",
            "inspect",
        ),
        ("def index(settings):\n    return settings\n", "index", "ins"),
    ],
)
def test_signature_dispatch_on_callables(tmp_path, page, handler, inspector):
    (tmp_path / "providers.py").write_text(PROVIDERS)
    (tmp_path / "pages.py").write_text(page)
    app = tmp_path / "app.py"
    statement = "import inspect" if inspector == "inspect" else f"import inspect as {inspector}"
    app.write_text(
        f"{statement}\nimport pages\nfrom providers import Providers\n\n"
        "def call(fn, source):\n"
        f"    names = {inspector}.signature(fn).parameters\n"
        "    return fn(*(getattr(source, name)() for name in names))\n\n"
        f"print(call(pages.{handler}, Providers()))\n"
    )
    found = unused(tmp_path)
    assert "settings" not in found
    assert "leftover" in found

    app.write_text(
        f"import pages\nfrom providers import Providers\nprint(pages.{handler}(1), Providers())\n"
    )
    assert {"settings", "leftover"} <= unused(tmp_path)


def test_same_size_replacements_refresh_both_indexes(tmp_path):
    path = tmp_path / "app.py"
    for module, name in [("proxy", "first"), ("model", "other")]:
        incoming = tmp_path / "incoming.py"
        incoming.write_text(
            f"from {module} import fetch\n{module}.fetch()\n"
            f"def run({name}):\n    return {name}\n"
        )
        os.utime(incoming, (1_700_000_000, 1_700_000_000))
        incoming.replace(path)
        with grep_verification_scope(tmp_path, []):
            index = reference_index(path)
            mentions = name_mentions(str(path))
            assert index.imports["fetch"][0].module == module
            assert index.dotted == {f"{module}.fetch": 2}
            assert mentions.elsewhere(name, 4, parameters=True)
            assert reference_index(path) is index
            assert name_mentions(str(path)) is mentions


def test_one_word_count_per_source_line(tmp_path):
    path = tmp_path / "unpack.py"
    names = [f"item_{index}" for index in range(80)]
    assignment = f"    {', '.join(names)} = values"
    path.write_text(f"def convert(values):\n{assignment}\n    return item_0\n")
    with patch.object(python_name_mentions, "_WORD", wraps=python_name_mentions._WORD) as words:
        mentions = name_mentions(str(path))
    assert all(mentions.elsewhere(name, 2, parameters=True) for name in names)
    assert words.findall.call_args_list.count(call(assignment)) == 1
