"""Static reflection regressions; fixture source is never executed."""

import json
import textwrap

import pytest

from skylos.analyzer import analyze
from skylos.core.safe_cache_io import write_text_no_symlink


def _scan(tmp_path, files, grep_verify=False):
    for name, source in files.items():
        assert write_text_no_symlink(tmp_path / name, textwrap.dedent(source).lstrip())
    result = json.loads(
        analyze(str(tmp_path.resolve()), trace_file=False, grep_verify=grep_verify)
    )
    assert not result.get("analysis_errors")
    return result, {item["full_name"] for item in result["unused_functions"]}


@pytest.mark.parametrize("grep_verify", [False, True])
def test_self_dispatch_does_not_mask_unrelated_module(tmp_path, grep_verify):
    result, unused = _scan(
        tmp_path,
        {
            "dispatch.py": """
                class Dispatcher:
                    def dispatch(self, action, amount):
                        return getattr(self, f"do_{action}")(amount)
                    def do_refund(self, amount):
                        return amount
                Dispatcher().dispatch("refund", 1)
            """,
            "billing.py": """
                def legacy_invoice(amount):
                    return legacy_discount(amount)
                def legacy_discount(amount):
                    return amount * 0.8
            """,
        },
        grep_verify,
    )
    assert {"billing.legacy_invoice", "billing.legacy_discount"} <= unused
    assert "dispatch.Dispatcher.do_refund" not in unused


@pytest.mark.parametrize(
    "expression", ['f"do_{action}_now"', '"do_" + action + "_now"']
)
@pytest.mark.parametrize("assigned", [False, True])
def test_attribute_pattern_is_bounded_to_receiver_and_spelling(
    tmp_path, expression, assigned
):
    lookup = "attribute" if assigned else expression
    assignment = f"attribute = {expression}" if assigned else "pass"
    _, unused = _scan(
        tmp_path,
        {
            "dispatch.py": f"""
                class Dispatcher:
                    def dispatch(self, action):
                        {assignment}
                        return getattr(self, {lookup})()
                    def do_refund_now(self):
                        return 1
                    def obsolete(self):
                        return 2
                    def do_refund_later(self):
                        return 3
                class Unrelated:
                    def do_refund_now(self):
                        return 4
                def do_global_now():
                    return 5
                Unrelated()
                Dispatcher().dispatch("refund")
            """
        },
    )
    assert "dispatch.Dispatcher.do_refund_now" not in unused
    assert {
        "dispatch.Dispatcher.obsolete",
        "dispatch.Dispatcher.do_refund_later",
        "dispatch.Unrelated.do_refund_now",
        "dispatch.do_global_now",
    } <= unused


@pytest.mark.parametrize("lookup", ['"perform"', "name"])
def test_returned_attribute_and_default_callback_stay_possible(tmp_path, lookup):
    _, unused = _scan(
        tmp_path,
        {
            "dispatch.py": f"""
                def fallback():
                    return 0
                class Dispatcher:
                    def lookup(self, name):
                        return getattr(self, {lookup}, fallback)
                    def perform(self):
                        return 1
                Dispatcher().lookup("perform")()
            """,
            "billing.py": "def obsolete():\n    return 2\n",
        },
    )
    assert "dispatch.Dispatcher.perform" not in unused
    assert "dispatch.fallback" not in unused
    assert "billing.obsolete" in unused


def test_known_module_lookup_does_not_mask_other_modules(tmp_path):
    _, unused = _scan(
        tmp_path,
        {
            "dispatch.py": "import handlers\ngetattr(handlers, input())()\n",
            "handlers.py": "def handle_request():\n    return 1\n",
            "billing.py": "def obsolete():\n    return 2\n",
        },
    )
    assert "handlers.handle_request" not in unused
    assert "billing.obsolete" in unused


@pytest.mark.parametrize("module_key", ["__name__", '"dispatch"'])
def test_sys_modules_dispatch_stays_in_its_known_module(tmp_path, module_key):
    result, unused = _scan(
        tmp_path,
        {
            "dispatch.py": f"""
                import sys
                def handle_refund():
                    return 1
                def dispatch(action):
                    return getattr(sys.modules[{module_key}], f"handle_{{action}}")()
                dispatch("refund")
            """,
            "billing.py": "def obsolete():\n    return 2\n",
        },
    )
    assert "dispatch.handle_refund" not in unused
    assert "billing.obsolete" in unused


def test_shadowed_sys_does_not_establish_a_known_module_receiver(tmp_path):
    result, unused = _scan(
        tmp_path,
        {
            "dispatch.py": """
                import sys
                def dispatch(sys, action):
                    return getattr(sys.modules[__name__], f"handle_{action}")()
                dispatch(external_receiver(), "refund")
            """,
            "billing.py": "def handle_refund():\n    return 2\n",
        },
    )
    assert "billing.handle_refund" not in unused
    assert (
        result["definitions"]["billing.handle_refund"]["dead_code_classification"]
        == "uncertain"
    )


@pytest.mark.parametrize(
    "source",
    [
        "def dispatch(receiver, name):\n    return getattr(receiver, name)()\ndispatch(input(), input())\n",
        "class Dispatcher(External):\n    def dispatch(self, name):\n        return getattr(self, name)()\nDispatcher().dispatch(input())\n",
    ],
)
def test_runtime_name_lookup_reports_unnamed_callbacks_with_weaker_evidence(
    tmp_path, source
):
    result, unused = _scan(
        tmp_path,
        {
            "dispatch.py": "def callback():\n    return 1\n" + source,
            "billing.py": "def obsolete():\n    return 2\n",
        },
    )
    finding = next(
        item
        for item in result["unused_functions"]
        if item["full_name"] == "dispatch.callback"
    )
    assert finding["confidence"] == 70
    assert "dynamic_lookup" in finding["confidence_factors"]


@pytest.mark.parametrize(
    "source",
    [
        "class Dispatcher:\n    def __getattr__(self, name):\n        return callback\ngetattr(Dispatcher(), 'perform')()\n",
        "def getattr(receiver, name):\n    return callback\ngetattr(object(), 'perform')()\n",
    ],
)
def test_unresolved_or_custom_reflection_preserves_possible_callbacks(tmp_path, source):
    _, unused = _scan(
        tmp_path,
        {
            "dispatch.py": "def callback():\n    return 1\n" + source,
            "billing.py": "def obsolete():\n    return 2\n",
        },
    )
    assert "dispatch.callback" not in unused


def test_private_attribute_lookup_uses_actual_mangled_spelling(tmp_path):
    _, unused = _scan(
        tmp_path,
        {
            "dispatch.py": """
                class Dispatcher:
                    def dispatch(self):
                        return getattr(self, "_Dispatcher__perform")()
                    def __perform(self):
                        return 1
                    def obsolete(self):
                        return 2
                Dispatcher().dispatch()
            """
        },
    )
    assert "dispatch.Dispatcher.__perform" not in unused
    assert "dispatch.Dispatcher.obsolete" in unused


@pytest.mark.parametrize("receiver", ["external_receiver()", "receivers[input()]"])
def test_unknown_receiver_and_runtime_name_is_weaker_evidence(tmp_path, receiver):
    result, unused = _scan(
        tmp_path,
        {
            "dispatch.py": f"""
                class Remote:
                    def perform(self):
                        return 1
                remote = Remote()
                getattr({receiver}, input())()
            """
        },
    )
    finding = next(
        item
        for item in result["unused_functions"]
        if item["full_name"] == "dispatch.Remote.perform"
    )
    assert finding["confidence"] == 70
    assert "dynamic_lookup" in finding["confidence_factors"]


@pytest.mark.parametrize(
    "receiver",
    ["Remote() if input() else object()"],
)
def test_unknown_receiver_expressions_keep_possible_targets_uncertain(
    tmp_path, receiver
):
    result, unused = _scan(
        tmp_path,
        {
            "dispatch.py": f"""
                class Remote:
                    def perform(self):
                        return 1
                remote = Remote()
                getattr({receiver}, input())()
            """
        },
    )
    assert "dispatch.Remote.perform" not in unused
    decision = result["definitions"]["dispatch.Remote.perform"]["dead_code_decision"]
    assert decision["classification"] == "uncertain"
    assert decision["live_evidence_count"] == 0


def test_literal_glob_characters_are_not_dispatch_wildcards(tmp_path):
    _, unused = _scan(
        tmp_path,
        {
            "dispatch.py": """
                def fallback():
                    return 0
                class Dispatcher:
                    def dispatch(self):
                        return getattr(self, "do_*", fallback)()
                    def do_refund(self):
                        return 1
                Dispatcher().dispatch()
            """
        },
    )
    assert "dispatch.Dispatcher.do_refund" in unused
    assert "dispatch.fallback" not in unused


def test_assigned_attribute_hints_preserve_actual_calls(tmp_path):
    result, unused = _scan(
        tmp_path,
        {
            "dispatch.py": """
                class Dispatcher:
                    def dispatch(self, action):
                        attribute = f"do_{action}"
                        return getattr(self, attribute)()
                    def do_refund(self):
                        return 1
                def do_live_work():
                    return 2
                def do_obsolete_work():
                    return 3
                Dispatcher().dispatch("refund")
                do_live_work()
            """
        },
    )
    assert "dispatch.do_obsolete_work" in unused
    assert "dispatch.do_live_work" not in unused
    assert (
        result["definitions"]["dispatch.do_live_work"]["dead_code_classification"]
        == "alive"
    )
    assert (
        result["definitions"]["dispatch.Dispatcher.do_refund"][
            "dead_code_classification"
        ]
        == "uncertain"
    )


def test_reassigned_attribute_name_is_conservative(tmp_path):
    _, unused = _scan(
        tmp_path,
        {
            "dispatch.py": """
                class Dispatcher:
                    def dispatch(self, action):
                        attribute = f"do_{action}"
                        attribute = input()
                        return getattr(self, attribute)()
                    def do_refund(self):
                        return 1
                    def other_method(self):
                        return 2
                Dispatcher().dispatch("refund")
            """
        },
    )
    assert "dispatch.Dispatcher.do_refund" not in unused
    assert "dispatch.Dispatcher.other_method" not in unused


_OPERATIONS = """
    LIMIT = 3
    def archive(record):
        return record
    def restore(record):
        return record
"""


@pytest.mark.parametrize("grep_verify", [False, True])
def test_literal_module_lookup_reads_only_the_named_attribute(tmp_path, grep_verify):
    _, unused = _scan(
        tmp_path,
        {
            "operations.py": _OPERATIONS,
            "main.py": """
                import operations as ops
                def run(record):
                    limit = getattr(ops, "LIMIT", 0)
                    return getattr(ops, "archive")(record) if limit else None
                print(run("a"))
            """,
        },
        grep_verify,
    )
    assert "operations.archive" not in unused
    assert "operations.restore" in unused


def test_literal_module_lookup_keeps_methods_of_the_returned_class(tmp_path):
    _, unused = _scan(
        tmp_path,
        {
            "operations.py": """
                class Archive:
                    def store(self):
                        return 1
                def restore():
                    return 2
            """,
            "main.py": """
                import operations
                archive = getattr(operations, "Archive")()
                print(getattr(archive, input())())
            """,
        },
    )
    assert "operations.Archive.store" not in unused
    assert "operations.restore" in unused


def test_literal_module_lookup_follows_star_exports(tmp_path):
    _, unused = _scan(
        tmp_path,
        {
            "implementation.py": "def archive():\n    return 1\n",
            "facade.py": "from implementation import *\n",
            "main.py": 'import facade\nprint(getattr(facade, "archive")())\n',
        },
    )
    assert "implementation.archive" not in unused


_LOOKUP = """
    def find(name):
        return getattr(ops, name, None) if ops else None
    print(find({name})("a"))
"""


@pytest.mark.parametrize("name", ['"archive"', "input()"])
@pytest.mark.parametrize(
    "binding",
    [
        "try:\n    import operations as ops\nexcept ImportError:\n    ops = None\n",
        "ops = None\ntry:\n    import operations as ops\nexcept ImportError:\n    pass\n",
        "try:\n    from plugins import operations as ops\nexcept ImportError:\n    ops = None\n",
    ],
)
def test_optional_import_keeps_names_looked_up_on_it(tmp_path, binding, name):
    package = "plugins/" if "plugins" in binding else ""
    files = {
        f"{package}operations.py": _OPERATIONS,
        "billing.py": "def legacy_invoice(amount):\n    return amount\n",
        "main.py": binding + textwrap.dedent(_LOOKUP).format(name=name),
    }
    if package:
        (tmp_path / "plugins").mkdir()
        files["plugins/__init__.py"] = ""
    _, unused = _scan(tmp_path, files)
    found = {key.rpartition(".")[2] for key in unused if "operations" in key}
    assert found == (set() if name == "input()" else {"restore"})
    assert "billing.legacy_invoice" in unused


@pytest.mark.parametrize(
    ("method", "base", "reported"),
    [
        ("_eligible", "", True),
        ("eligible", "", False),
        ("_eligible", "(external.Router)", False),
    ],
)
def test_tool_setting_for_a_file_does_not_call_its_private_methods(
    tmp_path, method, base, reported
):
    _, unused = _scan(
        tmp_path,
        {
            "pyproject.toml": '[tool.mypy]\nfiles = ["router.py"]\n',
            "router.py": f"""
                import external
                class Router{base}:
                    def route(self, task):
                        return task
                    def {method}(self, task):
                        return bool(task)
                print(Router().route(external.task))
            """,
        },
        grep_verify=True,
    )
    assert (f"router.Router.{method}" in unused) is reported


@pytest.mark.parametrize("hook", ["_eligible", "_unrelated"])
def test_setting_that_names_a_private_method_keeps_it(tmp_path, hook):
    _, unused = _scan(
        tmp_path,
        {
            "hooks.yaml": f"files: [router.py]\nhooks: [router.Router.{hook}]\n",
            "router.py": """
                class Router:
                    def route(self, task):
                        return task
                    def _eligible(self, task):
                        return bool(task)
                print(Router().route(1))
            """,
        },
        grep_verify=True,
    )
    assert ("router.Router._eligible" in unused) is (hook != "_eligible")
