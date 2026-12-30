"""Provider call evidence follows the source receiver and executing owner."""

import json
import textwrap
from pathlib import Path

import pytest

from skylos.analyzer import analyze


def _scan(root, sources, confidence, grep_verify, *, exclude_folders=None):
    for relative, source in sources.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source or "\n", encoding="utf-8")
    result = json.loads(
        analyze(
            str(root),
            conf=confidence,
            grep_verify=grep_verify,
            grep_cache=False,
            exclude_folders=exclude_folders,
        )
    )
    assert not result.get("analysis_errors")
    return {row["full_name"] for row in result["unused_functions"]}, result


def _rescued(result):
    return {
        row["name"]
        for row in result["analysis_summary"]["dead_code_liveness"]["rescued"]
    }


@pytest.mark.parametrize("called_owner", [False, True])
def test_proven_provider_call_retains_alive_evidence_with_receiver_escape(
    tmp_path, called_owner
):
    call = "Worker().directly_used()"
    if called_owner:
        call = "def consume():\n    Worker().directly_used()\n\nconsume()"
    _, result = _scan(
        tmp_path,
        {
            "app.py": """
class Worker:
    def dispatch(self):
        external(self)
    def handle_refund(self):
        return 1
    def directly_used(self):
        return 2

Worker().dispatch()
"""
            + call
            + "\n",
        },
        80,
        False,
    )
    entries = {
        row["qualified_name"]: row for row in result["dead_code_evidence"]["symbols"]
    }
    assert entries["app.Worker.handle_refund"]["classification"] == "uncertain"
    directly_used = entries["app.Worker.directly_used"]
    assert directly_used["classification"] == "alive"
    expected = "reachable_from_root" if called_owner else "top_level_execution"
    assert expected in {event["kind"] for event in directly_used["evidence"]}
    assert (
        result["analysis_summary"]["dead_code_evidence"]["classifications"]["uncertain"]
        == 1
    )


def test_unresolved_proxy_rescue_remains_uncertainty_without_source_call(tmp_path):
    _, result = _scan(
        tmp_path,
        {
            "app.py": """
class App:
    def make_shell_context(self):
        return {}

app = App()
""",
            "commands.py": """
class Proxy:
    pass

current_app = Proxy()
RESULT = current_app.make_shell_context()
""",
        },
        80,
        False,
    )
    entry = next(
        row
        for row in result["dead_code_evidence"]["symbols"]
        if row["qualified_name"] == "app.App.make_shell_context"
    )
    assert "app.App.make_shell_context" in _rescued(result)
    assert entry["classification"] == "uncertain"
    assert not {"top_level_execution", "reachable_from_root"}.intersection(
        event["kind"] for event in entry["evidence"]
    )


@pytest.mark.parametrize("confidence", [0, 80])
@pytest.mark.parametrize("grep_verify", [False, True])
def test_known_receiver_does_not_consume_another_live_class_method(
    tmp_path, confidence, grep_verify
):
    unused, _ = _scan(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/providers.py": """
class Active:
    def schedule_dates(self):
        return 1

class Other:
    def schedule_dates(self):
        return 2

active = Active()
other = Other()
RESULT = active.schedule_dates()
""",
        },
        confidence,
        grep_verify,
    )
    assert "pkg.providers.Active.schedule_dates" not in unused
    assert "pkg.providers.Other.schedule_dates" in unused


@pytest.mark.parametrize("confidence", [0, 80])
@pytest.mark.parametrize("grep_verify", [False, True])
def test_stdlib_module_call_does_not_consume_a_unique_local_method(
    tmp_path, confidence, grep_verify
):
    _, result = _scan(
        tmp_path,
        {
            "invoice.py": """
class Invoice:
    def dump(self, payload):
        return payload
""",
            "app.py": """
import json
from invoice import Invoice

invoice = Invoice()
RESULT = json.dumps({"amount": 3})
with open("report.json", "w") as output:
    json.dump({}, output)
""",
        },
        confidence,
        grep_verify,
    )
    # Legacy weak attribute uncertainty already keeps this method quiet. A
    # json module call must not add a proven provider-method rescue as well.
    assert "invoice.Invoice.dump" not in _rescued(result)


@pytest.mark.parametrize("confidence", [0, 80])
@pytest.mark.parametrize("grep_verify", [False, True])
def test_uncalled_consumer_cannot_rescue_an_external_provider_method(
    tmp_path, confidence, grep_verify
):
    unused, _ = _scan(
        tmp_path,
        {
            "service.py": """
class Service:
    def inspect_payload(self):
        return 1

service = Service()
""",
            "app.py": """
from service import service

def retired():
    return service.inspect_payload()
""",
        },
        confidence,
        grep_verify,
    )
    assert "service.Service.inspect_payload" in unused
    assert "app.retired" in unused


@pytest.fixture
def factory_sources():
    return {
        "pkg/__init__.py": "",
        "pkg/providers.py": """
class First:
    def schedule_dates(self):
        return 1

class Second:
    def schedule_dates(self):
        return 2

class Unrelated:
    def schedule_dates(self):
        return 3

unrelated = Unrelated()

def build(kind):
    if kind == "first":
        return First()
    return Second()
""",
        "pkg/pipeline.py": """
from pkg.providers import build

def run(kind):
    provider = build(kind)
    return provider.schedule_dates()

RESULT = run("first")
""",
    }


@pytest.mark.parametrize("confidence", [0, 80])
@pytest.mark.parametrize("grep_verify", [False, True])
def test_factory_choices_consume_only_their_possible_provider_methods(
    tmp_path, factory_sources, confidence, grep_verify
):
    unused, result = _scan(tmp_path, factory_sources, confidence, grep_verify)
    assert "pkg.providers.First.schedule_dates" not in unused
    assert "pkg.providers.Second.schedule_dates" not in unused
    assert "pkg.providers.First.schedule_dates" in _rescued(result)
    assert "pkg.providers.Second.schedule_dates" in _rescued(result)
    assert "pkg.providers.Unrelated.schedule_dates" not in _rescued(result)
    # The existing grep fallback remains uncertain for a factory receiver.
    if not grep_verify:
        assert "pkg.providers.Unrelated.schedule_dates" in unused


def test_large_data_module_preserves_factory_receivers(tmp_path, factory_sources):
    factory_sources["data.py"] = "ROWS = [" + "0," * 60_000 + "]\nprint(len(ROWS))\n"
    factory_sources["pkg/providers.py"] += "    return Unrelated()\n"
    unused, result = _scan(
        tmp_path, factory_sources, 60, False, exclude_folders=["legacy"]
    )
    caller = "pkg.pipeline.run"
    for receiver in ("First", "Second"):
        method = f"pkg.providers.{receiver}.schedule_dates"
        assert method not in unused
        assert caller in result["definitions"][method]["called_by"]
    assert "pkg.providers.Unrelated.schedule_dates" in unused
    assert "pkg.providers.Unrelated.schedule_dates" not in _rescued(result)


def _scan_after_dispatch_limit(tmp_path, fixture):
    root = Path(__file__).resolve().parents[1] / "corpus" / "fixtures" / fixture
    return _scan(
        tmp_path,
        {
            "main.py": (root / "main.py").read_text(encoding="utf-8"),
            "data.py": "ROWS = [" + "0," * 60_000 + "]\nprint(len(ROWS))\n",
        },
        80,
        False,
        exclude_folders=["legacy"],
    )


def test_large_data_module_preserves_calls_through_a_parameter(tmp_path):
    unused, result = _scan_after_dispatch_limit(tmp_path, "python_method_parameter")
    assert unused == {"main.Xls.never_called"}
    for method in ("main.Csv.rows", "main.Xls.rows"):
        assert "main.export" in result["definitions"][method]["called_by"]


def test_dispatch_recovery_keeps_skipped_method_when_results_are_discarded(tmp_path):
    unused, result = _scan_after_dispatch_limit(tmp_path, "python_method_membership")
    assert unused == {"main.Csv.rows", "main.Xls.never_called"}
    assert "main.export" in result["definitions"]["main.Xls.rows"]["called_by"]
    assert not result["definitions"]["main.Csv.rows"]["called_by"]


def test_factory_constructor_can_delegate_allocation(tmp_path, factory_sources):
    source = factory_sources["pkg/providers.py"]
    factory_sources["pkg/providers.py"] = source.replace(
        "class Second:\n",
        "class Second:\n    def __new__(cls):\n        return super().__new__(cls)\n",
    )
    unused, result = _scan(
        tmp_path, factory_sources, 60, False, exclude_folders=["legacy"]
    )
    assert "pkg.providers.Second.schedule_dates" in _rescued(result)
    assert "pkg.providers.Unrelated.schedule_dates" in unused


def test_factory_constructor_can_return_a_different_receiver(tmp_path, factory_sources):
    factory_sources["pkg/providers.py"] = """
class Actual:
    def schedule_dates(self):
        return 1

class Requested:
    def __new__(cls):
        return Actual()

    def schedule_dates(self):
        return 2

def build(kind):
    return Requested()
"""
    unused, result = _scan(
        tmp_path, factory_sources, 60, False, exclude_folders=["legacy"]
    )
    assert "pkg.providers.Actual.schedule_dates" in _rescued(result)
    assert "pkg.providers.Requested.schedule_dates" in unused


@pytest.mark.parametrize("confidence", [0, 80])
@pytest.mark.parametrize("grep_verify", [False, True])
def test_chained_cross_module_factory_receiver_is_live(
    tmp_path, confidence, grep_verify
):
    unused, _ = _scan(
        tmp_path,
        {
            "hardware/__init__.py": "",
            "hardware/providers.py": """
class Wired:
    def initialize_field_hardware(self, field):
        return field

class Wireless:
    @staticmethod
    def initialize_field_hardware(field):
        return field

def build(kind):
    if kind == "wired":
        return Wired()
    return Wireless()
""",
            "app.py": """
from hardware.providers import build as make_provider

def initialize(kind):
    return make_provider(kind).initialize_field_hardware(kind)

RESULT = initialize("wired")
""",
        },
        confidence,
        grep_verify,
    )
    assert "hardware.providers.Wired.initialize_field_hardware" not in unused
    assert "hardware.providers.Wireless.initialize_field_hardware" not in unused


@pytest.mark.parametrize("confidence", [0, 80])
@pytest.mark.parametrize("grep_verify", [False, True])
def test_legacy_proxy_call_requires_an_executing_owner(
    tmp_path, confidence, grep_verify
):
    unused, result = _scan(
        tmp_path,
        {
            "app.py": """
class App:
    def make_shell_context(self):
        return {}

app = App()
""",
            "commands.py": """
class Proxy:
    pass

current_app = Proxy()

def retired_shell():
    return current_app.make_shell_context()
""",
        },
        confidence,
        grep_verify,
    )
    assert "commands.retired_shell" in unused
    assert "app.App.make_shell_context" not in _rescued(result)


def test_unresolved_proxy_call_does_not_rescue_a_private_method(tmp_path):
    unused, _ = _scan(
        tmp_path,
        {
            "app.py": """
class Worker:
    def _warm_cache(self):
        return {}

class _Idle:
    def _warm_cache(self):
        return {}

worker = Worker()
""",
            "commands.py": """
class Proxy:
    pass

current_app = Proxy()
RESULT = current_app._warm_cache()
""",
        },
        80,
        False,
    )
    assert "app.Worker._warm_cache" in unused


@pytest.mark.parametrize("confidence", [0, 80])
@pytest.mark.parametrize("grep_verify", [False, True])
def test_known_current_app_receiver_cannot_credit_an_unrelated_class(
    tmp_path, confidence, grep_verify
):
    unused, _ = _scan(
        tmp_path,
        {
            "app.py": """
class App:
    def make_shell_context(self):
        return {}

app = App()
""",
            "commands.py": """
class Local:
    def make_shell_context(self):
        return {"local": True}

current_app = Local()
RESULT = current_app.make_shell_context()
""",
        },
        confidence,
        grep_verify,
    )
    assert "app.App.make_shell_context" in unused
    assert "commands.Local.make_shell_context" not in unused


@pytest.mark.parametrize("kind", ["coroutine", "generator"])
def test_creating_a_deferred_consumer_does_not_prove_method_execution(tmp_path, kind):
    declaration = "async def consume():" if kind == "coroutine" else "def consume():"
    action = "return" if kind == "coroutine" else "yield"
    _, result = _scan(
        tmp_path,
        {
            "provider.py": """
class Provider:
    def inspect_payload(self):
        return 1
""",
            "app.py": (
                "from provider import Provider\n\n"
                f"{declaration}\n    {action} Provider().inspect_payload()\n\n"
                "consume()\n"
            ),
        },
        0,
        False,
    )
    assert "provider.Provider.inspect_payload" not in _rescued(result)


@pytest.mark.parametrize(
    "expression,consumed",
    [
        ("make_provider().inspect_payload() if choose() else None", True),
        ("lambda value=make_provider().inspect_payload(): value", True),
        ("make_provider().inspect_payload() if False else None", False),
    ],
)
def test_expression_bodies_keep_eager_provider_calls_without_inventing_dead_arms(
    tmp_path, expression, consumed
):
    _, result = _scan(
        tmp_path,
        {
            "provider.py": """
class Provider:
    def inspect_payload(self):
        return 1

def make_provider():
    return Provider()
""",
            "app.py": (
                "from provider import make_provider\n"
                "def run():\n"
                f"    return {expression}\n"
                "RESULT = run()\n"
            ),
        },
        0,
        False,
    )
    assert ("provider.Provider.inspect_payload" in _rescued(result)) is consumed


@pytest.mark.parametrize(
    "body,consumed",
    [
        ("if True:\n    return\nmake_provider().inspect_payload()", False),
        ("if False:\n    return\nmake_provider().inspect_payload()", True),
        ("for item in [1]:\n    break\n    make_provider().inspect_payload()", False),
        (
            "for item in [1]:\n    continue\n    make_provider().inspect_payload()",
            False,
        ),
        ("False and make_provider().inspect_payload()", False),
        ("True or make_provider().inspect_payload()", False),
        ("True and make_provider().inspect_payload()", True),
        ("False or make_provider().inspect_payload()", True),
        ("stop()\nmake_provider().inspect_payload()", False),
        ("finish()\nmake_provider().inspect_payload()", True),
    ],
)
def test_completed_or_short_circuited_sites_do_not_prove_provider_calls(
    tmp_path, body, consumed
):
    _, result = _scan(
        tmp_path,
        {
            "provider.py": """
class Provider:
    def inspect_payload(self):
        return 1

def make_provider():
    return Provider()
""",
            "app.py": (
                "from provider import make_provider\n"
                "def stop():\n    raise ValueError()\n"
                "def finish():\n    return None\n"
                "def run():\n" + textwrap.indent(body, "    ") + "\nRESULT = run()\n"
            ),
        },
        0,
        False,
    )
    assert ("provider.Provider.inspect_payload" in _rescued(result)) is consumed


INHERITED_SAME_NAME = """
class CsvSource:
    def {name}(self):
        return ["row"]


class ApiSource:
    def {name}(self):
        return ["page"]

    def retry_count(self):
        return 0


class CsvImport(CsvSource):
    def run(self):
        return self.{name}()


class ApiImport(ApiSource):
    def run(self):
        return self.{name}()
"""


@pytest.mark.parametrize("name", ["read", "_read"])
def test_inherited_call_reaches_the_method_of_its_own_base(tmp_path, name):
    source = INHERITED_SAME_NAME.format(name=name)
    unused, _ = _scan(
        tmp_path,
        {"app.py": source + "\nprint(CsvImport().run(), ApiImport().run())\n"},
        80,
        False,
    )
    assert unused == {"app.ApiSource.retry_count"}


def test_inherited_private_call_does_not_consume_the_other_base(tmp_path):
    source = INHERITED_SAME_NAME.format(name="_read")
    unused, _ = _scan(
        tmp_path,
        {"app.py": source + "\nprint(CsvImport().run(), ApiImport)\n"},
        80,
        False,
    )
    assert "app.CsvSource._read" not in unused
    assert "app.ApiSource._read" in unused


def test_overridden_private_method_of_the_base_stays_reported(tmp_path):
    source = INHERITED_SAME_NAME.format(name="_read")
    override = "    def _read(self):\n        return ['cached']\n"
    unused, _ = _scan(
        tmp_path,
        {
            "app.py": source
            + override
            + "\nprint(CsvImport().run(), ApiImport().run())\n"
        },
        80,
        False,
    )
    assert "app.ApiSource._read" in unused
    assert "app.ApiImport._read" not in unused


def test_mangled_call_does_not_reach_the_inherited_method(tmp_path):
    source = INHERITED_SAME_NAME.format(name="__read")
    unused, _ = _scan(
        tmp_path,
        {"app.py": source + "\nprint(CsvImport().run(), ApiImport().run())\n"},
        80,
        False,
    )
    assert {"app.CsvSource.__read", "app.ApiSource.__read"} <= unused


def test_unreachable_mangled_base_method_does_not_rescue_private_callees(tmp_path):
    unused, result = _scan(
        tmp_path,
        {
            "app.py": """
class CsvSource:
    def __read(self):
        return self._secret()

    def _secret(self):
        return 1


class ApiSource:
    def __read(self):
        return 2

    def _secret(self):
        return 3


class CsvImport(CsvSource):
    def run(self):
        return self.__read()


class ApiImport(ApiSource):
    def run(self):
        return self.__read()


print(CsvImport().run(), ApiImport().run())
""",
        },
        80,
        False,
    )
    assert "app.CsvSource._secret" in unused
    assert "app.ApiSource._secret" in unused
    assert "app.CsvSource._secret" not in _rescued(result)


@pytest.mark.parametrize("grep_verify", [False, True])
def test_external_mangled_call_does_not_rescue_private_callees(tmp_path, grep_verify):
    unused, result = _scan(
        tmp_path,
        {
            "app.py": """
class First:
    def __read(self):
        return self._secret()

    def _secret(self):
        return 1


class Second:
    def __read(self):
        return 2

    def _secret(self):
        return 3


First().__read()
print(Second())
""",
        },
        80,
        grep_verify,
    )
    assert "app.First._secret" not in _rescued(result)
    assert {"app.First.__read", "app.First._secret"} <= unused


def test_inherited_method_mangles_to_its_defining_class_without_subclass_collision(
    tmp_path,
):
    unused, result = _scan(
        tmp_path,
        {
            "app.py": """
class Base:
    def run(self):
        return self.__step()

    def __step(self):
        return self._from_base()

    def _from_base(self):
        return 1


class Other:
    def _from_base(self):
        return 2

    def _from_sub(self):
        return 3


class Sub(Base):
    def __step(self):
        return self._from_sub()

    def _from_sub(self):
        return 4


print(Sub().run(), Other())
""",
        },
        80,
        False,
    )
    assert "app.Base._from_base" not in unused
    assert "app.Base._from_base" in _rescued(result)
    assert "app.Sub._from_sub" not in _rescued(result)
    assert "app.Other._from_base" not in _rescued(result)
    assert "app.Other._from_sub" not in _rescued(result)


def test_rebound_inherited_private_method_is_not_rescued(tmp_path):
    unused, result = _scan(
        tmp_path,
        {
            "app.py": """
class Base:
    def _load(self):
        return 1


class Other:
    def _load(self):
        return 2


class Sub(Base):
    def __init__(self):
        self._load = lambda: 99

    def run(self):
        return self._load()


print(Sub().run(), Other())
""",
        },
        80,
        False,
    )
    assert "app.Sub.run" not in unused
    assert "app.Base._load" not in _rescued(result)
    assert "app.Other._load" not in _rescued(result)
    entries = {
        row["qualified_name"]: row["classification"]
        for row in result["dead_code_evidence"]["symbols"]
    }
    assert entries["app.Base._load"] == "likely_dead"
