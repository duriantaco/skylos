"""A delegate’s own body cannot be its first caller."""

import json

import pytest

from skylos.analyzer import analyze
from test.fixture_paths import write_fixture


def _reports_delegate(tmp_path, calls, usage, *, grep_verify):
    write_fixture(
        tmp_path,
        "app.py",
        "from external import client, publish\n"
        "class Store:\n"
        "    def __init__(owner): owner.backend = client\n"
        f"    def reload(owner): {calls}\n"
        "def run():\n"
        "    store = Store()\n"
        "    entries = [store]\n"
        f"    {usage}\n"
        "run()\n",
    )
    result = json.loads(analyze(str(tmp_path), grep_verify=grep_verify))
    assert not result.get("analysis_errors")
    return any(
        row["full_name"] == "app.Store.reload"
        for row in result.get("unused_functions", [])
    )


_CALL = "owner.backend.reload()"


@pytest.mark.parametrize("grep_verify", [False, True])
@pytest.mark.parametrize("calls", [_CALL, f"{_CALL}; {_CALL}"])
def test_child_calls_alone_do_not_invoke_the_wrapper(tmp_path, calls, grep_verify):
    assert _reports_delegate(tmp_path, calls, "pass", grep_verify=grep_verify)


@pytest.mark.parametrize("grep_verify", [False, True])
@pytest.mark.parametrize(
    "usage",
    [
        "store.reload()",
        "entries[0].reload()",
        "callback = store.reload; callback()",
        "publish(store.reload)",
        "publish(store)",
        "publish(entries)",
        "queue = []; queue.append(store); publish(queue)",
        "queue = []; queue.extend([store]); publish(queue[0])",
        "queue = {}; queue[0] = store; publish(queue[0])",
        "publish(entries[0])",
        "publish(entries.pop())",
        "handle = entries; publish(handle)",
        "getattr(store, input())()",
        'getattr(entries[0], "reload")()',
        "from operator import methodcaller as invoke; invoke(input())(entries[0])",
        "import operator; operator.attrgetter(input())(entries[0])()",
    ],
)
def test_external_or_indirect_invocations_remain_possible(tmp_path, usage, grep_verify):
    assert not _reports_delegate(tmp_path, _CALL, usage, grep_verify=grep_verify)


@pytest.mark.parametrize(
    "calls",
    [
        "client.backend.reload()",
        "owner.backend.child.reload()",
        "owner = client; owner.backend.reload()",
        f"{_CALL}; client.other.reload()",
    ],
)
def test_unrelated_or_reassigned_receivers_are_inconclusive(tmp_path, calls):
    assert not _reports_delegate(tmp_path, calls, "pass", grep_verify=False)


@pytest.mark.parametrize(
    "data",
    [
        'COMMAND = "reload"',
        'TABLE = {"run": "reload"}',
        'MESSAGE = "please reload now"',
        'COMMANDS = ["run reload now"]',
        'def invoke(order=("reload",)): return order',
        'from external import register; register("reload")',
    ],
)
def test_possible_dispatch_strings_keep_existing_behavior(tmp_path, data):
    write_fixture(tmp_path, "settings.py", data + "\n")
    assert not _reports_delegate(tmp_path, _CALL, "pass", grep_verify=False)
