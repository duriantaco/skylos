"""A function-local variable cannot be the target of an attribute access."""

import json
import textwrap

from skylos.analyzer import analyze
from test.fixture_paths import write_fixture


def _unused_functions(tmp_path):
    result = json.loads(analyze(str(tmp_path), conf=0, grep_verify=True))
    return {item["name"] for item in result.get("unused_functions", [])}


def test_method_called_through_untyped_receiver_is_used_despite_local_namesake(
    tmp_path,
):
    write_fixture(
        tmp_path,
        "main.py",
        textwrap.dedent(
            """
            class Base:
                pass


            class Client(Base):
                def dates(self):
                    return [1]

                def never_called(self):
                    return 0


            def run(client):
                dates = client.dates()
                return dates


            print(run(Client()))
            """
        ).lstrip(),
        overwrite=True,
    )
    unused = _unused_functions(tmp_path)
    assert "Client.dates" not in unused
    assert "Client.never_called" in unused


def test_same_named_methods_stay_unresolved_when_local_is_ignored(tmp_path):
    write_fixture(
        tmp_path,
        "main.py",
        textwrap.dedent(
            """
            class Client:
                def dates(self):
                    return [1]

                def other(self):
                    return 2


            class Other:
                def dates(self):
                    return [3]


            def run(client):
                dates = client.other()
                return dates


            print(run(Client()), Other())
            """
        ).lstrip(),
        overwrite=True,
    )
    unused = _unused_functions(tmp_path)
    # Dropping the local leaves two candidate methods named dates, so the
    # attribute call must not be credited to either of them by name alone.
    assert "Client.other" not in unused
