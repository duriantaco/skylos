"""Constructing a class whose name starts with an underscore is a constructor call."""

import json
import textwrap

from skylos.analyzer import analyze
from test.fixture_paths import write_fixture


def _unused_functions(tmp_path, **kwargs):
    result = json.loads(analyze(str(tmp_path), conf=0, **kwargs))
    return {item["name"] for item in result.get("unused_functions", [])}


def test_methods_called_on_underscore_class_instance_are_used(tmp_path):
    write_fixture(
        tmp_path,
        "main.py",
        textwrap.dedent(
            """
            class _Store:
                def save(self, item):
                    self._write(item)

                def _write(self, item):
                    print(item)

                def never_called(self):
                    return 0


            def store_item(item):
                return _Store().save(item)



            store_item("a")
            """
        ).lstrip(),
        overwrite=True,
    )
    # A large sibling file pushes the project past the provider-method step
    # limit, and a custom exclude folder skips the reachability pass, so the
    # constructor type has to be recognised directly.
    write_fixture(
        tmp_path,
        "data.py",
        "ROWS = [" + "0," * 30_000 + "]\n",
        overwrite=True,
    )
    unused = _unused_functions(tmp_path, grep_verify=False, exclude_folders=["legacy"])
    assert "_Store.save" not in unused
    assert "_Store._write" not in unused
    assert "_Store.never_called" in unused


def test_lowercase_factory_call_is_not_treated_as_constructor(tmp_path):
    write_fixture(
        tmp_path,
        "main.py",
        textwrap.dedent(
            """
            class Store:
                def save(self):
                    return 1

                def never_called(self):
                    return 0


            def _make_store():
                return Store()


            def use():
                return _make_store()


            print(use())
            """
        ).lstrip(),
        overwrite=True,
    )
    unused = _unused_functions(tmp_path, grep_verify=False)
    assert "Store.never_called" in unused
    assert "Store.save" in unused
