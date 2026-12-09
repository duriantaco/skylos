import json
from textwrap import dedent

import pytest

from skylos.analyzer import analyze


def _write(root, filename, code):
    path = root / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(code))


def _private_fields(root, *, exclusions=None):
    result = json.loads(
        analyze(
            str(root),
            exclude_folders=exclusions,
            enable_dependency_hallucinations=False,
        )
    )
    return {
        row["name"]
        for row in result.get("unused_variables", [])
        if row.get("rule_id") == "SKY-U003"
        and "Private instance attribute" in row.get("message", "")
    }


@pytest.mark.parametrize(
    "consumer",
    [
        """
        from catalog import Entry

        def count():
            return getattr(Entry(), "_quantity")
        """,
        """
        from builtins import getattr as read
        from catalog import Entry

        def count():
            return read(Entry(), "_quantity")
        """,
        """
        from catalog import Entry

        def count():
            from builtins import getattr as read
            return read(Entry(), "_quantity")
        """,
        """
        from catalog import Entry as RootEntry

        class Invoice(RootEntry):
            def count(self):
                return self._quantity
        """,
    ],
)
def test_private_fields_read_across_modules_stay_live(tmp_path, consumer):
    _write(
        tmp_path,
        "catalog.py",
        """
        class Entry:
            def __init__(self):
                self._quantity = 42

        class Separate:
            def __init__(self):
                self._unused = 42
        """,
    )
    _write(tmp_path, "reader.py", consumer)
    assert _private_fields(tmp_path) == {"Separate._unused"}


def test_an_unscanned_reader_keeps_the_analysis_open(tmp_path):
    _write(
        tmp_path,
        "catalog.py",
        """
        class Entry:
            def __init__(self):
                self._quantity = 42
                self._unused = 1
        """,
    )
    _write(
        tmp_path,
        "plugins/reader.py",
        """
        from catalog import Entry

        def count():
            return Entry()._quantity
        """,
    )
    assert _private_fields(tmp_path) == {"Entry._unused"}
    assert _private_fields(tmp_path, exclusions=["plugins"]) == set()


def test_private_field_writes_use_the_instance_receiver_and_class_namespace(tmp_path):
    _write(
        tmp_path,
        "catalog.py",
        """
        class TrackValue:
            def __set__(self, owner, amount):
                owner.amount = amount

        class Entry:
            _quantity = TrackValue()

            def __init__(self):
                self._quantity = 42
                self._unused = 1

            def create_record(self):
                class Record:
                    def __init__(self):
                        self._record_only = 42
                return Record()

            @staticmethod
            def decorate(self):
                self._other_owner = True
        """,
    )
    assert _private_fields(tmp_path) == {"Entry._unused"}
