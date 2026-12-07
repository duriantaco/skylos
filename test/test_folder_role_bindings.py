"""Imports and function locals are judged the same in test, example and
benchmark folders, except for names pytest or unittest read from a test
module's namespace."""

import json
from textwrap import dedent

from skylos.analyzer import Skylos


def _write(root, files):
    for name, source in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(dedent(source).lstrip(), encoding="utf-8")


def _scan(root):
    result = json.loads(Skylos().analyze(str(root), thr=60, grep_cache=False))
    assert not result.get("analysis_errors")
    return result


def _reported(result, key):
    return {(row["basename"], row["simple_name"]) for row in result[key]}


def test_unread_imports_in_test_example_and_benchmark_files_are_reported(tmp_path):
    _write(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/core.py": "def double(x):\n    return x * 2\n",
            "tests/__init__.py": "",
            "tests/test_core.py": """
                import shutil
                from pathlib import Path

                from pkg.core import double

                def test_double():
                    assert double(2) == 4
            """,
            "examples/walkthrough.py": """
                import json

                from pkg.core import double

                print(double(3))
            """,
            "benchmarks/bench_core.py": """
                import timeit

                from pkg.core import double

                def time_double():
                    double(4)
            """,
        },
    )

    imports = _reported(_scan(tmp_path), "unused_imports")

    assert ("test_core.py", "shutil") in imports
    assert ("test_core.py", "Path") in imports
    assert ("walkthrough.py", "json") in imports
    assert ("bench_core.py", "timeit") in imports
    assert ("test_core.py", "double") not in imports
    assert ("walkthrough.py", "double") not in imports


def test_unread_function_locals_in_tests_are_reported(tmp_path):
    _write(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/core.py": "def double(x):\n    return x * 2\n",
            "tests/test_locals.py": """
                import os

                from pkg.core import double

                def test_plain_assignment():
                    first = double(1)
                    second = double(2)
                    assert first == 2

                def test_context_and_handler():
                    with open(os.devnull) as handle:
                        pass
                    try:
                        double(None)
                    except TypeError as error:
                        return

                class TestGrouped:
                    def test_method(self):
                        copied = double(5)
                        assert True
            """,
        },
    )

    variables = _reported(_scan(tmp_path), "unused_variables")

    assert variables == {
        ("test_locals.py", "second"),
        ("test_locals.py", "handle"),
        ("test_locals.py", "error"),
        ("test_locals.py", "copied"),
    }


def test_a_library_local_named_like_a_test_is_reported(tmp_path):
    _write(
        tmp_path,
        {
            "app/__init__.py": "",
            "app/loader.py": """
                def load(path):
                    test_payload = open(path).read()
                    return path
            """,
            "main.py": "from app.loader import load\n\nprint(load('x'))\n",
        },
    )

    variables = _reported(_scan(tmp_path), "unused_variables")

    assert ("loader.py", "test_payload") in variables


def test_fixture_imports_that_pytest_reads_stay_quiet(tmp_path):
    _write(
        tmp_path,
        {
            "tests/__init__.py": "",
            "tests/support.py": """
                import pytest

                @pytest.fixture
                def database():
                    return {}

                @pytest.fixture(autouse=True)
                def clean_environment():
                    yield

                def build_row(value):
                    return {"value": value}
            """,
            "tests/test_rows.py": """
                import pytest

                from tests.support import database, clean_environment, build_row
                from outside_plugin.fixtures import live_server, warm_cache

                @pytest.mark.usefixtures("warm_cache")
                def test_rows(database, live_server):
                    assert database == {}
            """,
        },
    )

    imports = _reported(_scan(tmp_path), "unused_imports")

    assert ("test_rows.py", "build_row") in imports
    for name in ("database", "clean_environment", "live_server", "warm_cache"):
        assert ("test_rows.py", name) not in imports


def test_direct_fixture_provider_is_checked_outside_scan_selection(tmp_path):
    _write(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "sample"\n',
            "tests/__init__.py": "",
            "tests/support.py": """
                from pytest import fixture as declare_fixture

                @declare_fixture(autouse=True)
                def clean_environment():
                    yield

                def build_row(value):
                    return {"value": value}
            """,
            "tests/test_rows.py": """
                from .support import clean_environment, build_row

                def test_row():
                    assert 2 + 2 == 4
            """,
        },
    )

    result = _scan(tmp_path / "tests" / "test_rows.py")
    assert _reported(result, "unused_imports") == {("test_rows.py", "build_row")}
    assert not result.get("dead_code_abstentions")


def test_unresolved_direct_import_is_a_fixture_abstention_only(tmp_path):
    _write(
        tmp_path,
        {
            "tests/test_storage.py": """
                from external_plugin.fixtures import prepare_storage as provision
                from pathlib import Path
                import ordinary_package

                def test_storage():
                    assert 2 + 2 == 4
            """,
            "tests/helper.py": "from ordinary_package import setup\n",
        },
    )

    result = _scan(tmp_path)
    assert _reported(result, "unused_imports") == {
        ("helper.py", "setup"),
        ("test_storage.py", "ordinary_package"),
        ("test_storage.py", "Path"),
    }
    import_abstentions = [
        item for item in result["dead_code_abstentions"] if item["type"] == "import"
    ]
    assert [
        (item["simple_name"], item["dead_code_classification"])
        for item in import_abstentions
    ] == [("prepare_storage", "uncertain")]
    assert import_abstentions[0]["framework_signals"] == [
        "pytest_fixture_provider_unresolved"
    ]


def test_conftest_keeps_name_imports_and_reports_unread_modules(tmp_path):
    _write(
        tmp_path,
        {
            "tests/__init__.py": "",
            "tests/support.py": """
                import pytest

                @pytest.fixture
                def session_token():
                    return "token"
            """,
            "tests/conftest.py": """
                import json
                from pathlib import Path
                from tests.support import session_token
            """,
        },
    )

    imports = _reported(_scan(tmp_path), "unused_imports")

    assert ("conftest.py", "json") in imports
    assert ("conftest.py", "Path") in imports
    assert ("conftest.py", "session_token") not in imports


def test_imported_test_classes_that_runners_collect_stay_quiet(tmp_path):
    _write(
        tmp_path,
        {
            "tests/__init__.py": "",
            "tests/shared.py": """
                import unittest

                class BaseChecks(unittest.TestCase):
                    def test_truth(self):
                        self.assertTrue(True)

                class StorageChecks(BaseChecks):
                    pass

                class TestSharedBehaviour:
                    def test_shared(self):
                        assert True

                class RowFactory:
                    pass
            """,
            "tests/test_reuse.py": """
                from tests.shared import StorageChecks, TestSharedBehaviour, RowFactory
            """,
        },
    )

    imports = _reported(_scan(tmp_path), "unused_imports")

    assert ("test_reuse.py", "RowFactory") in imports
    assert ("test_reuse.py", "StorageChecks") not in imports
    assert ("test_reuse.py", "TestSharedBehaviour") not in imports


def test_names_test_runners_read_at_module_and_class_level_stay_quiet(tmp_path):
    _write(
        tmp_path,
        {
            "tests/test_marks.py": """
                import unittest

                import pytest

                pytestmark = pytest.mark.slow
                EXPECTED_ROWS = 3

                class DiffSettings(unittest.TestCase):
                    maxDiff = None

                    def test_rows(self):
                        self.assertEqual(3, 3)
            """,
        },
    )

    result = _scan(tmp_path)

    assert not _reported(result, "unused_variables")
    assert not _reported(result, "unused_imports")
