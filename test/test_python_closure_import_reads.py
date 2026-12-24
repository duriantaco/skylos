"""A nested function reads names its enclosing function imports later (#1400)."""

import json
import textwrap

import pytest

from skylos.analyzer import analyze

PROVIDER = """
class Loader:
    def run(self):
        return 1


def warm_up():
    return 2
"""


def _unused_imports(tmp_path, source):
    (tmp_path / "loader.py").write_text(PROVIDER)
    (tmp_path / "main.py").write_text(textwrap.dedent(source))
    result = json.loads(analyze(str(tmp_path), conf=0))
    return sorted(
        item["full_name"]
        for item in result["unused_imports"]
        if item["file"].endswith("main.py")
    )


@pytest.mark.parametrize(
    "nested",
    [
        "def attempt():\n    return Loader().run()",
        "async def attempt():\n    return Loader().run()",
        "attempt = lambda: Loader().run()",
        "def attempt():\n    def deeper():\n        return Loader().run()\n    return deeper()",
        "def attempt():\n    return (lambda: Loader().run())()",
        "class Runner:\n    def attempt(self):\n        return Loader().run()",
        "def attempt():\n    class Runner:\n        loader = Loader\n    return Runner",
    ],
    ids=[
        "def",
        "async",
        "lambda",
        "two-levels",
        "inner-lambda",
        "method",
        "class-body",
    ],
)
def test_import_below_the_nested_reader_is_used(tmp_path, nested):
    source = (
        "def load():\n"
        + textwrap.indent(nested, "    ")
        + "\n\n    from loader import Loader, warm_up\n"
        + "\n    return warm_up()\n\n\nload()\n"
    )

    assert _unused_imports(tmp_path, source) == []


@pytest.mark.parametrize(
    "statement, read",
    [
        ("import loader", "loader.Loader()"),
        ("import loader as provider", "provider.Loader()"),
        ("from loader import Loader as Provider", "Provider()"),
        ("import os.path", "os.path.sep"),
    ],
)
def test_every_import_form_is_used(tmp_path, statement, read):
    source = f"""
    def load():
        def attempt():
            return {read}

        {statement}

        return attempt()


    load()
    """

    assert _unused_imports(tmp_path, source) == []


def test_only_the_submodule_that_is_read_is_credited(tmp_path):
    source = """
    def load():
        def attempt():
            return xml.sax.parse

        import xml.dom, xml.sax

        return attempt


    load()
    """

    assert _unused_imports(tmp_path, source) == ["xml.dom"]


@pytest.mark.parametrize(
    "nested",
    [
        "def attempt(Loader):\n    return Loader",
        "def attempt():\n    Loader = 1\n    return Loader",
        "def attempt():\n    for Loader in range(1):\n        return Loader",
        "def attempt():\n    def Loader():\n        return 1\n    return Loader()",
        "def attempt():\n    global Loader\n    return Loader",
        "attempt = lambda Loader: Loader",
        "def attempt(Loader):\n    return lambda: Loader",
        "class Runner:\n    Loader = 1\n    value = Loader",
        "def attempt():\n    return 1",
    ],
    ids=[
        "parameter",
        "local",
        "loop-target",
        "local-def",
        "global",
        "lambda-parameter",
        "outer-of-lambda-parameter",
        "class-body-binding",
        "never-read",
    ],
)
def test_import_the_nested_scope_cannot_see_is_reported(tmp_path, nested):
    source = (
        "def load():\n"
        + textwrap.indent(nested, "    ")
        + "\n\n    from loader import Loader\n\n\nload()\n"
    )

    assert _unused_imports(tmp_path, source) == ["loader.Loader"]


def test_method_reads_past_the_class_to_the_function_import(tmp_path):
    source = """
    def load():
        class Runner:
            Loader = None

            def attempt(self):
                return Loader()

        from loader import Loader

        return Runner


    load()
    """

    assert _unused_imports(tmp_path, source) == []


def test_import_in_a_sibling_function_is_reported(tmp_path):
    source = """
    def load():
        def attempt():
            return Loader()

        return attempt


    def other():
        from loader import Loader


    load()
    other()
    """

    assert _unused_imports(tmp_path, source) == ["loader.Loader"]


def test_module_import_of_the_same_name_is_still_reported(tmp_path):
    source = """
    from loader import warm_up as Loader


    def load():
        def attempt():
            return Loader()

        from loader import Loader

        return attempt()


    load()
    """

    assert _unused_imports(tmp_path, source) == ["loader.warm_up"]
