"""A nested function reads names its enclosing function imports later (#1400)."""

import json
import sys
import textwrap

import pytest

from skylos.analyzer import analyze
from test.fixture_paths import write_fixture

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


def _source(body):
    body = body.replace("IMPORT", "from loader import Loader")
    return "def load():\n" + textwrap.indent(body, "    ") + "\n\n\nload()\n"


@pytest.mark.parametrize(
    "body",
    [
        "made = (Loader() for _ in range(2))\nIMPORT\nreturn list(made)",
        "made = (x for x in range(2) if Loader)\nIMPORT\nreturn made",
        "made = (y for x in range(2) for y in Loader)\nIMPORT\nreturn made",
        "made = (Loader for _ in range(2))\nLoader = 1\nIMPORT\nreturn made",
    ],
    ids=["element", "condition", "second-iterable", "overwritten-between"],
)
def test_generator_expression_above_the_import_is_a_read(tmp_path, body):
    assert _unused_imports(tmp_path, _source(body)) == []


@pytest.mark.parametrize(
    "body",
    [
        "made = (x for x in Loader)\nIMPORT\nreturn made",
        "made = [Loader() for _ in range(2)]\nIMPORT\nreturn made",
        "made = (Loader for Loader in range(2))\nIMPORT\nreturn made",
        "IMPORT\nLoader = 1\nreturn list(Loader for _ in range(2))",
        "IMPORT\nLoader = 1\nreturn lambda: Loader",
    ],
    ids=[
        "first-iterable",
        "list",
        "own-target",
        "overwritten-generator",
        "overwritten-lambda",
    ],
)
def test_expression_that_cannot_see_the_import_is_reported(tmp_path, body):
    assert _unused_imports(tmp_path, _source(body)) == ["loader.Loader"]


@pytest.mark.parametrize(
    "body",
    [
        "def inner():\n    nonlocal Loader\n    return Loader()\nIMPORT\nreturn inner()",
        "IMPORT\ndef inner():\n    nonlocal Loader\n    return Loader()\nreturn inner()",
        "def inner():\n    nonlocal Loader\n    old = Loader\n    Loader = 1\n    return old\n"
        "IMPORT\nreturn inner()",
        "def middle():\n    nonlocal Loader\n    def inner():\n        return Loader\n"
        "    Loader = inner()\nIMPORT\nreturn middle()",
        "def middle():\n    def inner():\n        nonlocal Loader\n        return Loader\n"
        "    return inner()\nIMPORT\nreturn middle()",
    ],
    ids=["import-below", "import-above", "read-then-write", "through-middle", "deep"],
)
def test_nonlocal_read_is_used(tmp_path, body):
    assert _unused_imports(tmp_path, _source(body)) == []


@pytest.mark.parametrize(
    "body",
    [
        "def inner():\n    nonlocal Loader\n    Loader = 1\nIMPORT\nreturn inner()",
        "def middle():\n    def inner():\n        nonlocal Loader\n        return Loader\n"
        "    Loader = 1\n    return inner\nIMPORT\nreturn middle()",
        "def middle():\n    def inner():\n        return Loader\n"
        "    Loader = 1\n    return inner\nIMPORT\nreturn middle()",
    ],
    ids=["write-only", "nonlocal-of-middle", "closure-over-middle"],
)
def test_read_of_another_binding_is_reported(tmp_path, body):
    assert _unused_imports(tmp_path, _source(body)) == ["loader.Loader"]


@pytest.mark.parametrize(
    "body",
    [
        "f = lambda: (Loader := 1) + Loader\nIMPORT\nreturn f",
        "IMPORT\nreturn lambda: (Loader := 1) + Loader",
        "f = lambda: [(Loader := i) for i in range(2)] and Loader\nIMPORT\nreturn f",
    ],
    ids=["import-below", "import-above", "inside-comprehension"],
)
def test_lambda_that_binds_the_name_is_not_a_read(tmp_path, body):
    assert _unused_imports(tmp_path, _source(body)) == ["loader.Loader"]


def test_walrus_in_an_inner_lambda_does_not_hide_the_import(tmp_path):
    body = "f = lambda: (lambda: (Loader := 1)) and Loader\nIMPORT\nreturn f"

    assert _unused_imports(tmp_path, _source(body)) == []


@pytest.mark.skipif(sys.version_info < (3, 12), reason="needs type parameter syntax")
@pytest.mark.parametrize(
    "body, unused",
    [
        ("def inner[Loader](x: Loader = 1):\n    return x\nIMPORT", ["loader.Loader"]),
        ("def inner[Loader]():\n    return Loader\nIMPORT", ["loader.Loader"]),
        (
            "def inner():\n    class Box[Loader](list[Loader]):\n"
            "        def m(self): return Loader\nIMPORT",
            ["loader.Loader"],
        ),
        ("def inner():\n    class Box[T]:\n        x = Loader\nIMPORT", []),
        ("def inner[Loader]():\n    IMPORT\n    return Loader", []),
    ],
    ids=["annotation", "body", "class", "other-name", "own-import"],
)
def test_type_parameter_hides_only_outer_imports(tmp_path, body, unused):
    assert _unused_imports(tmp_path, _source(body)) == unused


@pytest.mark.parametrize(
    "signature",
    ["def load() -> Loader:", "def load(value: Loader = None):", "def load(value=Loader):"],
    ids=["return", "parameter", "default"],
)
def test_signature_reads_the_module_import(tmp_path, signature):
    source = f"""
    from __future__ import annotations
    from loader import Loader


    {signature}
        from loader import warm_up as Loader

        return Loader()


    load()
    """

    assert _unused_imports(tmp_path, source) == []


def test_signature_reads_the_enclosing_function_import(tmp_path):
    body = (
        "IMPORT\ndef inner(value: Loader):\n    Loader = value\n    return Loader\n"
        "return inner"
    )

    assert _unused_imports(tmp_path, _source(body)) == []


def _check_binding(tmp_path, source, unused_import):
    source = textwrap.dedent(source) + "\ndef never_called(): return 0\n\nrun()\n"
    write_fixture(tmp_path, "main.py", source)
    report = json.loads(analyze(str(tmp_path), grep_verify=False))
    assert not report.get("analysis_errors")
    expected = {
        "unused_imports": [unused_import],
        "unused_functions": ["main.never_called"],
        "unused_variables": [],
        "unused_classes": [],
    }
    assert {
        key: [row["full_name"] for row in report.get(key, [])] for key in expected
    } == expected


@pytest.mark.parametrize(
    "reader, unused",
    [
        ("def read(fn=op): return fn(2.5)", "math.ceil"),
        ("def read(): return op(2.5)", "math.floor"),
    ],
    ids=["default", "closure"],
)
def test_default_and_closure_read_different_imports(tmp_path, reader, unused):
    source = f"""
        def run():
            from math import floor as op
            {reader}
            from math import ceil as op
            return read()
    """
    _check_binding(tmp_path, source, unused)


@pytest.mark.parametrize(
    "reader, consume",
    [
        ("def read(): return op(-1)", "read()"),
        ("values = (op(x) for x in (-1,))", "next(values)"),
    ],
    ids=["closure", "generator"],
)
def test_overwrite_before_first_read_keeps_the_assignment(tmp_path, reader, consume):
    source = f"""
        def run():
            {reader}
            from math import sqrt as op
            op = abs
            return {consume}
    """
    _check_binding(tmp_path, source, "math.sqrt")


def test_closure_reads_intervening_loop_target(tmp_path):
    source = """
        def run():
            def middle():
                def read():
                    return op(-1)
                for op in (abs,):
                    return read()
            from math import sqrt as op
            return middle()
    """
    _check_binding(tmp_path, source, "math.sqrt")


def test_nonlocal_import_replaces_the_outer_binding(tmp_path):
    source = """
        def run():
            def read():
                nonlocal lib
                import cmath as lib
                return lib.sqrt(-1)
            import math as lib
            return read()
    """
    _check_binding(tmp_path, source, "math")


def test_method_default_obeys_class_global_declaration(tmp_path):
    source = """
        from math import floor as op
        def run():
            class Record:
                global op
                def read(self, value=op(2.5)):
                    return value
            from math import ceil as op
            return Record().read()
    """
    _check_binding(tmp_path, source, "math.ceil")


def test_import_after_the_only_synchronous_call_stays_unused(tmp_path):
    source = """
        def run():
            def read():
                return op(1.5)
            from math import floor as op
            result = read()
            from math import ceil as op
            return result
    """
    _check_binding(tmp_path, source, "math.ceil")


def test_nonlocal_assignment_replaces_the_outer_import(tmp_path):
    source = """
        def run():
            def read():
                nonlocal op
                op = abs
                return op(-1)
            from math import sqrt as op
            return read()
    """
    _check_binding(tmp_path, source, "math.sqrt")


def test_escaping_closure_can_read_a_later_import(tmp_path):
    source = """
        def run():
            def read():
                return op(1.5)
            from math import floor as op
            saved = read
            value = saved()
            from math import ceil as op
            return value, saved
        run()[1]()
    """
    assert _unused_imports(tmp_path, source) == []
