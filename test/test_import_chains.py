"""An import that only dead code reads keeps nothing alive."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

from skylos.analyzer import analyze
from skylos.deadcode.import_chains import ImportChains
from skylos.visitors.base import Definition
from test.fixture_paths import write_fixture

LIBRARY = """
def price(amount):
    return _rounded(amount)

def _rounded(amount):
    return amount + 1
"""
DEAD_READER = """
from library import price

def unused_total():
    return price(3)
"""


def _scan(root: Path, files: dict[str, str], *, conf: int = 60) -> dict:
    for name, body in files.items():
        write_fixture(root, name, textwrap.dedent(body).lstrip(), overwrite=True)
    result = json.loads(analyze(str(root.resolve()), conf=conf, grep_cache=False))
    assert not result.get("analysis_errors")
    return result


def _names(result: dict, *kinds: str) -> set[str]:
    return {
        item["simple_name"] for kind in kinds for item in result.get(f"unused_{kind}", [])
    }


def _dead(result: dict) -> set[str]:
    return _names(result, "functions", "classes")


def test_dead_chain_is_followed_through_an_import(tmp_path):
    result = _scan(
        tmp_path,
        {"library.py": LIBRARY, "app.py": DEAD_READER + "\nprint('ready')\n"},
    )

    assert _dead(result) == {"unused_total", "price", "_rounded"}
    assert _names(result, "imports") == {"price"}


def test_dead_chain_crosses_more_than_one_import(tmp_path):
    result = _scan(
        tmp_path,
        {
            "library.py": LIBRARY,
            "middle.py": """
            from library import price

            def with_tax(amount):
                return price(amount)
            """,
            "app.py": """
            from middle import with_tax

            def unused_total():
                return with_tax(3)

            print("ready")
            """,
        },
    )

    assert _dead(result) == {"unused_total", "with_tax", "price", "_rounded"}
    assert _names(result, "imports") == {"with_tax", "price"}


def test_the_import_says_why_it_is_reported(tmp_path):
    result = _scan(
        tmp_path,
        {"library.py": LIBRARY, "app.py": DEAD_READER + "\nprint('ready')\n"},
    )

    (finding,) = result["unused_imports"]
    assert "Only dead code reads this import" in finding["why_unused"]


LIVE_READERS = {
    "a live function reads it as well": {
        "app.py": DEAD_READER
        + """
def total():
    return price(4)

print(total())
"""
    },
    "the module reads it": {"app.py": DEAD_READER + "\nprint(price(4))\n"},
    "another module imports it from here": {
        "shop.py": DEAD_READER,
        "app.py": "from shop import price\n\nprint(price(4))\n",
    },
    "another module reads it as an attribute": {
        "shop.py": DEAD_READER,
        "app.py": "import shop\n\nprint(shop.price(4))\n",
    },
    "evaluated text names it": {"app.py": DEAD_READER + "\nprint(eval('price(4)'))\n"},
    "evaluated text is computed": {
        "app.py": DEAD_READER + "\nprint(eval('pri' + 'ce(4)'))\n"
    },
    "executed text is read from a file": {
        "shop.py": DEAD_READER,
        "app.py": "exec(open('script.txt').read())\n",
        "script.txt": "from shop import price\nprint(price(4))\n",
    },
    "the module namespace is read by a computed name": {
        "shop.py": DEAD_READER,
        "app.py": "import shop\n\nprint(vars(shop)['pri' + 'ce'](4))\n",
    },
    "a function hands out its module namespace": {
        "shop.py": DEAD_READER + "\ndef ready():\n    return 1\n",
        "app.py": (
            "from shop import ready\n\nprint(ready.__globals__['pri' + 'ce'](4))\n"
        ),
    },
    "a module is loaded by a computed name": {
        "shop.py": DEAD_READER,
        "app.py": (
            "import importlib\n\n"
            "shop = importlib.import_module('sh' + 'op')\n"
            "print(getattr(shop, 'pri' + 'ce')(4))\n"
        ),
    },
    "a settings file names it": {
        "shop.py": DEAD_READER,
        "settings.json": '{"handler": "shop.price"}',
        "app.py": (
            "import json\nimport shop\n\n"
            "name = json.load(open('settings.json'))['handler'].split('.')[1]\n"
            "print(getattr(shop, name)(4))\n"
        ),
    },
    "a doctest calls it": {
        "app.py": DEAD_READER
        + """
def described():
    '''
    >>> price(4)
    5
    '''

import doctest
doctest.testmod()
"""
    },
}


@pytest.mark.parametrize("files", LIVE_READERS.values(), ids=LIVE_READERS.keys())
def test_an_import_with_another_reader_is_kept(tmp_path, files):
    result = _scan(tmp_path, {"library.py": LIBRARY, **files})

    assert not {"price", "_rounded"} & _dead(result)
    assert "price" not in _names(result, "imports")


SPECIAL_CLASSES = {
    "a base class outside the project calls it": """
    from outside import Layer
    from library import price

    class Shop(Layer):
        def forward(self):
            return price(4)

    print(Shop()())
    """,
    "a decorator keeps the class": """
    from library import price

    KEPT = []

    def keep(cls):
        KEPT.append(cls)
        return cls

    @keep
    class Shop:
        def total(self):
            return price(4)

    for cls in KEPT:
        print([getattr(cls(), name)() for name in dir(cls) if name[0] == "t"])
    """,
    "a metaclass keeps the class": """
    from library import price

    KEPT = []

    class Keep(type):
        def __init__(cls, name, bases, body):
            super().__init__(name, bases, body)
            KEPT.append(cls)

    class Shop(metaclass=Keep):
        def total(self):
            return price(4)

    for cls in KEPT:
        print([getattr(cls(), name)() for name in dir(cls) if name[0] == "t"])
    """,
    "the base class lists its subclasses": """
    from library import price

    class Base:
        pass

    class Shop(Base):
        def total(self):
            return price(4)

    for cls in Base.__subclasses__():
        print([getattr(cls(), name)() for name in dir(cls) if name[0] == "t"])
    """,
}


@pytest.mark.parametrize("app", SPECIAL_CLASSES.values(), ids=SPECIAL_CLASSES.keys())
def test_a_method_that_something_else_may_call_proves_nothing(tmp_path, app):
    result = _scan(tmp_path, {"library.py": LIBRARY, "app.py": app})

    assert not {"price", "_rounded"} & _dead(result)
    assert "price" not in _names(result, "imports")


def test_a_plain_class_that_nobody_uses_ends_the_chain(tmp_path):
    result = _scan(
        tmp_path,
        {
            "library.py": LIBRARY,
            "app.py": """
            from library import price

            class Shop:
                def total(self):
                    return price(4)

            print("ready")
            """,
        },
    )

    assert {"Shop", "price", "_rounded"} <= _dead(result)
    assert _names(result, "imports") == {"price"}


def test_an_import_that_registers_something_is_kept(tmp_path):
    result = _scan(
        tmp_path,
        {
            "registry.py": """
            HANDLERS = {}

            def handler(function):
                HANDLERS["go"] = function
                return function
            """,
            "library.py": """
            from registry import handler

            @handler
            def go():
                return 1

            def price(amount):
                return amount
            """,
            "app.py": """
            from registry import HANDLERS
            from library import price

            def unused_total():
                return price(3)

            print(HANDLERS["go"]())
            """,
        },
    )

    assert "unused_total" in _dead(result)
    assert "price" not in _names(result, "imports")


@pytest.mark.parametrize(("confidence", "followed"), [(60, {"price"}), (59, set())])
def test_only_a_reader_that_is_reported_proves_an_import_dead(
    tmp_path, confidence, followed
):
    app, library = tmp_path / "app.py", tmp_path / "library.py"
    app.write_text(textwrap.dedent(DEAD_READER).lstrip(), encoding="utf-8")
    library.write_text(textwrap.dedent(LIBRARY).lstrip(), encoding="utf-8")
    imported = Definition("library.price", "import", app, 1)
    imported.references = 1
    reader = Definition("app.unused_total", "function", app, 3)
    reader.confidence = confidence
    original = Definition("library.price", "function", library, 1)
    chains = ImportChains(
        {"price": imported, "reader": reader, "original": original},
        {"price": "original"},
        files=[app, library],
        root=tmp_path,
        threshold=60,
        class_lineage=lambda _key: ([], False),
    )

    dead = chains.dead_imports({"price": {"reader"}}, {"price": 1}, lambda _key: True)

    assert dead == followed


def test_names_used_only_by_a_dead_function_fall_with_it(tmp_path):
    result = _scan(
        tmp_path,
        {
            "app.py": """
            ONLY_DEAD = 3
            SHARED = 4

            def unused_total():
                amount = ONLY_DEAD + SHARED
                return amount

            def total():
                amount = SHARED
                return amount

            print(total())
            """
        },
    )

    assert "unused_total" in _dead(result)
    assert _names(result, "variables") == {"ONLY_DEAD"}


def test_names_used_by_a_method_that_a_framework_calls_are_kept(tmp_path):
    result = _scan(
        tmp_path,
        {
            "app.py": """
            from outside import Layer

            def scaled(value):
                return value * 2

            class Shop(Layer):
                def forward(self, value):
                    result = scaled(value)
                    return result

            print(Shop()(3))
            """
        },
    )

    assert "scaled" not in _dead(result)
