"""A decorator registers the same way inside ``try``, ``with`` or ``if``."""

import json
import textwrap

import pytest

from skylos.analyzer import analyze

WRAPPERS = {
    "plain": "{body}",
    "try": "try:\n{indented}\nexcept ValueError:\n    raise",
    "with": "with LOCK:\n{indented}",
    "if": "if ENABLED:\n{indented}\nreturn None",
}
HEADER = "import threading\n\nLOCK = threading.Lock()\nENABLED = True\n"
DECORATORS = {
    "function": (
        "def keep(name):\n{factory}\n",
        "REGISTRY = {}\n",
        "@keep('x')",
        "REGISTRY[name] = function",
    ),
    "method": (
        "class Table:\n    def __init__(self):\n        self.rows = {{}}\n\n"
        "    def keep(self, name):\n{factory}\n",
        "",
        "@table.keep('x')",
        "self.rows[name] = function",
    ),
}


def unused(tmp_path, kind, wrapper, store):
    template, before, decorator, keep = DECORATORS[kind]
    body = (
        "def remember(function):\n"
        f"    {keep if store else 'print(name)'}\n"
        "    return function\n\n"
        "return remember"
    )
    wrapped = WRAPPERS[wrapper].format(
        body=body, indented=textwrap.indent(body, "    ")
    )
    indent = "    " if kind == "function" else "        "
    source = (
        HEADER
        + before
        + template.format(factory=textwrap.indent(wrapped, indent))
        + ("table = Table()\n" if kind == "method" else "")
        + f"\n\n{decorator}\ndef _handler(value):\n    return value\n"
        + "\n\ndef _never(value):\n    return value\n"
        + ("\nprint(REGISTRY)\n" if kind == "function" else "\nprint(table.rows)\n")
    )
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    report = json.loads(analyze(str(tmp_path), conf=60, grep_cache=False))
    return {item["name"] for item in report["unused_functions"]}


@pytest.mark.parametrize("kind", DECORATORS)
@pytest.mark.parametrize("wrapper", WRAPPERS)
def test_registered_function_is_used(tmp_path, kind, wrapper):
    assert unused(tmp_path, kind, wrapper, store=True) == {"_never"}


@pytest.mark.parametrize("kind", DECORATORS)
@pytest.mark.parametrize("wrapper", WRAPPERS)
def test_decorator_that_stores_nothing_keeps_nothing(tmp_path, kind, wrapper):
    assert unused(tmp_path, kind, wrapper, store=False) == {"_handler", "_never"}


LAZY_PACKAGE = """
from importlib import import_module
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pkg.util import before_init, timed

_where = {"before_init": "pkg.util", "timed": "pkg.util"}


def __getattr__(name):
    return getattr(import_module(_where[name]), name)
"""

LAZY_DECORATORS = """
from functools import wraps

try:
    from pydantic import model_validator
except ImportError:
    from pydantic import root_validator as model_validator


def before_init(func):
    @model_validator(mode="before")
    @wraps(func)
    def wrapper(cls, values):
        return func(cls, values)

    return wrapper


def timed(func):
    @wraps(func)
    def wrapper(*args):
        return func(*args)

    return wrapper
"""

LAZY_USER = """
from pydantic import BaseModel

from pkg import before_init, timed


class Model(BaseModel):
    size: int

    @before_init
    def _check(cls, values):
        return values


@timed
def forgotten():
    return 1


print(Model(size=1))
"""


def test_a_registering_decorator_is_found_through_a_lazy_package_export(tmp_path):
    package = tmp_path / "pkg"
    package.mkdir()
    (package / "__init__.py").write_text(LAZY_PACKAGE, encoding="utf-8")
    (package / "util.py").write_text(LAZY_DECORATORS, encoding="utf-8")
    (package / "app.py").write_text(LAZY_USER, encoding="utf-8")
    report = json.loads(analyze(str(tmp_path), conf=60, grep_verify=True))
    unused = {item["name"].rsplit(".", 1)[-1] for item in report["unused_functions"]}
    assert unused == {"forgotten"}
