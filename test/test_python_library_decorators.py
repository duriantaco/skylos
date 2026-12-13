"""A decorator from a library may call the function later; a wrapper does not."""

import json

import pytest

from skylos.analyzer import analyze

TARGET = "def target(x):\n    return x\n"


def _unused(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path), conf=60))
    return {item["name"] for item in result.get("unused_functions", [])}


def _method(setup, decorator):
    return f"{setup}\n\n@{decorator}\n{TARGET}"


REGISTERED = {
    "function": _method("from prefect import flow", "flow"),
    "module-function": _method("import nox", "nox.session"),
    "module-call": _method("from kopf import on", "on.create()"),
    "object-method": _method("import modal\napp = modal.App()", "app.function()"),
    "bare-method": _method("import marimo\napp = marimo.App()", "app.cell"),
    "built-in-steps": _method("import marimo\napp = marimo.App().setup()", "app.cell"),
    "second-name": _method("import modal\na = modal.App()\napp = a", "app.function()"),
    "local-shadow": _method(
        "import modal\napp = modal.App()\n"
        "def helper():\n    app = object()\n    return app",
        "app.function()",
    ),
    "class-shadow": _method(
        "import modal\noriginal = modal.App()\napp = original\n"
        "class Settings:\n    original = None",
        "app.function()",
    ),
    "member-class": _method(
        "import discord\nc = discord.Client()\ntree = discord.app_commands.CommandTree(c)",
        "tree.context_menu()",
    ),
    "own-subclass": _method(
        "from discord.ext import commands\nclass Bot(commands.Bot):\n    pass\nbot = Bot()",
        "bot.before_invoke",
    ),
    "schedule": _method("import faust\napp = faust.App('x')", "app.timer(5)"),
    "context": "import gradio\nwith gradio.Blocks() as demo:\n    @demo.load\n    def target(): return 1\n",
    "method": "import bentoml\n\n@bentoml.service\nclass S:\n    @bentoml.api\n    def target(self): return 1\n",
}

ONLY_WRAPPED = {
    "standard-library": _method("import functools", "functools.lru_cache"),
    "wrapper-library": _method("from numba import njit", "njit"),
    "cache": _method("from flask_caching import Cache\ncache = Cache()", "cache.memoize()"),
    "limit": _method("from slowapi import Limiter\nlimiter = Limiter()", "limiter.limit('5/m')"),
    "standard-library-object": _method("import threading\nlock = threading.Lock()", "lock.use"),
    "measured": _method("import labkit", "labkit.timer()"),
    "own-function": _method("def keep(f):\n    return f", "keep"),
    "own-object": _method("class D:\n    def keep(self, f):\n        return f\nd = D()", "d.keep"),
    "local-library-only": _method(
        "import modal\nclass D:\n    def keep(self, f):\n        return f\n"
        "app = D()\ndef helper():\n    app = modal.App()\n    return app",
        "app.keep",
    ),
}


@pytest.mark.parametrize("name", REGISTERED)
def test_function_handed_to_a_library_is_not_reported(tmp_path, name):
    assert "target" not in {item.split(".")[-1] for item in _unused(tmp_path, {"app.py": REGISTERED[name]})}


@pytest.mark.parametrize("name", ONLY_WRAPPED)
def test_function_that_is_only_wrapped_stays_reported(tmp_path, name):
    assert "target" in _unused(tmp_path, {"app.py": ONLY_WRAPPED[name]})


def test_property_setter_does_not_hide_a_dead_method(tmp_path):
    code = (
        "class A:\n    @property\n    def v(self): return 1\n    @v.setter\n"
        "    def v(self, x): pass\n    def dead(self): return 1\nprint(A().v)\n"
    )
    assert _unused(tmp_path, {"app.py": code}) == {"A.dead"}


@pytest.mark.parametrize(
    ("line", "name"),
    [
        ("from p.app import app", "app"),
        ("from .app import app as a", "a"),
        ("from p import app as m", "m.app"),
    ],
)
def test_object_of_another_module(tmp_path, line, name):
    jobs = f"{line}\n\n@{name}.register_me()\n{TARGET}\ndef dead():\n    return 1\n"
    library = "import modal\napp = modal.App()\n"
    own = "class App:\n    def register_me(self):\n        return lambda f: f\napp = App()\n"
    files = {"p/__init__.py": "", "p/jobs.py": jobs.replace("register_me", "function")}
    assert _unused(tmp_path / "a", {**files, "p/app.py": library}) == {"dead"}
    own = own.replace("register_me", "function")
    assert _unused(tmp_path / "b", {**files, "p/app.py": own}) >= {"dead", "target"}
