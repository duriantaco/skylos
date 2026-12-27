import ast
import json
from pathlib import Path
import textwrap

import pytest

from skylos.analyzer import analyze
from skylos.deadcode import liveness
from skylos.deadcode.plugin_registry import find_literal_plugin_registry_targets
from skylos.deadcode.python_ast import ParsedPythonFile
from skylos.visitors.base import Definition


def _write(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")


def _unused_function_names(result):
    return {item["full_name"] for item in result.get("unused_functions", [])}


def test_fallback_liveness_inventory_keeps_in_scope_build_files(tmp_path):
    source = tmp_path / "build" / "reporter.py"
    _write(source, "def reporter():\n    return True\n")
    _write(tmp_path / "build" / "README.md", "Call reporter for a build report.")
    _write(tmp_path / ".venv" / "README.md", "Dependency documentation.")

    assert liveness._python_files(tmp_path, None) == [source]
    assert liveness._read_public_docs(tmp_path) == "Call reporter for a build report."


def _plugin_registry_lookup_fixture(tmp_path):
    sources = {
        "registry.py": 'HANDLERS = {"pay": "plugins:charge"}\n',
        "dispatcher.py": """
            from registry import HANDLERS
            import importlib
            def dispatch(event):
                path = HANDLERS[event]
                module_name, func_name = path.split(":")
                handler = getattr(importlib.import_module(module_name), func_name)
                return handler(event)
        """,
        "app.py": """
            from dispatcher import dispatch
            def main():
                return dispatch("pay")
        """,
        "plugins.py": """
            def charge(event):
                return event
            def stale(event):
                return event
        """,
    }
    parsed = []
    definitions = {}
    for filename, source in sources.items():
        path = tmp_path / filename
        tree = ast.parse(textwrap.dedent(source).lstrip())
        parsed.append(ParsedPythonFile(path, tree))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            qualified_name = f"{path.stem}.{node.name}"
            definitions[qualified_name] = Definition(
                qualified_name, "function", path, node.lineno, node
            )
    registry = Definition("registry.HANDLERS", "variable", tmp_path / "registry.py", 1)
    definitions = {registry.name: registry, **definitions}
    definitions["app.main"].calls.add("dispatcher.dispatch")
    return definitions, parsed


def test_plugin_registry_resolves_each_path_once_per_lookup(monkeypatch, tmp_path):
    definitions, parsed = _plugin_registry_lookup_fixture(tmp_path)
    original_resolve = Path.resolve
    resolved = []

    def record_resolve(path, *args, **kwargs):
        resolved.append(path)
        return original_resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", record_resolve)

    for _ in range(2):
        targets = find_literal_plugin_registry_targets(definitions, parsed)
        assert [target.name for target in targets] == ["plugins.charge"]

    for path in {parsed_file.path for parsed_file in parsed}:
        assert resolved.count(path) == 2


def test_plugin_registry_retries_failed_path_resolution(monkeypatch, tmp_path):
    definitions, parsed = _plugin_registry_lookup_fixture(tmp_path)
    registry_path = tmp_path / "registry.py"
    dummy = Definition("registry.IGNORED", "variable", registry_path, 1)
    definitions = {dummy.name: dummy, **definitions}
    original_resolve = Path.resolve
    attempts = 0

    def fail_first_registry_resolution(path, *args, **kwargs):
        nonlocal attempts
        if path == registry_path:
            attempts += 1
            if attempts == 1:
                raise OSError("temporarily unavailable")
        return original_resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", fail_first_registry_resolution)

    targets = find_literal_plugin_registry_targets(definitions, parsed)

    assert [target.name for target in targets] == ["plugins.charge"]
    assert attempts == 2


def test_numba_overload_implementation_is_live(tmp_path):
    _write(
        tmp_path / "skylos_false_positive.py",
        """
        import numba.extending
        from numba import njit

        def select_method(x):
            return x

        @numba.extending.overload(select_method)
        def _select_method(x):
            def temp(x):
                return x
            return temp

        @njit()
        def jitted_harness():
            return select_method(0.0)

        jitted_harness()
        """,
    )
    _write(
        tmp_path / "aliased_overload.py",
        """
        from numba.extending import overload as nb_overload
        import numba.extending as ne

        def select_alias(x):
            return x

        @nb_overload(select_alias)
        def _select_alias(x):
            def impl(x):
                return x
            return impl

        @ne.overload(select_alias)
        def _select_module_alias(x):
            def impl(x):
                return x
            return impl

        @ne.overload_method(object, "work")
        def _select_method_alias(x):
            def impl(x):
                return x
            return impl

        @ne.overload_attribute(object, "value")
        def _select_attribute_alias(x):
            def impl(x):
                return x
            return impl
        """,
    )
    _write(
        tmp_path / "shadowed_alias.py",
        """
        from numba.extending import overload as nb_overload

        def nb_overload(target):
            def decorator(func):
                return func
            return decorator

        @nb_overload(None)
        def _shadowed_helper(x):
            return x
        """,
    )

    result = json.loads(analyze(str(tmp_path), conf=0, grep_verify=False))
    unused = _unused_function_names(result)

    assert "skylos_false_positive._select_method" not in unused
    assert "skylos_false_positive._select_method.temp" not in unused
    assert "aliased_overload._select_alias" not in unused
    assert "aliased_overload._select_alias.impl" not in unused
    assert "aliased_overload._select_module_alias" not in unused
    assert "aliased_overload._select_module_alias.impl" not in unused
    assert "aliased_overload._select_method_alias" not in unused
    assert "aliased_overload._select_method_alias.impl" not in unused
    assert "aliased_overload._select_attribute_alias" not in unused
    assert "aliased_overload._select_attribute_alias.impl" not in unused
    assert "shadowed_alias._shadowed_helper" in unused


def test_optional_import_fallback_is_live(tmp_path):
    _write(
        tmp_path / "pkg" / "mod.py",
        """
        class InvalidSchema(Exception):
            pass

        try:
            from optional_package import OptionalFactory
        except ImportError:
            def OptionalFactory(*args, **kwargs):
                raise InvalidSchema("missing optional package")

        def build():
            return OptionalFactory()

        build()
        """,
    )

    result = json.loads(analyze(str(tmp_path), grep_verify=False))

    assert "pkg.mod.OptionalFactory" not in _unused_function_names(result)
    rescues = result["analysis_summary"]["dead_code_liveness"]["rescued"]
    assert any(item["reason"] == "optional_import_fallback" for item in rescues)


def test_optional_import_fallback_tuple_handler_is_live(tmp_path):
    _write(
        tmp_path / "pkg" / "mod.py",
        """
        class InvalidSchema(Exception):
            pass

        try:
            from optional_package import OptionalFactory
        except (ImportError, ModuleNotFoundError):
            def OptionalFactory(*args, **kwargs):
                raise InvalidSchema("missing optional package")

        def build():
            return OptionalFactory()

        build()
        """,
    )

    result = json.loads(analyze(str(tmp_path), grep_verify=False))

    assert "pkg.mod.OptionalFactory" not in _unused_function_names(result)
    rescues = result["analysis_summary"]["dead_code_liveness"]["rescued"]
    assert any(item["reason"] == "optional_import_fallback" for item in rescues)


def test_protocol_override_method_is_live(tmp_path):
    _write(
        tmp_path / "handlers.py",
        """
        from logging import Handler

        class RichHandler(Handler):
            def emit(self, record):
                return None

        handler = RichHandler()
        """,
    )

    result = json.loads(analyze(str(tmp_path), grep_verify=False))

    assert "handlers.RichHandler.emit" not in _unused_function_names(result)


def test_registration_api_method_is_live(tmp_path):
    _write(
        tmp_path / "app.py",
        """
        def setupmethod(func):
            return func

        class App:
            def __init__(self):
                self.shell_context_processors = []

            @setupmethod
            def shell_context_processor(self, f):
                self.shell_context_processors.append(f)
                return f

        app = App()
        """,
    )

    result = json.loads(analyze(str(tmp_path), grep_verify=False))

    assert "app.App.shell_context_processor" not in _unused_function_names(result)


def test_documented_public_method_is_live(tmp_path):
    _write(
        tmp_path / "app.py",
        """
        class App:
            def open_instance_resource(self, name):
                return name

        app = App()
        """,
    )
    _write(
        tmp_path / "docs" / "config.rst",
        """
        Applications can read instance files with ``app.open_instance_resource("x")``.
        """,
    )

    result = json.loads(analyze(str(tmp_path), grep_verify=False))

    assert "app.App.open_instance_resource" not in _unused_function_names(result)


def test_documented_method_index_preserves_legacy_match_forms():
    candidates = {
        ("Dataset", "sel"),
        ("Widget", "from_role"),
        ("Widget", "foo-bar"),
        ("Widget", "foo-bar-baz"),
        ("OtherWidget", "from_role"),
        ("Widget", "open_instance_resource"),
        ("Widget", "tiny_name"),
        ("Widget", "absent"),
        ("कु", "मूल"),
        ("कु", "m1"),
        ("कु", "m1℮y"),
    }
    docs = """
    xarray.Dataset.sel(value)
    :meth:`~package.Widget.from_role`
    Widget.foo-bar-baz(value)
    proxy. open_instance_resource(value)
    proxy.tiny_name(value)
    Widget.absentExtra(value)
    package.कु.मूल(value)
    package.कु.m1℮y(value)
    """

    assert liveness._documented_method_keys(docs, candidates) == {
        ("Dataset", "sel"),
        ("Widget", "from_role"),
        ("Widget", "foo-bar"),
        ("Widget", "foo-bar-baz"),
        ("OtherWidget", "from_role"),
        ("Widget", "open_instance_resource"),
        ("कु", "मूल"),
        ("कु", "m1"),
        ("कु", "m1℮y"),
    }


def test_documented_method_index_preserves_overlapping_sphinx_roles():
    candidates = {("Widget", "foo")}
    docs = ":meth:`broken :meth:`foo`"

    assert liveness._documented_method_keys(docs, candidates) == candidates


def test_documented_method_index_preserves_role_after_unclosed_joined_doc():
    candidates = {("Widget", "foo")}
    # _read_public_docs joins each document with a newline.
    docs = ":meth:`broken\n:meth:`foo`"

    assert liveness._documented_method_keys(docs, candidates) == candidates


def test_documented_kotlin_backtick_method_prefixes_are_live(tmp_path):
    _write(
        tmp_path / "app.kt",
        """
        class Widget {
            fun `foo-bar`() = Unit
            fun `foo-bar-baz`() = Unit
        }

        fun main() {
            Widget()
        }
        """,
    )
    _write(
        tmp_path / "README.md",
        """
        Call `Widget.foo-bar-baz()` to use the widget.
        """,
    )

    result = json.loads(analyze(str(tmp_path), conf=0, grep_verify=False))
    rescues = {
        item["name"]
        for item in result["analysis_summary"]["dead_code_liveness"]["rescued"]
        if item["reason"] == "documented_public_api"
    }

    assert {"Widget.foo-bar", "Widget.foo-bar-baz"} <= rescues


def test_framework_proxy_attr_call_is_live(tmp_path):
    _write(
        tmp_path / "app.py",
        """
        class App:
            def make_shell_context(self):
                return {}

        app = App()
        """,
    )
    _write(
        tmp_path / "cli.py",
        """
        class Proxy:
            pass

        current_app = Proxy()

        def run_shell():
            return current_app.make_shell_context()

        run_shell()
        """,
    )

    result = json.loads(analyze(str(tmp_path), grep_verify=False))

    assert "app.App.make_shell_context" not in _unused_function_names(result)


def test_literal_plugin_registry_targets_are_live(tmp_path):
    _write(
        tmp_path / "pyproject.toml",
        """
        [project]
        name = "plugin-registry-fixture"
        version = "0.0.0"

        [project.scripts]
        runner = "app:main"
        """,
    )
    _write(
        tmp_path / "app.py",
        """
        from dispatcher import dispatch_event

        def main(event=None):
            return dispatch_event(event or {"type": "pay", "payload": {}})
        """,
    )
    _write(
        tmp_path / "registry.py",
        """
        HANDLER_PATHS = {
            "pay": "plugins.payments:charge_card",
            "invoice": "plugins.payments:archived_invoice",
        }
        """,
    )
    _write(
        tmp_path / "dispatcher.py",
        """
        import importlib

        from registry import HANDLER_PATHS

        def dispatch_event(event):
            handler_path = HANDLER_PATHS[event.get("type", "pay")]
            module_name, func_name = handler_path.split(":")
            handler = getattr(importlib.import_module(module_name), func_name)
            return handler(event.get("payload", {}))
        """,
    )
    _write(tmp_path / "plugins" / "__init__.py", "")
    _write(
        tmp_path / "plugins" / "payments.py",
        """
        def charge_card(payload):
            return payload

        def archived_invoice(payload):
            return payload

        def debug_query(payload):
            return payload
        """,
    )

    result = json.loads(analyze(str(tmp_path), conf=0, grep_verify=False))
    unused = _unused_function_names(result)

    assert "plugins.payments.charge_card" not in unused
    assert "plugins.payments.archived_invoice" not in unused
    assert "plugins.payments.debug_query" in unused
    rescues = result["analysis_summary"]["dead_code_liveness"]["rescued"]
    assert any(item["reason"] == "literal_plugin_registry" for item in rescues)


def _unused_definitions(result):
    names = set()
    for section in ("unused_functions", "unused_classes", "unused_variables"):
        names.update(item["full_name"] for item in result.get(section, []))
    return names


def test_plugin_entry_point_groups_are_live(tmp_path):
    _write(
        tmp_path / "pyproject.toml",
        """
        [project]
        name = "demo-plugins"
        version = "0.1.0"

        [project.entry-points."flake8.extension"]
        DMO = "demo.checker:DemoChecker"

        [project.entry-points."demo.formatters"]
        json = "demo.formatters:render_json [fast]"
        yaml = "demo.formatters:Renderers.yaml"

        [project.entry-points.pytest11]
        demo = "demo.plugin"

        [tool.poetry.plugins."poetry.application.plugin"]
        demo = "demo.poetry_plugin:DemoApplicationPlugin"
        """,
    )
    _write(tmp_path / "demo" / "__init__.py", "")
    _write(
        tmp_path / "demo" / "checker.py",
        """
        class DemoChecker:
            name = "demo"

            def run(self):
                return []

            def _unused_private(self):
                return None


        class UnusedChecker:
            pass
        """,
    )
    _write(
        tmp_path / "demo" / "formatters.py",
        """
        def render_json(data):
            return data


        def render_xml(data):
            return data


        class Renderers:
            @staticmethod
            def yaml(data):
                return data

            @staticmethod
            def toml(data):
                return data
        """,
    )
    _write(
        tmp_path / "demo" / "other.py",
        """
        def render_json(data):
            return data
        """,
    )
    _write(
        tmp_path / "demo" / "plugin.py",
        """
        def pytest_addoption(parser):
            return parser


        def plugin_helper():
            return None
        """,
    )
    _write(
        tmp_path / "demo" / "poetry_plugin.py",
        """
        class DemoApplicationPlugin:
            def activate(self, application):
                return application
        """,
    )

    result = json.loads(analyze(str(tmp_path), conf=0, grep_verify=False))
    unused = _unused_definitions(result)

    live = {
        "demo.checker.DemoChecker",
        "demo.checker.DemoChecker.name",
        "demo.checker.DemoChecker.run",
        "demo.formatters.render_json",
        "demo.formatters.Renderers",
        "demo.formatters.Renderers.yaml",
        "demo.poetry_plugin.DemoApplicationPlugin",
        "demo.poetry_plugin.DemoApplicationPlugin.activate",
    }
    assert not live & unused
    assert {
        "demo.checker.DemoChecker._unused_private",
        "demo.checker.UnusedChecker",
        "demo.formatters.render_xml",
        "demo.formatters.Renderers.toml",
        "demo.other.render_json",
        "demo.plugin.plugin_helper",
    } <= unused


def test_setup_py_and_setup_cfg_entry_points_are_read_without_running_setup(
    tmp_path,
):
    marker = tmp_path / "setup-was-executed"
    _write(
        tmp_path / "setup.py",
        f"""
        from setuptools import setup

        open({str(marker)!r}, "w").close()

        LEGACY = {{"console_scripts": ["old = tool.cli:retired_main"]}}
        CONSOLE = ["tool-a = tool.cli:run_a"]

        setup(
            name="tool",
            entry_points={{
                "console_scripts": CONSOLE,
                "flake8.extension": "TL = tool.check:Checker",
                "pygments.lexers": ("demo = tool.lexer:DemoLexer",),
            }},
        )
        """,
    )
    _write(
        tmp_path / "setup.cfg",
        """
        [options.entry_points]
        console_scripts =
            tool-b = tool.cli:run_b
        """,
    )
    _write(tmp_path / "tool" / "__init__.py", "")
    _write(
        tmp_path / "tool" / "cli.py",
        """
        def run_a():
            return 0


        def run_b():
            return 0


        def retired_main():
            return 0
        """,
    )
    _write(tmp_path / "tool" / "check.py", "class Checker:\n    pass\n")
    _write(tmp_path / "tool" / "lexer.py", "class DemoLexer:\n    pass\n")

    result = json.loads(analyze(str(tmp_path), conf=0, grep_verify=False))
    unused = _unused_definitions(result)

    live = {
        "tool.cli.run_a",
        "tool.cli.run_b",
        "tool.check.Checker",
        "tool.lexer.DemoLexer",
    }
    assert not live & unused
    assert "tool.cli.retired_main" in unused
    assert not marker.exists()


def test_unused_literal_plugin_registry_does_not_rescue_targets(tmp_path):
    _write(
        tmp_path / "registry.py",
        """
        HANDLER_PATHS = {
            "pay": "plugins.payments:charge_card",
        }
        """,
    )
    _write(
        tmp_path / "dispatcher.py",
        """
        import importlib

        from registry import HANDLER_PATHS

        def dispatch_event(event):
            handler_path = HANDLER_PATHS[event.get("type", "pay")]
            module_name, func_name = handler_path.split(":")
            handler = getattr(importlib.import_module(module_name), func_name)
            return handler(event.get("payload", {}))
        """,
    )
    _write(tmp_path / "plugins" / "__init__.py", "")
    _write(
        tmp_path / "plugins" / "payments.py",
        """
        def charge_card(payload):
            return payload
        """,
    )

    result = json.loads(analyze(str(tmp_path), conf=0, grep_verify=False))

    assert "plugins.payments.charge_card" in _unused_function_names(result)


def test_literal_plugin_registry_requires_importlib_getattr_flow(tmp_path):
    _write(
        tmp_path / "pyproject.toml",
        """
        [project]
        name = "plugin-registry-fixture"
        version = "0.0.0"

        [project.scripts]
        runner = "app:main"
        """,
    )
    _write(
        tmp_path / "registry.py",
        """
        HANDLER_PATHS = {
            "pay": "plugins.payments:charge_card",
        }
        """,
    )
    _write(
        tmp_path / "app.py",
        """
        from registry import HANDLER_PATHS

        def main():
            return HANDLER_PATHS["pay"]
        """,
    )
    _write(tmp_path / "plugins" / "__init__.py", "")
    _write(
        tmp_path / "plugins" / "payments.py",
        """
        def charge_card(payload):
            return payload
        """,
    )

    result = json.loads(analyze(str(tmp_path), conf=0, grep_verify=False))

    assert "plugins.payments.charge_card" in _unused_function_names(result)


def _unused_names(result, kind):
    return {item.get("full_name") or item.get("name") for item in result.get(kind, [])}


def test_sqlalchemy_type_decorator_hooks_and_options_are_live(tmp_path):
    _write(
        tmp_path / "types.py",
        """
        from datetime import UTC, datetime

        from sqlalchemy import DateTime, Dialect
        from sqlalchemy.types import TypeDecorator

        class UTCDateTime(TypeDecorator[datetime]):
            impl = DateTime(timezone=True)
            cache_ok = True

            def process_bind_param(self, value, dialect: Dialect):
                return value

            def process_result_value(self, value, dialect: Dialect):
                return value

        column_type = UTCDateTime()
        """,
    )

    result = json.loads(analyze(str(tmp_path), grep_verify=False))

    assert not {
        "types.UTCDateTime.process_bind_param",
        "types.UTCDateTime.process_result_value",
    } & _unused_function_names(result)
    assert not {"impl", "cache_ok"} & {
        name.rsplit(".", 1)[-1] for name in _unused_names(result, "unused_variables")
    }
    assert "dialect" not in {
        name.rsplit(".", 1)[-1] for name in _unused_names(result, "unused_parameters")
    }


def test_unused_hook_parameter_on_a_plain_class_is_still_reported(tmp_path):
    _write(
        tmp_path / "plain.py",
        """
        class Converter:
            def process_bind_param(self, value, dialect):
                return value

        Converter().process_bind_param(1, None)
        """,
    )

    # Unused parameters are listed from confidence 50 (below the default 60).
    result = json.loads(analyze(str(tmp_path), conf=50, grep_verify=False))

    assert "dialect" in {
        name.rsplit(".", 1)[-1] for name in _unused_names(result, "unused_parameters")
    }


def test_protocol_override_parameters_are_part_of_the_hook_signature(tmp_path):
    _write(
        tmp_path / "handlers.py",
        """
        from logging import Handler

        class QuietHandler(Handler):
            def emit(self, record):
                return None

        handler = QuietHandler()
        """,
    )

    result = json.loads(analyze(str(tmp_path), grep_verify=False))

    assert "record" not in {
        name.rsplit(".", 1)[-1] for name in _unused_names(result, "unused_parameters")
    }


@pytest.mark.parametrize(
    ("docs", "expected"),
    [
        (":meth:`foo_bar`", {("Widget", "foo_bar")}),
        (":meth:`Widget.foo_bar`", {("Widget", "foo_bar")}),
        (":meth:`~package.Widget.foo_bar()`", {("Widget", "foo_bar")}),
        (":meth:`!Widget.foo_bar`", {("Widget", "foo_bar")}),
        (":meth:`use bar <~package.Widget.foo_bar()>`", {("Widget", "foo_bar")}),
        (":meth:`use bar <~package.Widget.bar>`", {("Widget", "bar")}),
        (":meth:`.bar()`", {("Widget", "bar")}),
        (":meth:`prose mentioning bar`", set()),
        (":meth:`Widget..bar`", set()),
    ],
)
def test_sphinx_meth_role_requires_exact_method_segment(docs, expected):
    candidates = {("Widget", "foo_bar"), ("Widget", "bar")}

    assert liveness._documented_method_keys(docs, candidates) == expected


def test_sphinx_meth_role_suffix_does_not_rescue_dead_sibling_method(tmp_path):
    _write(
        tmp_path / "README.rst",
        """
        Use :meth:`~pkg.Service.foo_bar()` to format payloads.
        """,
    )
    _write(
        tmp_path / "service.py",
        """
        class Service:
            def foo_bar(self):
                return 1

            def bar(self):
                return 2

        Service()
        """,
    )

    result = json.loads(analyze(str(tmp_path), conf=60, grep_verify=False))
    unused = _unused_names(result, "unused_functions")

    assert "service.Service.bar" in unused
    assert "service.Service.foo_bar" not in unused
