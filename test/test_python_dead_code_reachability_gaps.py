"""Regression tests for Python reachability and transitive dead-code logic gaps."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

from skylos.analyzer import Skylos, analyze
from skylos.deadcode.reachability import analyze_python_reachability
from test.fixture_paths import write_fixture


def _write(root: Path, relative: str, body: str) -> Path:
    return write_fixture(
        root, relative, textwrap.dedent(body).lstrip(), overwrite=True
    )


def _scan(root: Path, *, conf: int = 60, grep_verify: bool = True) -> dict:
    result = json.loads(
        analyze(
            str(root.resolve()),
            conf=conf,
            trace_file=False,
            grep_verify=grep_verify,
            grep_cache=False,
        )
    )
    assert not result.get("analysis_errors"), result.get("analysis_errors")
    return result


def _names(result: dict, key: str) -> set[str]:
    return {item["full_name"] for item in result.get(key, [])}


def _simple_names(result: dict, key: str) -> set[str]:
    return {item["simple_name"] for item in result.get(key, [])}


def test_monkeypatch_literal_setattr_does_not_escape_module_closure(tmp_path):
    _write(tmp_path, "pkg/__init__.py", "")
    _write(
        tmp_path,
        "pkg/helpers.py",
        """
        def _hostname():
            return "host"

        def used_helper():
            return "ok"
        """,
    )
    _write(
        tmp_path,
        "pkg/web_app.py",
        """
        from pkg.helpers import used_helper

        def _card_reading():
            return used_helper()

        def _dead_internal():
            return 123
        """,
    )
    _write(
        tmp_path,
        "tests/test_web.py",
        """
        from pkg import web_app

        def test_reading(monkeypatch):
            def fake_reading():
                return "stub"
            monkeypatch.setattr(web_app, "_card_reading", fake_reading)
            assert web_app._card_reading() == "stub"
        """,
    )

    result = _scan(tmp_path, conf=0, grep_verify=True)
    unused_fns = _names(result, "unused_functions")
    assert "pkg.web_app._dead_internal" in unused_fns
    assert "pkg.helpers._hostname" in unused_fns
    assert "pkg.web_app._card_reading" not in unused_fns
    assert not any(name.endswith("fake_reading") for name in unused_fns)


def test_monkeypatch_dynamic_name_or_rebound_stays_conservative(tmp_path):
    _write(tmp_path, "pkg/__init__.py", "")
    _write(
        tmp_path,
        "pkg/mod.py",
        """
        class Worker:
            def live_target(self):
                return 1

            def other_method(self):
                return 2

        worker = Worker()

        def other_fn():
            return 3
        """,
    )
    _write(
        tmp_path,
        "tests/test_mod.py",
        """
        from pkg import mod

        def test_dynamic(monkeypatch):
            attr = input()
            monkeypatch.setattr(mod, attr, lambda: 0)
            monkeypatch.setattr(mod.worker, attr, lambda: 0)
        """,
    )

    scanner = Skylos()
    result = json.loads(
        scanner.analyze(
            str(tmp_path.resolve()),
            thr=0,
            trace_file=False,
            grep_verify=False,
            grep_cache=False,
        )
    )
    report = scanner._python_reachability_report
    assert report is not None and report.complete
    assert "pkg.mod.other_fn" in report.reachable_keys
    assert "pkg.mod.other_fn" not in report.unreachable_keys
    assert "pkg.mod.Worker.other_method" in report.reachable_keys
    assert "pkg.mod.Worker.other_method" not in _names(result, "unused_functions")


def test_monkeypatch_rebound_local_stays_conservative(tmp_path):
    _write(tmp_path, "pkg/__init__.py", "")
    _write(
        tmp_path,
        "pkg/mod.py",
        """
        class Worker:
            def live_target(self):
                return 1

            def other_method(self):
                return 2

        worker = Worker()

        def other_fn():
            return 3
        """,
    )
    _write(
        tmp_path,
        "tests/test_mod.py",
        """
        from pkg import mod

        def test_rebound(monkeypatch):
            monkeypatch = object()
            monkeypatch.setattr(mod, "live_target", lambda: 0)
            monkeypatch.setattr(mod.worker, "live_target", lambda: 0)
        """,
    )

    scanner = Skylos()
    result = json.loads(
        scanner.analyze(
            str(tmp_path.resolve()),
            thr=0,
            trace_file=False,
            grep_verify=False,
            grep_cache=False,
        )
    )
    report = scanner._python_reachability_report
    assert report is not None and report.complete
    assert "pkg.mod.other_fn" in report.reachable_keys
    assert "pkg.mod.other_fn" not in report.unreachable_keys
    assert "pkg.mod.Worker.other_method" in report.reachable_keys
    assert "pkg.mod.Worker.other_method" not in _names(result, "unused_functions")


def test_monkeypatch_two_arg_string_form_and_constructor_forms(tmp_path):
    _write(tmp_path, "pkg/__init__.py", "")
    _write(
        tmp_path,
        "pkg/mod.py",
        """
        def patched_by_ctor():
            return 1

        def patched_by_ctx():
            return 2

        def deleted_target():
            return 3

        def untouched_dead():
            return 4
        """,
    )
    _write(
        tmp_path,
        "tests/test_forms.py",
        """
        import pytest
        from pkg import mod

        def test_ctor():
            mp = pytest.MonkeyPatch()
            def fake_a():
                return 10
            mp.setattr(mod, "patched_by_ctor", fake_a)
            mp.delattr(mod, "deleted_target")
            with pytest.MonkeyPatch.context() as ctx:
                ctx.setattr(mod, "patched_by_ctx", lambda: 20)
        """,
    )

    result = _scan(tmp_path, conf=0, grep_verify=True)
    unused_fns = _names(result, "unused_functions")
    assert "pkg.mod.untouched_dead" in unused_fns
    assert "pkg.mod.patched_by_ctor" not in unused_fns
    assert "pkg.mod.patched_by_ctx" not in unused_fns
    assert "pkg.mod.deleted_target" not in unused_fns
    assert not any(name.endswith("fake_a") for name in unused_fns)


@pytest.mark.parametrize(
    "patch_setup,patch_call",
    [
        (
            "from unittest.mock import patch",
            'patch.object(mod, "live_fn", fake_fn)',
        ),
        (
            "from unittest import mock",
            'mock.patch.object(mod, "live_fn", side_effect=fake_fn)',
        ),
        (
            "",
            'setattr(mod, "live_fn", fake_fn)',
        ),
        (
            "",
            'delattr(mod, "live_fn")',
        ),
        (
            "",
            'hasattr(mod, "live_fn")',
        ),
    ],
    ids=["patch.object", "mock.patch.object", "setattr", "delattr", "hasattr"],
)
def test_verified_literal_attr_calls_do_not_escape_module(
    tmp_path, patch_setup, patch_call
):
    _write(tmp_path, "pkg/__init__.py", "")
    _write(
        tmp_path,
        "pkg/mod.py",
        """
        def live_fn():
            return 1

        def dead_sibling():
            return 2
        """,
    )
    lines = []
    if patch_setup:
        lines.append(patch_setup)
    lines.append("from pkg import mod")
    has_fake = "fake_fn" in patch_call
    if has_fake:
        lines.extend(["", "def fake_fn():", "    return 9"])
    lines.extend(["", "def run():", f"    return {patch_call}", "", "run()", ""])
    _write(tmp_path, "main.py", "\n".join(lines))

    result = _scan(tmp_path, conf=0, grep_verify=True)
    unused_fns = _names(result, "unused_functions")
    assert "pkg.mod.dead_sibling" in unused_fns
    assert "pkg.mod.live_fn" not in unused_fns
    if has_fake:
        assert "main.fake_fn" not in unused_fns


def test_source_visitor_prunes_dead_branches_and_post_terminators(tmp_path):
    app = _write(
        tmp_path,
        "app.py",
        """
        def dead_if_false():
            return 1

        def dead_if_zero():
            return 2

        def dead_while_false():
            return 3

        def live_while_else():
            return 4

        def dead_after_return():
            return 5

        def dead_after_both_terminate():
            return 6

        def live_in_finally():
            return 7

        def entry(flag):
            if False:
                dead_if_false()
            if 0:
                dead_if_zero()
            while False:
                dead_while_false()
            else:
                live_while_else()
            try:
                if flag:
                    return 1
                else:
                    raise ValueError("stop")
                dead_after_both_terminate()
            finally:
                live_in_finally()

        def early_exit():
            return 0
            dead_after_return()

        entry(True)
        early_exit()
        """,
    )

    scanner = Skylos()
    scanner.analyze(str(tmp_path), trace_file=False, grep_verify=False, grep_cache=False)
    for name in (
        "app.dead_if_false",
        "app.dead_if_zero",
        "app.dead_while_false",
        "app.dead_after_return",
        "app.dead_after_both_terminate",
    ):
        scanner.defs[name].references = 0
        scanner.defs[name].called_by.clear()

    report = analyze_python_reachability(
        scanner.defs, [app], tmp_path, module_names={app: "app"}
    )
    assert {
        "app.dead_if_false",
        "app.dead_if_zero",
        "app.dead_while_false",
        "app.dead_after_return",
        "app.dead_after_both_terminate",
    } <= report.unreachable_keys
    assert "app.live_while_else" in report.reachable_keys
    assert "app.live_in_finally" in report.reachable_keys


def test_source_visitor_preserves_env_and_type_checking_branches(tmp_path):
    _write(
        tmp_path,
        "app.py",
        """
        import os
        import sys
        from typing import TYPE_CHECKING

        def kept_tc():
            return 1

        def kept_debug():
            return 2

        def kept_ver():
            return 3

        def kept_plat():
            return 4

        def kept_os():
            return 5

        def run():
            if TYPE_CHECKING:
                kept_tc()
            if __debug__:
                kept_debug()
            if sys.version_info >= (3, 99):
                kept_ver()
            if sys.platform == "plan9":
                kept_plat()
            if os.name == "nt":
                kept_os()

        run()
        """,
    )

    result = _scan(tmp_path, conf=0, grep_verify=False)
    unused_fns = _names(result, "unused_functions")
    assert not {
        "app.kept_tc",
        "app.kept_debug",
        "app.kept_ver",
        "app.kept_plat",
        "app.kept_os",
    } & unused_fns


def test_literal_receivers_and_plain_class_fields_do_not_rescue_dead_functions(
    tmp_path,
):
    _write(
        tmp_path,
        "app.py",
        """
        def strip():
            return "dead"

        def get():
            return "dead"

        def config():
            return "dead"

        class Holder:
            def __init__(self, cfg):
                self.config = cfg

            def read(self):
                return self.config

        class Worker:
            def run(self):
                return 1

        def entry():
            value = " hi ".strip()
            mapped = {}.get("k")
            holder = Holder(value)
            live = {"w": Worker()}.get("w").run()
            return holder.read(), mapped, live

        entry()
        """,
    )

    result = _scan(tmp_path, conf=0, grep_verify=True)
    unused_fns = _names(result, "unused_functions")
    assert "app.strip" in unused_fns
    assert "app.get" in unused_fns
    assert "app.config" in unused_fns
    assert "app.Worker.run" not in unused_fns


def test_docstrings_and_non_dynamic_class_name_strings_do_not_rescue_dead_methods(
    tmp_path,
):
    _write(
        tmp_path,
        "app.py",
        """
        class Cache:
            \"\"\"Cache helper.\"\"\"

            def live(self):
                print("Cache miss")
                return 1

            def dead_a(self):
                return self.dead_b()

            def dead_b(self):
                return self.dead_a()

        def helper():
            return 99

        Cache().live()
        """,
    )

    result = _scan(tmp_path, conf=0, grep_verify=False)
    unused_fns = _names(result, "unused_functions")
    assert {"app.Cache.dead_a", "app.Cache.dead_b", "app.helper"} <= unused_fns
    assert "app.Cache.live" not in unused_fns


def test_doctest_and_dynamic_eval_strings_still_keep_targets_live(tmp_path):
    _write(
        tmp_path,
        "app.py",
        """
        class DocTarget:
            \"\"\"
            >>> DocTarget().example_method()
            1
            \"\"\"

            def example_method(self):
                return 1

        class EvalTarget:
            def dynamic_method(self):
                return 2

        def run():
            return eval("EvalTarget().dynamic_method()")

        run()
        """,
    )

    result = _scan(tmp_path, conf=0, grep_verify=False)
    unused_fns = _names(result, "unused_functions")
    assert "app.DocTarget.example_method" not in unused_fns
    assert "app.EvalTarget.dynamic_method" not in unused_fns


def test_plain_class_allows_annotations_object_base_and_benign_decorators(tmp_path):
    _write(
        tmp_path,
        "app.py",
        """
        class TypedService(object):
            limit: int
            label: str = "default"

            @staticmethod
            def normalize(raw):
                return raw.strip()

            @property
            def summary(self):
                return self.label

            def run(self):
                return self.summary

            def dead_a(self):
                return self.dead_b()

            def dead_b(self):
                return self.dead_a()

        TypedService().run()
        """,
    )

    result = _scan(tmp_path, conf=0, grep_verify=True)
    unused_fns = _names(result, "unused_functions")
    assert {"app.TypedService.dead_a", "app.TypedService.dead_b"} <= unused_fns
    assert "app.TypedService.run" not in unused_fns
    assert "app.TypedService.summary" not in unused_fns


def test_classmethod_escape_and_staticmethod_foreign_receiver_stay_live(tmp_path):
    _write(
        tmp_path,
        "app.py",
        """
        from external import register

        class Factory:
            @classmethod
            def create(cls):
                return cls()

            def start(self):
                return self.finish()

            def finish(self):
                return self.start()

        class Foreign:
            def execute(self):
                return 1

        class Utility:
            @staticmethod
            def invoke(target):
                return target.execute()

        register(Factory.create())
        Utility.invoke(Foreign())
        """,
    )

    result = _scan(tmp_path, conf=0, grep_verify=True)
    unused_fns = _names(result, "unused_functions")
    assert not {
        "app.Factory.start",
        "app.Factory.finish",
        "app.Foreign.execute",
    } & unused_fns


def test_unused_cross_file_import_does_not_keep_target_alive_while_exports_do(tmp_path):
    _write(tmp_path, "pkg/__init__.py", "from pkg.provider import ExportedClass, EXPORTED_CONST\n")
    _write(
        tmp_path,
        "pkg/provider.py",
        """
        class UnusedClass:
            pass

        UNUSED_CONST = 1

        class ExportedClass:
            pass

        EXPORTED_CONST = 2

        class AliasedKeep:
            pass

        class AllExported:
            pass
        """,
    )
    _write(
        tmp_path,
        "pkg/consumer.py",
        """
        from pkg.provider import UnusedClass, UNUSED_CONST
        from pkg.provider import AliasedKeep as AliasedKeep
        from pkg.provider import AllExported

        __all__ = ["AllExported"]

        def main():
            return 1

        main()
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=False)
    unused_classes = _names(result, "unused_classes")
    unused_vars = _names(result, "unused_variables")
    assert "pkg.provider.UnusedClass" in unused_classes
    assert "pkg.provider.UNUSED_CONST" in unused_vars
    assert "pkg.provider.ExportedClass" not in unused_classes
    assert "pkg.provider.EXPORTED_CONST" not in unused_vars
    assert "pkg.provider.AliasedKeep" not in unused_classes
    assert "pkg.provider.AllExported" not in unused_classes


def test_same_file_dead_helper_called_twice_and_live_twin(tmp_path):
    _write(
        tmp_path,
        "pkg/helpers.py",
        """
        class DeadHelper:
            pass

        class LiveHelper:
            pass

        def dead_caller():
            return DeadHelper(), DeadHelper(), LiveHelper(), LiveHelper()

        LIVE_INSTANCE = LiveHelper()
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused_fns = _names(result, "unused_functions")
    unused_classes = _names(result, "unused_classes")
    assert "pkg.helpers.dead_caller" in unused_fns
    assert "pkg.helpers.DeadHelper" in unused_classes
    assert "pkg.helpers.LiveHelper" not in unused_classes


def test_same_file_dead_class_kills_helper_and_cross_file_unrouted_caller_does_not_cascade(
    tmp_path,
):
    _write(tmp_path, "pkg/__init__.py", "")
    _write(
        tmp_path,
        "pkg/models.py",
        """
        def dead_init_helper():
            return 1

        def live_init_helper():
            return 2

        class DeadModel:
            def __init__(self):
                self.val = dead_init_helper()

        class LiveModel:
            def __init__(self):
                self.val = live_init_helper()

        class CrossFileClass:
            def orphan_method(self):
                return 3

        LIVE = LiveModel()
        """,
    )
    _write(
        tmp_path,
        "pkg/views.py",
        """
        from pkg.models import CrossFileClass

        def unrouted_view():
            return CrossFileClass()
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused_fns = _names(result, "unused_functions")
    unused_classes = _names(result, "unused_classes")
    assert "pkg.models.DeadModel" in unused_classes
    assert "pkg.models.dead_init_helper" in unused_fns
    assert "pkg.models.live_init_helper" not in unused_fns
    assert "pkg.models.CrossFileClass" not in unused_classes
    assert "pkg.models.CrossFileClass.orphan_method" in unused_fns


def test_transitive_dead_propagates_to_const_while_keeping_referenced_imports_live(
    tmp_path,
):
    _write(
        tmp_path,
        "app.py",
        """
        import json
        import readline

        try:
            import optional_dep
        except ImportError:
            optional_dep = None

        DEAD_CONST = 42
        LIVE_CONST = 99

        def dead_fn():
            return json.dumps({"dead": DEAD_CONST, "live": LIVE_CONST, "opt": optional_dep})

        def live_fn():
            return LIVE_CONST

        print(live_fn())
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused_fns = _names(result, "unused_functions")
    unused_vars = _names(result, "unused_variables")
    unused_imports = _simple_names(result, "unused_imports")
    assert "app.dead_fn" in unused_fns
    assert "app.DEAD_CONST" in unused_vars
    assert "json" not in unused_imports
    assert "app.LIVE_CONST" not in unused_vars
    assert "readline" not in unused_imports
    assert "optional_dep" not in unused_imports


def test_dead_recursive_cycles_are_killed_while_live_cycles_survive(tmp_path):
    _write(
        tmp_path,
        "app.py",
        """
        def dead_self(n):
            return 0 if n <= 0 else dead_self(n - 1)

        def dead_ping(n):
            return dead_pong(n - 1) if n > 0 else 0

        def dead_pong(n):
            return dead_ping(n - 1) if n > 0 else 0

        def live_ping(n):
            return live_pong(n - 1) if n > 0 else 0

        def live_pong(n):
            return live_ping(n - 1) if n > 0 else 0

        print(live_ping(3))
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused_fns = _names(result, "unused_functions")
    assert {"app.dead_self", "app.dead_ping", "app.dead_pong"} <= unused_fns
    assert not {"app.live_ping", "app.live_pong"} & unused_fns


def test_grep_rescued_caller_restores_transitively_dead_callees(tmp_path):
    _write(
        tmp_path,
        "worker.py",
        """
        import json

        RESCUED_CONST = 7

        class RescuedHelper:
            pass

        def rescued_entry():
            return json.dumps({"v": RESCUED_CONST}), RescuedHelper()
        """,
    )
    _write(
        tmp_path,
        "dead_mod.py",
        """
        import csv

        DEAD_ONLY_CONST = 13

        def truly_dead():
            return csv.QUOTE_ALL, DEAD_ONLY_CONST
        """,
    )
    _write(tmp_path, "jobs.yaml", "handler_module: worker.py\n")

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused_fns = _names(result, "unused_functions")
    unused_classes = _names(result, "unused_classes")
    unused_vars = _names(result, "unused_variables")
    unused_imports = _simple_names(result, "unused_imports")

    assert "worker.rescued_entry" not in unused_fns
    assert "worker.RescuedHelper" not in unused_classes
    assert "worker.RESCUED_CONST" not in unused_vars
    assert "json" not in unused_imports
    assert "dead_mod.truly_dead" in unused_fns
    assert "dead_mod.DEAD_ONLY_CONST" in unused_vars
    assert "csv" not in unused_imports


def test_dotted_variable_counts_ignore_locals_and_module_vars(tmp_path):
    _write(
        tmp_path,
        "app.py",
        """
        retry_limit = 1

        class Service:
            retry_limit = 2

            def run(self):
                return 3

        def helper():
            retry_limit = 4
            return retry_limit

        print(Service().run(), helper(), retry_limit)
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=False)
    unused_vars = _names(result, "unused_variables")
    assert "app.Service.retry_limit" in unused_vars


def test_init_subclass_return_annotation_does_not_credit_dead_function(tmp_path):
    _write(
        tmp_path,
        "app.py",
        """
        _PLUGINS = []

        class Plugin:
            def __init_subclass__(cls, **kwargs):
                super().__init_subclass__(**kwargs)
                _PLUGINS.append(cls)

        class ConcretePlugin(Plugin):
            pass

        def dead_factory() -> Plugin:
            return ConcretePlugin()

        print(_PLUGINS)
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused_fns = _names(result, "unused_functions")
    unused_classes = _names(result, "unused_classes")
    assert "app.dead_factory" in unused_fns
    assert "app.ConcretePlugin" not in unused_classes


def test_visitor_prefixes_require_visitor_base_or_dynamic_getattr(tmp_path):
    _write(
        tmp_path,
        "app.py",
        """
        import ast

        class PlainService:
            def run(self):
                return 1

            def visit_dashboard(self):
                return 2

            def leave_room(self):
                return 3

            def transform_payload(self):
                return 4

        class AstWalker(ast.NodeVisitor):
            def visit_Call(self, node):
                return node

        class ChildWalker(AstWalker):
            def visit_Name(self, node):
                return node

        class DynamicDispatcher:
            def dispatch(self, kind):
                return getattr(self, f"visit_{kind}")()

            def visit_event(self):
                return 10

        from ext_compiler import ExternalBaseCompiler

        class OpenExternalChild(ExternalBaseCompiler):
            def visit_bindparam(self, node):
                return node

        PlainService().run()
        ChildWalker().visit(ast.parse("x"))
        DynamicDispatcher().dispatch("event")
        OpenExternalChild()
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused_fns = _names(result, "unused_functions")
    assert {
        "app.PlainService.visit_dashboard",
        "app.PlainService.leave_room",
        "app.PlainService.transform_payload",
    } <= unused_fns
    assert "app.AstWalker.visit_Call" not in unused_fns
    assert "app.ChildWalker.visit_Name" not in unused_fns
    assert "app.DynamicDispatcher.visit_event" not in unused_fns
    assert "app.OpenExternalChild.visit_bindparam" not in unused_fns
