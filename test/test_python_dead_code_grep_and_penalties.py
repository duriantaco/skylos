"""Regression tests for Python dead-code grep verification, name mentions,
attribute-receiver resolution, test-aware scoping, framework base matching,
and external-base uncertainty penalties.

Every fix is tested with both dead positives (must be reported) and adversarial
live twins (must stay alive / protected).
"""

from __future__ import annotations

import ast
import json
import textwrap
from pathlib import Path
from unittest.mock import Mock

import pytest

from skylos.analysis.external_bases import (
    ExternalClassIndex,
    external_bases_statically_closed,
)
from skylos.analysis.penalties import apply_penalties
from skylos.analyzer import analyze
from skylos.core.grep_verify_python_strategy import multi_strategy_search
from skylos.core.python_name_mentions import name_mentions
from skylos.deadcode.attribute_receivers import (
    AttributeReceiverEvidence,
    ReceiverFacts,
)
from skylos.visitors.base import Definition
from skylos.visitors.framework_aware import FrameworkAwareVisitor
from skylos.visitors.test_aware import TestAwareVisitor
from test.fixture_paths import write_fixture


def _write(root: Path, relative: str, body: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    text = textwrap.dedent(body).lstrip()
    write_fixture(root, relative, text, overwrite=True)
    return root / relative


def _scan(root: Path, *, conf: int = 60, grep_verify: bool = True) -> dict:
    return json.loads(
        analyze(str(root), conf=conf, grep_verify=grep_verify, grep_cache=False)
    )


def _unused_pairs(result: dict, section: str) -> set[tuple[str, str]]:
    return {
        (
            str(item["file"]).replace("\\", "/").rsplit("/", 1)[-1],
            item.get("simple_name") or item["name"],
        )
        for item in result.get(section, [])
    }


def _unused_full(result: dict, section: str) -> set[str]:
    return {item["full_name"] for item in result.get(section, [])}


# ---------------------------------------------------------------------------
# 1. bare_reads_stay_local & _rules_out precision
# ---------------------------------------------------------------------------


def test_unrelated_stdlib_imports_do_not_rescue_dead_module_function_or_class(
    tmp_path,
):
    _write(
        tmp_path,
        "legacy.py",
        """
        def sleep():
            return 0


        class Path:
            pass
        """,
    )
    _write(
        tmp_path,
        "app.py",
        """
        from pathlib import Path
        from time import sleep


        def main():
            sleep(0)
            return Path(".")


        main()
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    assert ("legacy.py", "sleep") in _unused_pairs(result, "unused_functions")
    assert ("legacy.py", "Path") in _unused_pairs(result, "unused_classes")


def test_real_imports_and_module_access_still_keep_module_symbols_alive(tmp_path):
    _write(
        tmp_path,
        "legacy.py",
        """
        def sleep():
            return 1


        def format_now():
            return 2


        def dynamic_target():
            return 3


        class Path:
            pass
        """,
    )
    _write(
        tmp_path,
        "consumer.py",
        """
        import legacy
        from legacy import Path as LegacyPath
        from legacy import sleep as pause


        def run():
            fn = getattr(legacy, "dynamic_target")
            return pause(), legacy.format_now(), fn(), LegacyPath()


        run()
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    assert not _unused_pairs(result, "unused_functions")
    assert not _unused_pairs(result, "unused_classes")


_JOB = """
def build():
    return 1


def forgotten():
    return 2


class Leftover:
    def run(self):
        return 3


if __name__ == "__main__":
    print(build())
"""


@pytest.mark.parametrize(
    "command",
    [
        "python tools/job.py",
        "python3 -u ./tools/job.py --fast",
        ".venv/bin/python3.12 tools/job.py",
        "uv run tools/job.py",
        "uv run python tools/job.py",
    ],
)
def test_running_a_file_does_not_keep_its_unused_functions(tmp_path, command):
    _write(tmp_path, "tools/job.py", _JOB)
    _write(
        tmp_path,
        ".github/workflows/ci.yml",
        f"jobs:\n  a:\n    steps:\n      - run: {command}\n",
    )
    result = _scan(tmp_path)
    assert _unused_pairs(result, "unused_functions") == {("job.py", "forgotten")}


@pytest.mark.parametrize(
    "line",
    [
        "run: python tools/job.py forgotten Leftover",
        "run: python -m compileall tools/job.py",
        "run: python -c 'import runpy' tools/job.py",
        "run: locust -f tools/job.py",
        "run: python tools/job.py.bak && loader tools/job.py",
        "hooks: [tools/job.py]",
        "entrypoint: tools/job.py",
    ],
)
def test_other_mentions_of_a_file_still_keep_its_functions(tmp_path, line):
    _write(tmp_path, "tools/job.py", _JOB)
    _write(tmp_path, "pipeline.yaml", line + "\n")
    result = _scan(tmp_path)
    assert not _unused_pairs(result, "unused_functions")
    assert not _unused_pairs(result, "unused_classes")


def test_module_scoped_keeps_notebook_and_config_refs_but_drops_self_recursion(
    tmp_path,
):
    nb_mod = _write(tmp_path, "nb_helpers.py", "def render_chart():\n    return 1\n")
    _write(
        tmp_path,
        "analysis.ipynb",
        json.dumps(
            {
                "cells": [
                    {
                        "cell_type": "code",
                        "source": ["render_chart()\n"],
                    }
                ]
            }
        ),
    )
    nb_finding = {
        "name": "render_chart",
        "simple_name": "render_chart",
        "full_name": "nb_helpers.render_chart",
        "type": "function",
        "file": str(nb_mod),
        "line": 1,
        "module_scoped_name": True,
    }
    nb_evidence = multi_strategy_search(
        nb_finding, str(tmp_path), stop_after_strong_evidence=False
    )
    assert nb_evidence.get("references")

    cfg_mod = _write(tmp_path, "hooks.py", "def boot_hook():\n    return 1\n")
    _write(tmp_path, "pipeline.yaml", "entrypoint: hooks.py\n")
    cfg_finding = {
        "name": "boot_hook",
        "simple_name": "boot_hook",
        "full_name": "hooks.boot_hook",
        "type": "function",
        "file": str(cfg_mod),
        "line": 1,
        "module_scoped_name": True,
    }
    cfg_evidence = multi_strategy_search(
        cfg_finding, str(tmp_path), stop_after_strong_evidence=False
    )
    assert cfg_evidence.get("config_references")

    rec_mod = _write(
        tmp_path,
        "rec.py",
        """
        def dead_recursive(n):
            if n <= 0:
                return 0
            return dead_recursive(n - 1)
        """,
    )
    rec_finding = {
        "name": "dead_recursive",
        "simple_name": "dead_recursive",
        "full_name": "rec.dead_recursive",
        "type": "function",
        "file": str(rec_mod),
        "line": 1,
        "module_scoped_name": True,
    }
    rec_evidence = multi_strategy_search(
        rec_finding, str(tmp_path), stop_after_strong_evidence=False
    )
    assert "references" not in rec_evidence


def test_star_import_disables_module_scoped_narrowing(tmp_path):
    _write(tmp_path, "legacy.py", "def helper():\n    return 1\n")
    _write(tmp_path, "app.py", "from legacy import *\n\nprint(helper())\n")

    result = _scan(tmp_path, conf=60, grep_verify=True)
    assert ("legacy.py", "helper") not in _unused_pairs(result, "unused_functions")


def test_conftest_and_star_imports_keep_bare_reads_non_local(tmp_path):
    conftest_file = tmp_path / "conftest.py"
    app_file = tmp_path / "app.py"
    conftest_fn = Definition("conftest.sample_fixture", "function", conftest_file, 1)
    app_fn = Definition("app.helper", "function", app_file, 1)
    app_var = Definition("app.LOGGER", "variable", app_file, 2)
    defs = {conftest_fn.name: conftest_fn, app_fn.name: app_fn, app_var.name: app_var}
    modmap = {str(conftest_file): "conftest", str(app_file): "app"}

    static_evidence = AttributeReceiverEvidence(ReceiverFacts(), defs, modmap)
    assert static_evidence.bare_reads_stay_local(conftest_fn) is False
    assert static_evidence.bare_reads_stay_local(app_fn) is True
    assert static_evidence.bare_reads_stay_local(app_var) is True

    # Dynamic module loading in another module cannot read bare names lexically.
    dynamic_facts = ReceiverFacts(dynamic=True)
    dynamic_evidence = AttributeReceiverEvidence(dynamic_facts, defs, modmap)
    assert dynamic_evidence.bare_reads_stay_local(app_fn) is True
    assert dynamic_evidence.bare_reads_stay_local(app_var) is True

    star_facts = ReceiverFacts(star_sources={"consumer": {"app"}})
    star_evidence = AttributeReceiverEvidence(star_facts, defs, modmap)
    assert star_evidence.bare_reads_stay_local(app_fn) is False
    assert star_evidence.bare_reads_stay_local(app_var) is False


def test_rules_out_drops_literal_non_dynamic_self_and_project_class_calls(tmp_path):
    _write(
        tmp_path,
        "legacy.py",
        """
        def strip():
            return ""


        def compute():
            return 1


        def build():
            return 2
        """,
    )
    _write(
        tmp_path,
        "app.py",
        """
        class Worker:
            def compute(self):
                return 10

            def run(self):
                return self.compute()


        class Factory:
            @classmethod
            def build(cls):
                return 20


        def main():
            return " hi ".strip(), Worker().run(), Factory.build()


        main()
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused = _unused_pairs(result, "unused_functions")
    assert ("legacy.py", "strip") in unused
    assert ("legacy.py", "compute") in unused
    assert ("legacy.py", "build") in unused


def test_rules_out_keeps_dynamic_self_and_unknown_receivers_for_functions(tmp_path):
    _write(
        tmp_path,
        "legacy.py",
        """
        def dynamic_fn():
            return 1


        def unknown_fn():
            return 2
        """,
    )
    _write(
        tmp_path,
        "app.py",
        """
        import legacy


        class Proxy:
            def __getattr__(self, name):
                return getattr(legacy, name)

            def call(self):
                return self.dynamic_fn()


        def invoke(target):
            return target.unknown_fn()


        print(Proxy().call(), invoke(legacy))
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused = _unused_pairs(result, "unused_functions")
    assert ("legacy.py", "dynamic_fn") not in unused
    assert ("legacy.py", "unknown_fn") not in unused


# ---------------------------------------------------------------------------
# 2. grep_verify comment, test, kwarg, and string_dispatch precision
# ---------------------------------------------------------------------------


def test_non_module_scoped_imports_reject_comments_strings_and_docstrings(tmp_path):
    target = _write(tmp_path, "mod.py", "def helper():\n    return 1\n")
    _write(
        tmp_path,
        "noise.py",
        '''
        """Example usage:
        from mod import helper
        """

        # import helper
        # from mod import helper
        TEXT = "from mod import helper"


        def import_data(val):
            return val
        ''',
    )
    finding = {
        "name": "helper",
        "simple_name": "helper",
        "full_name": "mod.helper",
        "type": "function",
        "file": str(target),
        "line": 1,
    }

    evidence = multi_strategy_search(
        finding, str(tmp_path), stop_after_strong_evidence=False
    )
    assert "imports" not in evidence


def test_non_module_scoped_imports_reject_module_source_and_alias_only(tmp_path):
    target = _write(tmp_path, "mod.py", "def helper():\n    return 1\n")
    _write(
        tmp_path,
        "other.py",
        """
        from helper import something
        from pkg import unrelated as helper
        """,
    )
    finding = {
        "name": "helper",
        "simple_name": "helper",
        "full_name": "mod.helper",
        "type": "function",
        "file": str(target),
        "line": 1,
    }
    evidence = multi_strategy_search(
        finding, str(tmp_path), stop_after_strong_evidence=False
    )
    assert "imports" not in evidence


def test_non_module_scoped_imports_preserve_real_import_statements(tmp_path):
    target = _write(tmp_path, "mod.py", "def helper():\n    return 1\n")
    _write(tmp_path, "real.py", "from mod import helper as h\n\nprint(h())\n")
    finding = {
        "name": "helper",
        "simple_name": "helper",
        "full_name": "mod.helper",
        "type": "function",
        "file": str(target),
        "line": 1,
    }

    evidence = multi_strategy_search(
        finding, str(tmp_path), stop_after_strong_evidence=False
    )
    assert evidence.get("imports")


def test_test_references_ignore_comments_docstrings_locals_and_resolved_attrs(tmp_path):
    target = _write(
        tmp_path,
        "legacy.py",
        """
        def dead_fn():
            return 1
        """,
    )
    _write(
        tmp_path,
        "test_legacy.py",
        '''
        import time


        def test_noise():
            """Previously covered dead_fn behavior.
            dead_fn()
            """
            # dead_fn()
            dead_fn = 42
            time.dead_fn()
            return dead_fn
        ''',
    )
    finding = {
        "name": "dead_fn",
        "simple_name": "dead_fn",
        "full_name": "legacy.dead_fn",
        "type": "function",
        "file": str(target),
        "line": 1,
        "attribute_reads_resolved": True,
    }

    evidence = multi_strategy_search(
        finding, str(tmp_path), stop_after_strong_evidence=False
    )
    assert "test_references" not in evidence


def test_test_references_filter_other_owner_same_method_calls(tmp_path):
    target = _write(
        tmp_path,
        "svc.py",
        """
        class TargetOwner:
            def run_job(self):
                return OtherOwner.run_job()


        class OtherOwner:
            @staticmethod
            def run_job():
                return 1
        """,
    )
    _write(
        tmp_path,
        "test_svc.py",
        """
        from svc import OtherOwner


        def test_other():
            assert OtherOwner.run_job() == 1
        """,
    )
    finding = {
        "name": "TargetOwner.run_job",
        "simple_name": "run_job",
        "full_name": "svc.TargetOwner.run_job",
        "type": "method",
        "file": str(target),
        "line": 2,
        "calls": ["svc.OtherOwner.run_job"],
    }
    evidence = multi_strategy_search(
        finding, str(tmp_path), stop_after_strong_evidence=False
    )
    assert "test_references" not in evidence


def test_test_references_preserve_conftest_fixture_params_and_string_dispatch(tmp_path):
    conftest = _write(
        tmp_path,
        "conftest.py",
        """
        def db_fixture():
            return "db"
        """,
    )
    _write(
        tmp_path,
        "test_suite.py",
        """
        class TestQueries:
            def test_uses_fixture(self, db_fixture):
                assert db_fixture == "db"
        """,
    )
    fixture_finding = {
        "name": "db_fixture",
        "simple_name": "db_fixture",
        "full_name": "conftest.db_fixture",
        "type": "function",
        "file": str(conftest),
        "line": 1,
    }
    fixture_evidence = multi_strategy_search(
        fixture_finding, str(tmp_path), stop_after_strong_evidence=False
    )
    assert fixture_evidence.get("test_references")

    mod = _write(tmp_path, "svc.py", "def target_hook():\n    return 1\n")
    _write(
        tmp_path,
        "test_svc.py",
        """
        from unittest.mock import patch


        def test_patched():
            with patch("svc.target_hook"):
                pass
        """,
    )
    patch_finding = {
        "name": "target_hook",
        "simple_name": "target_hook",
        "full_name": "svc.target_hook",
        "type": "function",
        "file": str(mod),
        "line": 1,
        "module_scoped_name": True,
    }
    patch_evidence = multi_strategy_search(
        patch_finding, str(tmp_path), stop_after_strong_evidence=False
    )
    assert patch_evidence.get("test_references")


def test_keyword_arg_names_do_not_rescue_functions_or_classes_but_keep_variables(
    tmp_path,
):
    caller = _write(
        tmp_path,
        "caller.py",
        """
        def fetch(url):
            return request(url, timeout=5)


        def fetch_live(url):
            return request(url, timeout=timeout)
        """,
    )
    mentions = name_mentions(str(caller))
    assert mentions is not None
    assert mentions.elsewhere("timeout", 2, parameters=True, keywords=True) is True
    assert mentions.elsewhere("timeout", 2, parameters=True, keywords=False) is False
    assert mentions.elsewhere("timeout", 6, parameters=True, keywords=True) is False

    dynamic_caller = _write(
        tmp_path,
        "dyn_caller.py",
        """
        def fetch(url):
            globals()
            return request(url, timeout=5)
        """,
    )
    dyn_mentions = name_mentions(str(dynamic_caller))
    assert dyn_mentions is not None
    assert dyn_mentions.elsewhere("timeout", 3, parameters=True, keywords=True) is False


def test_keyword_arg_end_to_end_dead_function_and_class_vs_live_variable(tmp_path):
    _write(
        tmp_path,
        "defs.py",
        """
        def timeout():
            return 30


        class RetryPolicy:
            pass
        """,
    )
    _write(
        tmp_path,
        "client.py",
        """
        def request(url, **kwargs):
            return url, kwargs


        print(request("https://example.com", timeout=5, RetryPolicy=True))
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    assert ("defs.py", "timeout") in _unused_pairs(result, "unused_functions")
    assert ("defs.py", "RetryPolicy") in _unused_pairs(result, "unused_classes")


def test_string_dispatch_pattern4_restricted_to_variables(tmp_path):
    target = _write(
        tmp_path,
        "defs.py",
        """
        def action():
            return 1


        class ActionClass:
            pass


        action_var = 1
        """,
    )
    _write(
        tmp_path,
        "mapping.py",
        """
        SCHEMA = {
            "action": Builder(),
            "ActionClass": Builder(),
            "action_var": Builder(),
        }
        """,
    )

    for name, kind, line, expect_hit in (
        ("action", "function", 1, False),
        ("ActionClass", "class", 5, False),
        ("action_var", "variable", 9, True),
    ):
        finding = {
            "name": name,
            "simple_name": name,
            "full_name": f"defs.{name}",
            "type": kind,
            "file": str(target),
            "line": line,
            "module_scoped_name": True,
        }
        evidence = multi_strategy_search(
            finding, str(tmp_path), stop_after_strong_evidence=False
        )
        assert bool(evidence.get("string_dispatch")) is expect_hit


# ---------------------------------------------------------------------------
# 3. Class-attribute collision penalty
# ---------------------------------------------------------------------------


def test_colliding_class_attributes_without_reads_are_reported_dead(tmp_path):
    _write(
        tmp_path,
        "models.py",
        """
        class Alpha:
            stale_flag = True


        class Beta:
            stale_flag = False


        print(Alpha(), Beta())
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused = _unused_full(result, "unused_variables")
    assert "models.Alpha.stale_flag" in unused
    assert "models.Beta.stale_flag" in unused


def test_colliding_class_attributes_only_keep_reachable_owners(tmp_path):
    _write(
        tmp_path,
        "models.py",
        """
        class Alpha:
            token = "a"


        class Beta:
            token = "b"

            def read(self):
                return self.token


        print(Alpha(), Beta().read())
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused = _unused_full(result, "unused_variables")
    assert "models.Alpha.token" in unused
    assert "models.Beta.token" not in unused


def test_colliding_class_attr_penalty_checks_used_attrs_and_receiver_evidence():
    def_a = Definition("m.A.shared", "variable", Path("m.py"), 2)
    def_b = Definition("m.B.shared", "variable", Path("m.py"), 5)
    visitor = Mock(
        ignore_lines=set(),
        ignore_rules_by_line={},
        noqa_codes_by_line={},
        is_test_file=False,
        test_decorated_lines=set(),
    )
    framework = FrameworkAwareVisitor()

    analyzer_no_reads = Mock(
        defs={def_a.name: def_a, def_b.name: def_b},
        dynamic=set(),
        _project_root=None,
        _dotted_variable_simple_name_counts={"shared": 2},
        _module_variable_names=set(),
        _all_used_attr_names=set(),
        _attribute_receiver_evidence=None,
        _global_abstract_methods={},
        _global_abc_implementers={},
        _global_protocol_classes=set(),
        _global_django_path_converter_classes=set(),
        _global_dependency_alias_names=set(),
        _duck_typed_implementers=set(),
    )
    apply_penalties(analyzer_no_reads, def_a, visitor, framework)
    assert def_a.confidence > 0

    def_a_ruled_out = Definition("m.A.shared", "variable", Path("m.py"), 2)
    evidence_ruled_out = Mock()
    evidence_ruled_out.rules_out.return_value = True
    analyzer_ruled_out = Mock(
        defs={def_a_ruled_out.name: def_a_ruled_out, def_b.name: def_b},
        dynamic=set(),
        _project_root=None,
        _dotted_variable_simple_name_counts={"shared": 2},
        _module_variable_names=set(),
        _all_used_attr_names={"shared"},
        _attribute_receiver_evidence=evidence_ruled_out,
        _global_abstract_methods={},
        _global_abc_implementers={},
        _global_protocol_classes=set(),
        _global_django_path_converter_classes=set(),
        _global_dependency_alias_names=set(),
        _duck_typed_implementers=set(),
    )
    apply_penalties(analyzer_ruled_out, def_a_ruled_out, visitor, framework)
    assert def_a_ruled_out.confidence > 0

    def_a_live = Definition("m.A.shared", "variable", Path("m.py"), 2)
    evidence_possible = Mock()
    evidence_possible.rules_out.return_value = False
    analyzer_live = Mock(
        defs={def_a_live.name: def_a_live, def_b.name: def_b},
        dynamic=set(),
        _project_root=None,
        _dotted_variable_simple_name_counts={"shared": 2},
        _module_variable_names=set(),
        _all_used_attr_names={"shared"},
        _attribute_receiver_evidence=evidence_possible,
        _global_abstract_methods={},
        _global_abc_implementers={},
        _global_protocol_classes=set(),
        _global_django_path_converter_classes=set(),
        _global_dependency_alias_names=set(),
        _duck_typed_implementers=set(),
    )
    apply_penalties(analyzer_live, def_a_live, visitor, framework)
    assert def_a_live.confidence == 0


# ---------------------------------------------------------------------------
# 4. TestAwareVisitor production-file leakage
# ---------------------------------------------------------------------------


def test_production_setup_teardown_and_test_named_functions_are_reported_dead(tmp_path):
    _write(
        tmp_path,
        "service.py",
        """
        def setup_database():
            return 1


        def teardown_cache():
            return 2


        def test_connection():
            return 3


        def health_test():
            return 4


        class PlainService:
            def setUp(self):
                return 5

            def tearDown(self):
                return 6


        print(PlainService())
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused = _unused_pairs(result, "unused_functions")
    assert ("service.py", "setup_database") in unused
    assert ("service.py", "teardown_cache") in unused
    assert ("service.py", "health_test") in unused
    assert ("service.py", "setUp") in unused
    assert ("service.py", "tearDown") in unused

    service_tree = ast.parse((tmp_path / "service.py").read_text(encoding="utf-8"))
    prod_visitor = TestAwareVisitor(filename=tmp_path / "service.py")
    prod_visitor.visit(service_tree)
    assert prod_visitor.test_decorated_lines == set()


def test_production_file_testcase_and_verified_decorators_stay_protected(tmp_path):
    _write(
        tmp_path,
        "harness.py",
        """
        import pytest
        import unittest


        class IntegrationCase(unittest.TestCase):
            def setUp(self):
                self.ready = True

            def test_flow(self):
                assert self.ready

            def tearDown(self):
                self.ready = False


        @pytest.fixture(scope="session")
        def shared_env():
            return {}


        @pytest.mark.slow
        def slow_probe():
            return True


        @unittest.skip("manual")
        def skipped_probe():
            return False


        print(IntegrationCase)
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused = _unused_pairs(result, "unused_functions")
    for name in (
        "setUp",
        "test_flow",
        "tearDown",
        "shared_env",
        "slow_probe",
        "skipped_probe",
    ):
        assert ("harness.py", name) not in unused


def test_test_aware_visitor_production_vs_default_filename():
    code = textwrap.dedent(
        """
        def setup_env():
            pass

        def test_ping():
            pass
        """
    )
    tree = ast.parse(code)

    prod_visitor = TestAwareVisitor(filename="app/service.py")
    prod_visitor.visit(tree)
    assert prod_visitor.test_decorated_lines == set()

    default_visitor = TestAwareVisitor()
    default_visitor.visit(tree)
    assert default_visitor.test_decorated_lines == {2, 5}


# ---------------------------------------------------------------------------
# 5A. _DJANGO_MODULE_VARS gating
# ---------------------------------------------------------------------------


def test_django_module_vars_reported_dead_outside_django_and_inside_scopes(tmp_path):
    non_django = tmp_path / "plain_proj"
    _write(
        non_django,
        "cli.py",
        """
        app_name = "mycli"
        urlpatterns = []
        default_app_config = "cli.App"
        """,
    )
    plain_result = _scan(non_django, conf=60, grep_verify=True)
    plain_unused = _unused_pairs(plain_result, "unused_variables")
    assert ("cli.py", "app_name") in plain_unused
    assert ("cli.py", "urlpatterns") in plain_unused
    assert ("cli.py", "default_app_config") in plain_unused

    django_proj = tmp_path / "django_proj"
    _write(
        django_proj,
        "shop/__init__.py",
        'default_app_config = "shop.apps.ShopConfig"\n',
    )
    _write(
        django_proj,
        "shop/urls.py",
        """
        from django.urls import path

        app_name = "shop"
        urlpatterns = []


        def helper():
            app_name = "unused_local"
            return path("", lambda req: req)


        class Dummy:
            app_name = "unused_class_attr"


        print(helper(), Dummy())
        """,
    )
    django_result = _scan(django_proj, conf=60, grep_verify=True)
    django_unused = _unused_full(django_result, "unused_variables")
    assert "shop.urls.app_name" not in django_unused
    assert "shop.urls.urlpatterns" not in django_unused
    assert "shop.default_app_config" not in django_unused
    assert "shop.urls.helper.app_name" in django_unused
    assert "shop.urls.Dummy.app_name" in django_unused


# ---------------------------------------------------------------------------
# 5B. View/handler base substring match
# ---------------------------------------------------------------------------


def test_plain_baseview_and_basehandler_without_web_import_report_dead_methods(
    tmp_path,
):
    _write(
        tmp_path,
        "widgets.py",
        """
        class BaseView:
            pass


        class Preview(BaseView):
            def get(self):
                return "preview"

            def list(self):
                return []


        class BaseHandler:
            pass


        class FileHandler(BaseHandler):
            def delete(self):
                return False


        print(Preview(), FileHandler())
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused = _unused_full(result, "unused_functions")
    assert "widgets.Preview.get" in unused
    assert "widgets.Preview.list" in unused
    assert "widgets.FileHandler.delete" in unused


def test_verified_web_import_and_exact_cbv_bases_still_protect_http_methods(tmp_path):
    _write(
        tmp_path,
        "web_views.py",
        """
        from django.views import View


        class BaseView(View):
            pass


        class AccountView(BaseView):
            def get(self, request):
                return request

            def stale_helper(self):
                return None


        print(AccountView)
        """,
    )
    _write(
        tmp_path,
        "api_views.py",
        """
        class ItemEndpoint(APIView):
            def post(self, request):
                return request


        print(ItemEndpoint)
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused = _unused_full(result, "unused_functions")
    assert "web_views.AccountView.get" not in unused
    assert "web_views.AccountView.stale_helper" in unused
    assert "api_views.ItemEndpoint.post" not in unused


# ---------------------------------------------------------------------------
# 5C. External-base -40 uncertainty penalty
# ---------------------------------------------------------------------------


def test_statically_closed_external_base_applies_zero_penalty_to_dead_private_method(
    tmp_path,
):
    _write(
        tmp_path,
        "ordered.py",
        """
        from collections import OrderedDict


        class MyOrdered(OrderedDict):
            def popitem(self, last=True):
                return super().popitem(last=last)

            def _dead_private(self):
                return 1

            def dead_public(self):
                return 2


        DATA = MyOrdered()
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    by_name = {item["full_name"]: item for item in result.get("unused_functions", [])}
    assert "ordered.MyOrdered.popitem" not in by_name
    assert "ordered.MyOrdered._dead_private" in by_name
    assert by_name["ordered.MyOrdered._dead_private"]["confidence"] >= 80
    assert "ordered.MyOrdered.dead_public" in by_name


def test_dynamic_and_unresolved_external_bases_keep_uncertainty_penalty(
    tmp_path, monkeypatch
):
    site = tmp_path / "site-packages"
    _write(
        site,
        "extlib/__init__.py",
        """
        class StaticBase:
            def hook(self):
                return 1


        class DynamicGetattrBase:
            def dispatch(self, name):
                return getattr(self, name)()


        class DynamicDirBase:
            def list_hooks(self):
                return [m for m in dir(self) if m.startswith("on_")]
        """,
    )
    index = ExternalClassIndex([site])
    assert index.mro_is_statically_closed("extlib.StaticBase") is True
    assert index.mro_is_statically_closed("extlib.DynamicGetattrBase") is False
    assert index.mro_is_statically_closed("extlib.DynamicDirBase") is False
    assert index.mro_is_statically_closed("missing_pkg.UnknownBase") is False
    assert external_bases_statically_closed(Mock(base_classes=[]), Mock(defs=None)) is False

    from skylos.analysis.external_bases import external_class_index

    stdlib_index = external_class_index()
    assert stdlib_index.mro_is_statically_closed("collections.OrderedDict") is True
    assert stdlib_index.mro_is_statically_closed("ast.NodeVisitor") is False
    assert stdlib_index.mro_is_statically_closed("cmd.Cmd") is False
    assert (
        stdlib_index.mro_is_statically_closed("http.server.BaseHTTPRequestHandler")
        is False
    )
    assert stdlib_index.mro_is_statically_closed("html.parser.HTMLParser") is False
    assert stdlib_index.mro_is_statically_closed("traitlets.HasTraits") is False

    monkeypatch.syspath_prepend(str(site))
    project = tmp_path / "proj"
    _write(
        project,
        "app.py",
        """
        import ast
        from extlib import DynamicGetattrBase, StaticBase


        class CleanChild(StaticBase):
            def _dead_private(self):
                return 1


        class DynamicChild(DynamicGetattrBase):
            def _maybe_dispatched(self):
                return 2


        class VisitorChild(ast.NodeVisitor):
            def _maybe_visitor_hook(self):
                return 3


        ITEMS = (CleanChild(), DynamicChild(), VisitorChild())
        """,
    )

    result = _scan(project, conf=60, grep_verify=True)
    unused = _unused_full(result, "unused_functions")
    assert "app.CleanChild._dead_private" in unused
    assert "app.DynamicChild._maybe_dispatched" not in unused
    assert "app.VisitorChild._maybe_visitor_hook" not in unused


def test_colliding_class_attrs_stay_suppressed_on_open_external_base_subclasses(
    tmp_path,
):
    _write(
        tmp_path,
        "views.py",
        """
        from ext_admin import ModelView


        class BaseAdmin(ModelView):
            column_list = ["id"]


        class UserAdmin(BaseAdmin):
            column_list = ["id", "email"]


        class PlainOne:
            stale_flag = True


        class PlainTwo:
            stale_flag = False


        print(UserAdmin(), PlainOne(), PlainTwo())
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused = _unused_full(result, "unused_variables")
    assert "views.BaseAdmin.column_list" not in unused
    assert "views.UserAdmin.column_list" not in unused
    assert "views.PlainOne.stale_flag" in unused
    assert "views.PlainTwo.stale_flag" in unused


def test_cross_file_enum_subclass_protects_members_while_plain_subclass_reports_dead(
    tmp_path,
):
    _write(tmp_path, "pkg/__init__.py", "")
    _write(
        tmp_path,
        "pkg/base.py",
        """
        from enum import StrEnum


        class BaseEnum(StrEnum):
            pass


        class BasePlain:
            pass
        """,
    )
    _write(
        tmp_path,
        "pkg/config.py",
        """
        from enum import auto
        from pkg.base import BaseEnum, BasePlain


        class Environment(BaseEnum):
            dev = auto()
            prod = auto()


        class PlainChild(BasePlain):
            unused_attr = 1


        print(Environment.prod, PlainChild())
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused = _unused_full(result, "unused_variables")
    assert "pkg.config.Environment.dev" not in unused
    assert "pkg.config.PlainChild.unused_attr" in unused


def test_same_file_getattr_does_not_leak_other_module_bare_reads_to_module_var(
    tmp_path,
):
    _write(
        tmp_path,
        "a.py",
        """
        LOGGER = "unused_here"


        def inspect_obj(obj, attr):
            return getattr(obj, attr)


        print(inspect_obj(object(), "__class__"))
        """,
    )
    _write(
        tmp_path,
        "b.py",
        """
        LOGGER = "used_here"
        print(LOGGER)
        """,
    )

    result = _scan(tmp_path, conf=60, grep_verify=True)
    unused = _unused_pairs(result, "unused_variables")
    assert ("a.py", "LOGGER") in unused
    assert ("b.py", "LOGGER") not in unused


@pytest.mark.parametrize(
    ("use", "reported"), [("kind(1).q(2)", False), ("kind(1).total", True)]
)
def test_one_letter_method_call_counts_as_use(tmp_path, use, reported):
    (tmp_path / "curves.py").write_text(
        "class Base:\n"
        "    def __init__(self, total):\n"
        "        self.total = total\n"
        "class Left(Base):\n"
        "    def q(self, p):\n"
        "        return p + self.total\n"
        "class Right(Base):\n"
        "    def q(self, p):\n"
        "        return p - self.total\n"
        "def fit():\n"
        "    results = []\n"
        "    for kind in (Left, Right):\n"
        f"        results.append({use})\n"
        "    return results\n"
        "print(fit())\n",
        encoding="utf-8",
    )
    result = json.loads(analyze(str(tmp_path), grep_verify=True))
    unused = {item["name"] for item in result["unused_functions"]}
    assert ({"Left.q", "Right.q"} <= unused) is reported
    assert reported or not unused
