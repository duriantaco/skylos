"""Paired dead/live tests for Python AST scoping, control flow, and unpacking."""

from __future__ import annotations

import ast
import json
import sys
import textwrap
from pathlib import Path

import pytest

from skylos.analysis.control_flow import evaluate_static_bool
from skylos.analyzer import analyze
from skylos.rules.quality.unreachable import UnreachableCodeRule
from skylos.visitors.base import Visitor


def _write(root: Path, relative: str, code: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(code).lstrip())
    return path


def _scan(root: Path, *, enable_quality: bool = False) -> dict:
    return json.loads(
        analyze(
            str(root),
            conf=0,
            grep_verify=False,
            grep_cache=False,
            enable_quality=enable_quality,
            enable_dependency_hallucinations=False,
        )
    )


def _unused_names(result: dict, *sections: str) -> set[str]:
    if not sections:
        sections = (
            "unused_functions",
            "unused_classes",
            "unused_variables",
            "unused_parameters",
            "unused_imports",
        )
    names: set[str] = set()
    for section in sections:
        for item in result.get(section, []):
            names.add(item.get("full_name") or item.get("name", ""))
    return names


def _visit_source(source: str, mod: str = "mod") -> Visitor:
    tree = ast.parse(textwrap.dedent(source).lstrip())
    visitor = Visitor(mod, f"{mod}.py")
    visitor.visit(tree)
    visitor.finalize()
    return visitor


class TestEvaluateStaticBool:
    @pytest.mark.parametrize(
        "expr",
        [
            "False",
            "0",
            "0.0",
            "''",
            "b''",
            "None",
            "[]",
            "{}",
            "()",
            "-0",
            "not True",
            "not 1",
            "1 == 0",
            "1 != 1",
            "5 < 3",
            "1 < 0 < 5",
            "True and False",
            "0 and unknown_flag",
            "unknown_flag and 0",
            "False or 0",
            "None is not None",
            "1 is None",
        ],
    )
    def test_static_falsy_expressions(self, expr: str) -> None:
        node = ast.parse(expr, mode="eval").body
        assert evaluate_static_bool(node) is False

    @pytest.mark.parametrize(
        "expr",
        [
            "True",
            "1",
            "'x'",
            "b'x'",
            "...",
            "-1",
            "not False",
            "not 0",
            "not []",
            "not None",
            "1 == 1",
            "1 != 0",
            "1 < 2 < 3",
            "True or unknown_flag",
            "unknown_flag or 1",
            "1 and 'ok'",
            "None is None",
        ],
    )
    def test_static_truthy_expressions(self, expr: str) -> None:
        node = ast.parse(expr, mode="eval").body
        assert evaluate_static_bool(node) is True

    @pytest.mark.parametrize(
        "expr",
        [
            "TYPE_CHECKING",
            "typing.TYPE_CHECKING",
            "__debug__",
            "sys.version_info >= (3, 10)",
            "sys.platform == 'win32'",
            "os.name == 'nt'",
            "not TYPE_CHECKING",
            "True and TYPE_CHECKING",
            "False or __debug__",
            "1000 is 1000",
            "'a' is 'a'",
            "runtime_flag",
            "1 in 2",
        ],
    )
    def test_dynamic_and_guard_expressions_stay_unknown(self, expr: str) -> None:
        node = ast.parse(expr, mode="eval").body
        assert evaluate_static_bool(node) is None


class TestDeadBranchAndPostTerminatorPruning:
    @pytest.mark.parametrize(
        "guard",
        ["0", "''", "None", "[]", "{}", "()", "1 == 0", "not 1"],
    )
    def test_static_false_if_prunes_dead_body(self, tmp_path: Path, guard: str) -> None:
        source = f"""
            import json

            DEAD_VAL = 1

            def dead_helper():
                return 1

            def run(dead_param):
                if {guard}:
                    dead_helper()
                    json.dumps(DEAD_VAL + dead_param)
                return 2

            run(0)
        """
        visitor = _visit_source(source, mod="app")
        refs = {name for name, _ in visitor.refs}
        assert "app.dead_helper" not in refs
        assert "app.DEAD_VAL" not in refs
        assert "app.run.dead_param" not in refs
        assert "json" not in refs

        _write(tmp_path, "app.py", source)
        result = _scan(tmp_path)
        assert "app.DEAD_VAL" in _unused_names(result, "unused_variables")
        assert "app.run.dead_param" in _unused_names(result, "unused_parameters")
        assert "json" in _unused_names(result, "unused_imports")

    def test_static_true_if_prunes_else_and_keeps_body(self, tmp_path: Path) -> None:
        source = """
            LIVE_VAL = 1
            DEAD_VAL = 2

            def live_helper():
                return 1

            def dead_helper():
                return 2

            def run():
                if 1:
                    return live_helper() + LIVE_VAL
                else:
                    return dead_helper() + DEAD_VAL

            run()
        """
        visitor = _visit_source(source, mod="app")
        refs = {name for name, _ in visitor.refs}
        assert "app.dead_helper" not in refs
        assert "app.live_helper" in refs

        _write(tmp_path, "app.py", source)
        result = _scan(tmp_path)
        unused_vars = _unused_names(result, "unused_variables")
        assert "app.DEAD_VAL" in unused_vars
        assert "app.LIVE_VAL" not in unused_vars
        assert "app.live_helper" not in _unused_names(result, "unused_functions")

    def test_runtime_guards_keep_both_branches_live(self, tmp_path: Path) -> None:
        _write(
            tmp_path,
            "app.py",
            """
            import os
            import sys
            from typing import TYPE_CHECKING

            class TypeTarget:
                pass

            def live_debug():
                return 1

            def live_ver_new():
                return 2

            def live_ver_old():
                return 3

            def live_win():
                return 4

            def live_posix():
                return 5

            def live_nt():
                return 6

            if TYPE_CHECKING:
                _TYPE_REF = TypeTarget

            def run():
                if __debug__:
                    live_debug()
                if sys.version_info >= (3, 10):
                    live_ver_new()
                else:
                    live_ver_old()
                if sys.platform == "win32":
                    live_win()
                else:
                    live_posix()
                if os.name == "nt":
                    live_nt()

            run()
            """,
        )
        unused = _unused_names(_scan(tmp_path), "unused_functions", "unused_classes")
        for expected_live in (
            "app.TypeTarget",
            "app.live_debug",
            "app.live_ver_new",
            "app.live_ver_old",
            "app.live_win",
            "app.live_posix",
            "app.live_nt",
        ):
            assert expected_live not in unused

    def test_while_false_prunes_body_but_keeps_test_and_else(
        self, tmp_path: Path
    ) -> None:
        source = """
            DEAD_IN_WHILE = 1
            LIVE_IN_ELSE = 2

            def dead_body():
                return 1

            def live_else():
                return 2

            def live_guard():
                return True

            def run():
                while 0:
                    dead_body()
                    print(DEAD_IN_WHILE)
                else:
                    live_else()
                    print(LIVE_IN_ELSE)

                while live_guard() and 0:
                    dead_body()

            run()
        """
        visitor = _visit_source(source, mod="app")
        refs = {name for name, _ in visitor.refs}
        assert "app.dead_body" not in refs
        assert "app.live_else" in refs
        assert "app.live_guard" in refs

        _write(tmp_path, "app.py", source)
        result = _scan(tmp_path)
        unused_vars = _unused_names(result, "unused_variables")
        unused_fns = _unused_names(result, "unused_functions")
        assert "app.DEAD_IN_WHILE" in unused_vars
        assert "app.LIVE_IN_ELSE" not in unused_vars
        assert "app.live_else" not in unused_fns
        assert "app.live_guard" not in unused_fns

    def test_post_terminator_prunes_dead_callees_across_blocks(
        self, tmp_path: Path
    ) -> None:
        source = """
            AFTER_RETURN_VAR = 1
            AFTER_RAISE_VAR = 2
            AFTER_BREAK_VAR = 3
            AFTER_CONTINUE_VAR = 4
            AFTER_BRANCHES_VAR = 5
            AFTER_TRY_RAISE_VAR = 6
            AFTER_MATCH_VAR = 7

            def after_return():
                return 1

            def after_raise():
                return 2

            def after_break():
                return 3

            def after_continue():
                return 4

            def after_both_branches():
                return 5

            def after_try_raise():
                return 6

            def after_match_return():
                return 7

            def run(flag, items, ctx):
                for _item in items:
                    break
                    after_break()
                    print(AFTER_BREAK_VAR)
                for _item in items:
                    continue
                    after_continue()
                    print(AFTER_CONTINUE_VAR)
                with ctx:
                    raise RuntimeError("boom")
                    after_raise()
                    print(AFTER_RAISE_VAR)
                try:
                    raise ValueError("x")
                    after_try_raise()
                    print(AFTER_TRY_RAISE_VAR)
                except ValueError:
                    pass
                match flag:
                    case True:
                        return 0
                        after_match_return()
                        print(AFTER_MATCH_VAR)
                if flag:
                    return 1
                else:
                    raise ValueError("bad")
                after_both_branches()
                print(AFTER_BRANCHES_VAR)
                return 9
                after_return()
                print(AFTER_RETURN_VAR)

            run(True, [1], None)
        """
        visitor = _visit_source(source, mod="app")
        refs = {name for name, _ in visitor.refs}
        for dead in (
            "app.after_return",
            "app.after_raise",
            "app.after_break",
            "app.after_continue",
            "app.after_both_branches",
            "app.after_try_raise",
            "app.after_match_return",
        ):
            assert dead not in refs

        _write(tmp_path, "app.py", source)
        unused_vars = _unused_names(_scan(tmp_path), "unused_variables")
        for dead_var in (
            "app.AFTER_RETURN_VAR",
            "app.AFTER_RAISE_VAR",
            "app.AFTER_BREAK_VAR",
            "app.AFTER_CONTINUE_VAR",
            "app.AFTER_BRANCHES_VAR",
            "app.AFTER_TRY_RAISE_VAR",
            "app.AFTER_MATCH_VAR",
        ):
            assert dead_var in unused_vars

    def test_non_terminating_branches_and_try_keep_following_live(
        self, tmp_path: Path
    ) -> None:
        _write(
            tmp_path,
            "app.py",
            """
            def live_after_cond():
                return 1

            def live_after_partial_else():
                return 2

            def live_after_try():
                return 3

            def live_handler():
                return 4

            def live_try_else():
                return 5

            def live_finally():
                return 6

            def may_fail():
                return 7

            def run(flag):
                if flag:
                    return 0
                live_after_cond()

                if flag:
                    return 1
                else:
                    _ = 2
                live_after_partial_else()

                try:
                    return 3
                except ValueError:
                    live_handler()
                finally:
                    live_finally()
                live_after_try()

                try:
                    may_fail()
                except ValueError:
                    pass
                else:
                    live_try_else()

            run(False)
            """,
        )
        unused = _unused_names(_scan(tmp_path), "unused_functions")
        for live in (
            "app.live_after_cond",
            "app.live_after_partial_else",
            "app.live_after_try",
            "app.live_handler",
            "app.live_try_else",
            "app.live_finally",
            "app.may_fail",
        ):
            assert live not in unused


class TestUnreachableCodeRuleBlocks:
    def _uc_findings(self, tmp_path: Path, code: str) -> list[dict]:
        _write(tmp_path, "sample.py", code)
        result = _scan(tmp_path, enable_quality=True)
        return [
            item
            for item in result.get("quality", [])
            if item.get("rule_id") == "SKY-UC001"
        ]

    def test_detects_static_bool_dead_branches_and_extended_blocks(
        self, tmp_path: Path
    ) -> None:
        findings = self._uc_findings(
            tmp_path,
            """
            def demo(flag, items, value):
                if 0:
                    _a = 1
                if 1:
                    _b = 2
                else:
                    _c = 3
                if flag:
                    pass
                else:
                    return 1
                    _d = 4
                for _item in items:
                    pass
                else:
                    return 2
                    _e = 5
                while flag:
                    pass
                else:
                    return 3
                    _f = 6
                try:
                    _g = 7
                except ValueError:
                    return 4
                    _h = 8
                else:
                    return 5
                    _i = 9
                finally:
                    return 6
                    _j = 10
                match value:
                    case 1:
                        return 7
                        _k = 11
            """,
        )
        lines = {item["line"] for item in findings}
        assert {3, 7, 12, 17, 22, 27, 30, 33, 37}.issubset(lines)

    def test_direct_rule_handles_except_handler_and_match_case(self) -> None:
        code = textwrap.dedent(
            """
            def demo(value):
                try:
                    pass
                except ValueError:
                    return 1
                    dead_except = 2
                match value:
                    case 1:
                        return 2
                        dead_case = 3
            """
        ).lstrip()
        tree = ast.parse(code)
        rule = UnreachableCodeRule()
        ctx = {"filename": "direct.py"}
        found_lines = set()
        for node in ast.walk(tree):
            for finding in rule.visit_node(node, ctx) or ():
                found_lines.add(finding["line"])
        assert found_lines == {6, 10}

    def test_runtime_guards_and_clean_blocks_emit_no_unreachable(
        self, tmp_path: Path
    ) -> None:
        findings = self._uc_findings(
            tmp_path,
            """
            import os
            import sys
            from typing import TYPE_CHECKING

            if TYPE_CHECKING:
                _X = 1

            def clean(flag, items, value):
                if __debug__:
                    _a = 1
                if sys.version_info >= (3, 10):
                    _b = 2
                if sys.platform == "win32":
                    _c = 3
                if os.name == "nt":
                    _d = 4
                if flag:
                    return 1
                else:
                    _e = 5
                for _item in items:
                    pass
                else:
                    _f = 6
                try:
                    _g = 7
                except ValueError:
                    _h = 8
                else:
                    _i = 9
                finally:
                    _j = 10
                match value:
                    case 1:
                        return 1
                    case _:
                        return 2
            """,
        )
        assert findings == []


class TestLambdaParameterScope:
    def test_lambda_params_shadow_outer_defs_and_do_not_report_unused_params(
        self, tmp_path: Path
    ) -> None:
        _write(
            tmp_path,
            "pkg.py",
            """
            def dead_attr_fn():
                return 1
            """,
        )
        _write(
            tmp_path,
            "app.py",
            """
            import pkg

            def dead_fn():
                return 1

            def dead_vararg():
                return 2

            def dead_kwarg():
                return 3

            def dead_posonly():
                return 4

            def dead_kwonly():
                return 5

            def outer(dead_param):
                fn = lambda dead_param: dead_param
                return fn

            F1 = lambda dead_fn: dead_fn()
            F2 = lambda *dead_vararg, **dead_kwarg: (dead_vararg, dead_kwarg)
            F3 = lambda dead_posonly, /, *, dead_kwonly: (dead_posonly, dead_kwonly)
            F4 = lambda pkg: pkg
            F5 = lambda dead_fn: (lambda y: dead_fn + y)
            F6 = lambda unused_callback_arg: 0
            print(outer, F1, F2, F3, F4, F5, F6)
            """,
        )
        result = _scan(tmp_path)
        unused_fns = _unused_names(result, "unused_functions")
        unused_params = _unused_names(result, "unused_parameters")
        unused_imports = _unused_names(result, "unused_imports")

        for dead in (
            "app.dead_fn",
            "app.dead_vararg",
            "app.dead_kwarg",
            "app.dead_posonly",
            "app.dead_kwonly",
            "pkg.dead_attr_fn",
        ):
            assert dead in unused_fns
        assert "pkg" in unused_imports
        assert "app.outer.dead_param" in unused_params
        assert not any("unused_callback_arg" in name for name in unused_params)

        visitor = _visit_source("import pkg\nF = lambda pkg: pkg.dead_attr_fn\n")
        assert not any(ref == "pkg.dead_attr_fn" for ref, _ in visitor.refs)
        assert ("dead_attr_fn", "unknown", "") in visitor._attr_receivers

    def test_lambda_defaults_and_captures_credit_enclosing_scope(
        self, tmp_path: Path
    ) -> None:
        _write(
            tmp_path,
            "app.py",
            """
            def live_default():
                return 1

            def live_kw_default():
                return 2

            def outer(bound_default, captured):
                fn1 = lambda bound_default=bound_default: bound_default
                fn2 = lambda y: captured + y
                return fn1, fn2

            F1 = lambda x=live_default: x()
            F2 = lambda *, y=live_kw_default: y()
            print(outer(1, 2), F1, F2)
            """,
        )
        result = _scan(tmp_path)
        unused = _unused_names(result, "unused_functions", "unused_parameters")
        assert "app.live_default" not in unused
        assert "app.live_kw_default" not in unused
        assert "app.outer.bound_default" not in unused
        assert "app.outer.captured" not in unused


class TestStarredUnpackingTargets:
    def test_starred_targets_detect_unused_and_shadow_outer_names(
        self, tmp_path: Path
    ) -> None:
        _write(
            tmp_path,
            "app.py",
            """
            def rest():
                return 1

            def _discarded():
                return 2

            def comp_rest():
                return 3

            def run(items, rows):
                first, *unused_rest = items
                head, *rest = items
                lead, *_discarded = items
                vals = [comp_rest for _k, *comp_rest in rows]
                return first, head, rest, lead, _discarded, vals

            run([1, 2, 3], [(1, 2, 3)])
            """,
        )
        result = _scan(tmp_path)
        assert "app.run.unused_rest" in _unused_names(result, "unused_variables")
        unused_fns = _unused_names(result, "unused_functions")
        assert "app.rest" in unused_fns
        assert "app._discarded" in unused_fns
        assert "app.comp_rest" in unused_fns

    def test_starred_live_reads_discards_and_attribute_subscript_targets(
        self, tmp_path: Path
    ) -> None:
        _write(
            tmp_path,
            "app.py",
            """
            class Holder:
                def __init__(self, items):
                    self.rest = []
                    first, *self.rest = items
                    self.first = first

                def read(self):
                    return self.first, self.rest

            def run(items, rows, buf, loop_buf):
                first, *live_rest = items
                keep, *_ = items
                keep2, *_ignored = items
                a, *buf[0] = items
                for b, *loop_buf[0] in rows:
                    _ = b
                return first, live_rest, keep, keep2, a

            print(Holder([1, 2]).read(), run([1, 2], [(1, 2)], [[]], [[]]))
            """,
        )
        result = _scan(tmp_path)
        unused = _unused_names(result, "unused_variables", "unused_parameters")
        assert "app.run.live_rest" not in unused
        assert "app.run._" not in unused
        assert "app.run._ignored" not in unused
        assert "app.run.buf" not in unused
        assert "app.run.loop_buf" not in unused


class TestWalrusNamedExpr:
    def test_unread_walrus_targets_are_reported_unused(self, tmp_path: Path) -> None:
        _write(
            tmp_path,
            "app.py",
            """
            def compute(x):
                return x + 1

            def run(xs):
                if (unused_if := compute(1)):
                    pass
                out = [x for x in xs if (unused_comp := compute(x))]
                return out

            if (UNUSED_TOP := compute(2)):
                pass

            run([1, 2])
            """,
        )
        unused_vars = _unused_names(_scan(tmp_path), "unused_variables")
        assert "app.run.unused_if" in unused_vars
        assert "app.run.unused_comp" in unused_vars
        assert "app.UNUSED_TOP" in unused_vars

    def test_walrus_live_twins_and_discards_stay_clean(self, tmp_path: Path) -> None:
        _write(
            tmp_path,
            "app.py",
            """
            import re

            def _shadowed_discard():
                return 0

            def compute(x):
                return x + 1

            def run(xs, items, pat, text, reader):
                a = [y for x in xs if (y := compute(x))]
                b = [last := x for x in items]
                c = None
                if (m := pat.match(text)) and m.group(1):
                    c = m.group(1)
                chunks = []
                while (buf := reader.read()):
                    chunks.append(buf)
                pairs = [(z := compute(x), z + 1) for x in xs]
                if (_ := compute(9)):
                    pass
                if (_shadowed_discard := compute(10)):
                    _ = _shadowed_discard
                return a, b, last, c, chunks, pairs

            run([1], [2], re.compile("(a)"), "a", object())
            """,
        )
        result = _scan(tmp_path)
        unused_vars = _unused_names(result, "unused_variables")
        for live in (
            "app.run.y",
            "app.run.last",
            "app.run.m",
            "app.run.buf",
            "app.run.z",
            "app.run._",
            "app.run._shadowed_discard",
        ):
            assert live not in unused_vars
        assert "app._shadowed_discard" in _unused_names(result, "unused_functions")


class TestReturnAnnotationScope:
    def test_return_annotation_resolves_outer_type_not_own_param(
        self, tmp_path: Path
    ) -> None:
        _write(
            tmp_path,
            "app.py",
            """
            class Result:
                pass

            class ForwardResult:
                pass

            def make(Result) -> Result:
                return 1

            def make_fwd(ForwardResult) -> "ForwardResult":
                return 2

            def make_used(Result) -> Result:
                return Result

            print(make(1), make_fwd(2), make_used(Result()))
            """,
        )
        result = _scan(tmp_path)
        unused_classes = _unused_names(result, "unused_classes")
        unused_params = _unused_names(result, "unused_parameters")

        assert "app.Result" not in unused_classes
        assert "app.ForwardResult" not in unused_classes
        assert "app.make.Result" in unused_params
        assert "app.make_fwd.ForwardResult" in unused_params
        assert "app.make_used.Result" not in unused_params

    @pytest.mark.skipif(sys.version_info < (3, 12), reason="PEP 695 requires Python 3.12+")
    def test_pep695_type_param_stays_active_in_return_annotation(
        self, tmp_path: Path
    ) -> None:
        _write(
            tmp_path,
            "app.py",
            """
            class T:
                pass

            def identity[T](x: T) -> T:
                return x

            print(identity(1))
            """,
        )
        result = _scan(tmp_path)
        assert "app.T" in _unused_names(result, "unused_classes")
        assert "app.identity.x" not in _unused_names(result, "unused_parameters")


class TestDictDispatchAndChainedAttributes:
    def test_local_in_dict_does_not_rescue_dead_module_fn_and_no_double_count(
        self, tmp_path: Path
    ) -> None:
        _write(
            tmp_path,
            "app.py",
            """
            def status():
                return "dead"

            def dead_fn():
                return 1

            def dead_caller():
                table = {"a": dead_fn}
                return table

            def endpoint(status):
                payload = {"status": status}
                return payload

            print(endpoint("ok"))
            """,
        )
        result = _scan(tmp_path)
        unused_fns = _unused_names(result, "unused_functions")
        assert "app.status" in unused_fns
        assert "app.dead_caller" in unused_fns
        assert "app.dead_fn" in unused_fns

        visitor = _visit_source(
            """
            def dead_fn():
                return 1

            def dead_caller():
                return {"a": dead_fn}
            """
        )
        dead_def = next(d for d in visitor.defs if d.name == "mod.dead_fn")
        assert dead_def.called_by_counts == {"mod.dead_caller": 1}

    def test_live_dict_dispatch_and_chained_module_attrs_stay_live(
        self, tmp_path: Path
    ) -> None:
        _write(tmp_path, "pkg/__init__.py", "")
        _write(
            tmp_path,
            "pkg/sub.py",
            """
            def func():
                return 1

            def unused_sub_func():
                return 2
            """,
        )
        _write(
            tmp_path,
            "app.py",
            """
            import pkg.sub

            def local_handler():
                return 3

            TABLE = {"a": local_handler, "b": pkg.sub.func}
            print(TABLE)
            """,
        )
        unused_fns = _unused_names(_scan(tmp_path), "unused_functions")
        assert "app.local_handler" not in unused_fns
        assert "pkg.sub.func" not in unused_fns
        assert "pkg.sub.unused_sub_func" in unused_fns


class TestImportFromExternalModules:
    def test_from_import_external_attr_does_not_rescue_unrelated_dead_fn(
        self, tmp_path: Path
    ) -> None:
        _write(
            tmp_path,
            "unrelated.py",
            """
            def cwd():
                return "/tmp"
            """,
        )
        _write(
            tmp_path,
            "app.py",
            """
            from pathlib import Path

            def run():
                return Path.cwd()

            run()
            """,
        )
        unused_fns = _unused_names(_scan(tmp_path), "unused_functions")
        assert "unrelated.cwd" in unused_fns

    def test_from_import_project_module_and_django_settings_stay_live(
        self, tmp_path: Path
    ) -> None:
        _write(tmp_path, "pkg/__init__.py", "")
        _write(
            tmp_path,
            "pkg/helpers.py",
            """
            class Helper:
                @staticmethod
                def run():
                    return 1
            """,
        )
        _write(
            tmp_path,
            "settings.py",
            """
            CUSTOM_SETTING = "enabled"
            """,
        )
        _write(
            tmp_path,
            "app.py",
            """
            from django.conf import settings
            from pkg.helpers import Helper

            def main():
                return Helper.run(), settings.CUSTOM_SETTING

            main()
            """,
        )
        result = _scan(tmp_path)
        unused = _unused_names(result, "unused_functions", "unused_classes", "unused_variables")
        assert "pkg.helpers.Helper" not in unused
        assert "pkg.helpers.Helper.run" not in unused
        assert "settings.CUSTOM_SETTING" not in unused


class TestCalledByCounts:
    def test_records_exact_per_caller_counts_alongside_called_by(self) -> None:
        visitor = _visit_source(
            """
            def helper():
                return 1

            def uncalled():
                return 2

            def caller_a():
                helper()
                helper()
                return helper()

            def caller_b():
                return helper()
            """
        )
        by_name = {d.name: d for d in visitor.defs}
        helper_def = by_name["mod.helper"]
        uncalled_def = by_name["mod.uncalled"]

        assert helper_def.called_by == {"mod.caller_a", "mod.caller_b"}
        assert helper_def.called_by_counts == {"mod.caller_a": 3, "mod.caller_b": 1}
        assert uncalled_def.called_by == set()
        assert uncalled_def.called_by_counts == {}


class TestPrivateAttributeUnpacking:
    def _private_attr_findings(self, tmp_path: Path, code: str) -> set[str]:
        _write(tmp_path, "model.py", code)
        result = _scan(tmp_path)
        return {
            row["name"]
            for row in result.get("unused_variables", [])
            if row.get("rule_id") == "SKY-U003"
            and "Private instance attribute" in row.get("message", "")
        }

    def test_tuple_list_starred_and_nested_self_unpacking(
        self, tmp_path: Path
    ) -> None:
        found = self._private_attr_findings(
            tmp_path,
            """
            class Record:
                def __init__(self, pair, seq, nested):
                    self._a, self._b = pair
                    [self._c, self._d] = pair
                    self._head, *self._tail = seq
                    (self._n1, (self._n2, *self._n3)) = nested

                def read(self):
                    return self._a, self._c, self._head, self._n1, self._n3
            """,
        )
        assert found == {"Record._b", "Record._d", "Record._tail", "Record._n2"}


def test_try_finally_return_in_method_preserves_module_fallback_imports(
    tmp_path: Path,
) -> None:
    _write(
        tmp_path,
        "pkg/__init__.py",
        "",
    )
    _write(
        tmp_path,
        "pkg/defs.py",
        """
        USED_FLAG = 1
        UNUSED_FLAG = 2
        """,
    )
    _write(
        tmp_path,
        "pkg/worker.py",
        """
        try:
            from pkg.defs import USED_FLAG, UNUSED_FLAG
        except ImportError:
            from defs import USED_FLAG, UNUSED_FLAG

        class Runner:
            def stop_early(self):
                try:
                    return 1
                finally:
                    pass

            def read(self):
                return USED_FLAG

        print(Runner().stop_early(), Runner().read())
        """,
    )
    result = _scan(tmp_path)
    unused_imports = {
        item.get("simple_name") or item["name"]
        for item in result.get("unused_imports", [])
    }
    assert "USED_FLAG" not in unused_imports
    assert "UNUSED_FLAG" in unused_imports
