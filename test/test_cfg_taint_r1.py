"""Unit & soundness tests for Prototype R1: Unified Basic-Block CFG + CHK
Dominators + Path-Sensitive Product-Lattice Dataflow Engine.
"""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path

import pytest

from skylos.analysis.cfg import build_function_cfg
from skylos.rules.danger.cfg_taint import (
    TAINT_SQL,
    cfg_taint_enabled,
    evict_cfg_taint_engine,
    get_module_cfg_taint_engine,
)
from skylos.rules.danger.danger import scan_ctx


def _scan_py(tmp_path: Path, code: str, filename: str = "app.py") -> list[dict]:
    p = tmp_path / filename
    p.write_text(textwrap.dedent(code).lstrip(), encoding="utf-8")
    return scan_ctx(tmp_path, [p])


def _rule_ids(findings: list[dict]) -> set[str]:
    return {f.get("rule_id", "") for f in findings}


class TestCFGAndDominators:
    def test_file_eviction_releases_the_engines_graphs(self):
        tree = ast.parse("def choose():\n    return 1\n")
        function = tree.body[0]
        engine = get_module_cfg_taint_engine(tree)
        engine.analyze_function(function)

        evict_cfg_taint_engine(tree)

        assert not engine._function_cfgs
        assert not engine._func_results
        assert get_module_cfg_taint_engine(tree) is not engine

    def test_statement_queries_retain_one_isolated_replay_cursor(self, monkeypatch):
        source = "def inventory():\n" + "".join(
            f"    item_{index} = {index}\n" for index in range(512)
        )
        tree = ast.parse(source + "    return item_511\n")
        function = tree.body[0]
        first, *_, last = function.body
        engine = get_module_cfg_taint_engine(tree)
        result = engine.analyze_function(function)
        apply_stmt = engine._apply_stmt
        replayed = []

        def tracking_apply(stmt, env):
            replayed.append(stmt)
            apply_stmt(stmt, env)
            if stmt is first:
                # A nested query must see the state before this write.
                assert result.env_before_node(first) == {}

        monkeypatch.setattr(engine, "_apply_stmt", tracking_apply)
        for index in (0, 64, 128, 256, 512):
            assert len(result.env_before_node(function.body[index])) == index
        assert replayed == function.body[:-1]
        assert result._stmt_cursor is not None
        assert len(result._stmt_cursor[2]) == 512

        snapshot = result.env_before_node(last)
        assert snapshot["item_511"].val == 511
        snapshot.clear()
        assert result.env_before_node(last)["item_511"].val == 511

        earlier = result.env_before_node(function.body[3])
        assert set(earlier) == {"item_0", "item_1", "item_2"}
        assert result.env_before_node(last)["item_511"].val == 511
        assert set(earlier) == {"item_0", "item_1", "item_2"}

    def test_statement_queries_preserve_header_and_branch_states(self):
        tree = ast.parse(
            "def inventory(rows):\n"
            '    label = "outside"\n'
            "    with rows as label:\n"
            '        item = "inside"\n'
            "        if label:\n"
            "            return item\n"
            "    return label\n"
        )
        function = tree.body[0]
        with_stmt = function.body[1]
        assignment, branch = with_stmt.body
        result = get_module_cfg_taint_engine(tree).analyze_function(function)

        assert result.env_before_node(branch.test)["item"].val == "inside"
        assert result.env_before_node(with_stmt)["label"].val == "outside"
        before_assignment = result.env_before_node(assignment)
        assert before_assignment["label"].is_tainted_for(TAINT_SQL)
        assert "item" not in before_assignment
        assert result.env_before_node(branch.test)["item"].val == "inside"

    @pytest.mark.parametrize(
        ("imports", "parameter", "condition"),
        [
            ("", "TYPE_CHECKING", "TYPE_CHECKING"),
            ("", "flags", "flags.TYPE_CHECKING"),
            ("from typing import TYPE_CHECKING\n", "TYPE_CHECKING", "TYPE_CHECKING"),
            ("import typing\n", "typing", "typing.TYPE_CHECKING"),
            ("from typing import TYPE_CHECKING\n", "", "TYPE_CHECKING"),
            ("import typing as t\n", "", "t.TYPE_CHECKING"),
        ],
    )
    def test_flag_spelling_does_not_prove_a_branch_unreachable(
        self, imports, parameter, condition
    ):
        tree = ast.parse(
            imports
            + f"def choose({parameter}):\n"
            + f"    if {condition}:\n"
            + "        return 'green'\n"
            + "    return 'blue'\n"
        )
        function = tree.body[-1]
        result = get_module_cfg_taint_engine(tree).analyze_function(function)
        returns = (function.body[0].body[0], function.body[1])
        assert all(not result.is_node_unreachable(node) for node in returns)

    @pytest.mark.parametrize("flag", [True, False])
    def test_reassigned_type_checking_uses_proven_runtime_value(self, flag):
        tree = ast.parse(
            "from typing import TYPE_CHECKING\n"
            "def choose():\n"
            f"    TYPE_CHECKING = {flag!r}\n"
            "    if TYPE_CHECKING:\n"
            "        return 'green'\n"
            "    return 'blue'\n"
        )
        function = tree.body[-1]
        result = get_module_cfg_taint_engine(tree).analyze_function(function)
        assert result.is_node_unreachable(function.body[1].body[0]) is (not flag)
        assert result.is_node_unreachable(function.body[2]) is flag

    @pytest.mark.parametrize(
        "source",
        [
            "flag = False\ndef choose():\n    from settings import flag\n    if flag: return 1",
            "flag = False\ndef outer(flag):\n    def choose():\n        if flag: return 1",
            "flag = False\nif setting:\n    flag = True\ndef choose():\n    if flag: return 1",
            "def choose():\n    flag = False\n    from settings import flag\n    if flag: return 1",
        ],
    )
    def test_shadowed_or_rebound_scalar_cannot_prove_a_branch_dead(self, source):
        tree = ast.parse(source)
        function = next(
            node for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == "choose"
        )
        branch = function.body[-1]
        result = get_module_cfg_taint_engine(tree).analyze_function(function)
        assert not result.is_node_unreachable(branch.body[0])

    @pytest.mark.parametrize("initializer", ["{'green'}", "{'green': 1}"])
    def test_closed_over_collection_cannot_prove_a_branch_dead(self, initializer):
        tree = ast.parse(
            f"labels = {initializer}\n"
            "def outer(labels):\n"
            "    def choose():\n"
            "        if 'blue' in labels: return 1\n"
            "        return 0\n"
        )
        function = tree.body[1].body[0]
        result = get_module_cfg_taint_engine(tree).analyze_function(function)
        assert not result.is_node_unreachable(function.body[0].body[0])

    def test_exhausted_budget_cannot_refute_a_finding(self, monkeypatch):
        tree = ast.parse(
            "def choose(flag):\n"
            "    if flag:\n"
            "        return 'green'\n"
            "    return 'blue'\n"
        )
        monkeypatch.setattr("skylos.rules.danger.cfg_taint._MAX_STEPS", 1)
        result = get_module_cfg_taint_engine(tree).analyze_function(tree.body[0])
        assert result.aborted_budget
        returns = [node for node in ast.walk(tree) if isinstance(node, ast.Return)]
        for node in returns:
            assert not result.is_node_unreachable(node)
            assert result.expr_is_tainted_for(node.value, node, TAINT_SQL) is None
            assert not result.expr_is_proven_safe_for(node.value, node, TAINT_SQL)

    def test_incomplete_helper_summary_cannot_prove_a_caller_safe(self, monkeypatch):
        tree = ast.parse(
            "def choose(flag):\n"
            "    if flag:\n"
            "        return 'green'\n"
            "    if flag is None:\n"
            "        return 'yellow'\n"
            "    return 'blue'\n"
            "def label(flag):\n"
            "    return choose(flag)\n"
            "def assigned_label(flag):\n"
            "    value = choose(flag)\n"
            "    return value\n"
        )
        monkeypatch.setattr("skylos.rules.danger.cfg_taint._MAX_STEPS", 2)
        engine = get_module_cfg_taint_engine(tree)
        assert engine.analyze_function(tree.body[0]).aborted_budget
        for fn in tree.body[1:]:
            result = engine.analyze_function(fn)
            node = fn.body[-1]
            assert result.expr_is_tainted_for(node.value, node, TAINT_SQL) is None
            assert not result.expr_is_proven_safe_for(node.value, node, TAINT_SQL)

    def test_summary_depth_limit_leaves_shorter_queries_available(self):
        tree = ast.parse(
            "".join(f"def f{i}(): return f{i + 1}()\n" for i in range(10))
            + "def f10(): return 'blue'\n"
        )
        engine = get_module_cfg_taint_engine(tree)
        first = tree.body[0]
        first_return = first.body[0]
        assert engine.analyze_function(first).expr_fact_at(
            first_return.value, first_return
        ) is None

        near_end = tree.body[-3]
        near_return = near_end.body[0]
        assert engine.analyze_function(near_end).expr_fact_at(
            near_return.value, near_return
        ).val == "blue"

    def test_cfg_builds_dominators_and_rpo_for_branch_and_loop(self):
        src = textwrap.dedent(
            """
            def work(cond, items):
                x = 1
                if cond:
                    x = 2
                else:
                    x = 3
                for i in items:
                    x += i
                return x
            """
        )
        tree = ast.parse(src)
        fn = tree.body[0]
        cfg = build_function_cfg(fn)
        assert cfg.entry_id in cfg.rpo
        assert cfg.idom[cfg.entry_id] == cfg.entry_id
        # Entry dominates every reachable block
        for bid in cfg.rpo:
            assert cfg.dominates(cfg.entry_id, bid)

    def test_cfg_prunes_statically_false_branch(self):
        src = textwrap.dedent(
            """
            DEBUG = False
            def handler(request):
                user_id = request.args.get("id")
                if False:
                    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
                if DEBUG:
                    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
                return "ok"
            """
        )
        tree = ast.parse(src)
        engine = get_module_cfg_taint_engine(tree)
        fn_res = engine.analyze_function(tree.body[1])
        # Both dead-branch execute() calls must be marked unreachable
        exec_calls = [
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "execute"
        ]
        assert len(exec_calls) == 2
        for call in exec_calls:
            assert fn_res.is_node_unreachable(call)


class TestPathSensitiveLatticeSoundness:
    def test_dead_branch_security_findings_are_suppressed(self, tmp_path):
        findings = _scan_py(
            tmp_path,
            """
            import sqlite3
            DEBUG = False

            def view(request):
                uid = request.args.get("id")
                conn = sqlite3.connect(":memory:")
                cur = conn.cursor()
                if False:
                    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
                if DEBUG:
                    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
                return "safe"
            """,
        )
        assert "SKY-D211" not in _rule_ids(findings)

    def test_post_return_unreachable_sink_suppressed(self, tmp_path):
        findings = _scan_py(
            tmp_path,
            """
            import subprocess

            def view(request):
                cmd = request.args.get("cmd")
                return "done"
                subprocess.run(cmd, shell=True)
            """,
        )
        assert "SKY-D212" not in _rule_ids(findings)

    def test_branch_join_preserves_taint_when_one_branch_is_tainted(self, tmp_path):
        """Classic FN in flat linear AST scanners: if c: x = tainted else: x = 'ok'."""
        findings = _scan_py(
            tmp_path,
            """
            import sqlite3

            def search(request, flag):
                if flag:
                    term = request.args.get("q")
                else:
                    term = "default"
                conn = sqlite3.connect(":memory:")
                cur = conn.cursor()
                cur.execute(f"SELECT * FROM items WHERE name = '{term}'")
            """,
        )
        assert "SKY-D211" in _rule_ids(findings)

    def test_loop_carried_taint_reaches_sink_on_second_iteration(self, tmp_path):
        findings = _scan_py(
            tmp_path,
            """
            import subprocess

            def run_steps(request, steps):
                cmd = "echo safe"
                for step in steps:
                    subprocess.run(cmd, shell=True)
                    cmd = request.args.get("cmd")
            """,
        )
        assert "SKY-D212" in _rule_ids(findings)

    def test_allowlist_and_early_exit_guards_sanitize_sql_and_cmd(self, tmp_path):
        findings = _scan_py(
            tmp_path,
            """
            import sqlite3
            import subprocess

            ALLOWED_TABLES = {"users", "orders"}
            ALLOWED_CMDS = ("status", "version")

            def safe_query(request):
                table = request.args.get("table")
                if table not in ALLOWED_TABLES:
                    raise ValueError("bad table")
                conn = sqlite3.connect(":memory:")
                conn.cursor().execute(f"SELECT * FROM {table}")

            def safe_cmd(request):
                action = request.args.get("action")
                if action in ALLOWED_CMDS:
                    subprocess.run(f"tool {action}", shell=True)
            """,
        )
        assert "SKY-D211" not in _rule_ids(findings)
        assert "SKY-D212" not in _rule_ids(findings)

    def test_scalar_coercions_and_isinstance_guards_prove_sql_safe_in_cfg(self):
        src = textwrap.dedent(
            """
            from uuid import UUID

            def safe_scalars(request):
                uid = int(request.args.get("id"))
                token = UUID(request.args.get("token"))
                raw = request.args.get("count")
                q1 = f"SELECT * FROM users WHERE id = {uid} AND token = '{token}'"
                if isinstance(raw, (int, float)):
                    q2 = f"SELECT * FROM items LIMIT {raw}"
                return q1
            """
        )
        tree = ast.parse(src)
        engine = get_module_cfg_taint_engine(tree, "app.py")
        fn = tree.body[1]
        fn_res = engine.analyze_function(fn)
        assigns = [n for n in ast.walk(fn) if isinstance(n, ast.Assign)]
        q1_stmt = [a for a in assigns if getattr(a.targets[0], "id", "") == "q1"][0]
        q2_stmt = [a for a in assigns if getattr(a.targets[0], "id", "") == "q2"][0]
        assert not fn_res.expr_is_tainted_for(q1_stmt.value, q1_stmt, TAINT_SQL)
        assert not fn_res.expr_is_tainted_for(q2_stmt.value, q2_stmt, TAINT_SQL)

    def test_bypassable_blacklists_remain_flagged(self, tmp_path):
        """CRITICAL soundness test: naive blacklist checks MUST NOT suppress findings!"""
        findings = _scan_py(
            tmp_path,
            """
            import subprocess

            def bad_blacklist_cmd(request):
                arg = request.args.get("arg")
                if ";" not in arg and "|" not in arg:
                    subprocess.run(f"echo {arg}", shell=True)

            def bad_blacklist_path(request):
                name = request.args.get("file")
                if ".." not in name:
                    return open("/var/data/" + name).read()
            """,
        )
        ids = _rule_ids(findings)
        assert "SKY-D212" in ids
        assert "SKY-D215" in ids

    @pytest.mark.parametrize("limited_budget", [False, True], ids=["normal", "exhausted"])
    def test_reassignment_after_guard_invalidates_sanitization(
        self, tmp_path, monkeypatch, limited_budget
    ):
        if limited_budget:
            monkeypatch.setattr("skylos.rules.danger.cfg_taint._MAX_STEPS", 1)
        findings = _scan_py(
            tmp_path,
            """
            import sqlite3

            ALLOWED = {"a", "b"}

            def bad_reassign(request):
                val = request.args.get("x")
                if val not in ALLOWED:
                    raise ValueError("invalid")
                val = request.args.get("y")
                conn = sqlite3.connect(":memory:")
                conn.cursor().execute(f"SELECT * FROM t WHERE c = '{val}'")
            """,
        )
        assert "SKY-D211" in _rule_ids(findings)

    def test_swallowing_except_block_invalidates_try_guard(self, tmp_path):
        findings = _scan_py(
            tmp_path,
            """
            import sqlite3

            def bad_try_except(request):
                uid = request.args.get("id")
                try:
                    uid = int(uid)
                except ValueError:
                    pass
                conn = sqlite3.connect(":memory:")
                conn.cursor().execute(f"SELECT * FROM users WHERE id = {uid}")
            """,
        )
        assert "SKY-D211" in _rule_ids(findings)

    def test_with_statement_exception_swallowing_cfg_edge_preserves_taint(self):
        src = textwrap.dedent(
            """
            import contextlib

            def bad_suppress(request):
                uid = request.args.get("id")
                with contextlib.suppress(ValueError):
                    uid = int(uid)
                return uid
            """
        )
        tree = ast.parse(src)
        engine = get_module_cfg_taint_engine(tree)
        fn_res = engine.analyze_function(tree.body[1])
        ret = [n for n in ast.walk(tree) if isinstance(n, ast.Return)][0]
        assert fn_res.expr_is_tainted_for(ret.value, ret, TAINT_SQL)

    def test_intra_file_custom_sanitizer_and_taint_source_summary(self):
        src = textwrap.dedent(
            """
            ALLOWED_COLS = {"id", "email"}

            def get_user_param(request):
                return request.args.get("col")

            def validate_col(val):
                if val not in ALLOWED_COLS:
                    raise ValueError("bad")
                return val

            def bad_caller(request):
                col = get_user_param(request)
                return col

            def good_caller(request):
                col = validate_col(get_user_param(request))
                return col
            """
        )
        tree = ast.parse(src)
        engine = get_module_cfg_taint_engine(tree)
        bad_fn = tree.body[3]
        good_fn = tree.body[4]
        bad_res = engine.analyze_function(bad_fn)
        good_res = engine.analyze_function(good_fn)
        bad_ret = [n for n in ast.walk(bad_fn) if isinstance(n, ast.Return)][0]
        good_ret = [n for n in ast.walk(good_fn) if isinstance(n, ast.Return)][0]
        assert bad_res.expr_is_tainted_for(bad_ret.value, bad_ret, TAINT_SQL)
        assert not good_res.expr_is_tainted_for(good_ret.value, good_ret, TAINT_SQL)

    def test_raw_html_response_xss_detected_and_escaped_is_clean(self, tmp_path):
        findings = _scan_py(
            tmp_path,
            """
            import html
            from django.http import HttpResponse

            def vuln_view(request):
                name = request.GET.get("name")
                return HttpResponse(f"<h1>Hello {name}</h1>")

            def safe_view(request):
                name = html.escape(request.GET.get("name", ""))
                return HttpResponse(f"<h1>Hello {name}</h1>")

            def safe_json_view(request):
                name = request.GET.get("name")
                return HttpResponse(name, content_type="application/json")
            """,
        )
        xss = [f for f in findings if f.get("rule_id") == "SKY-D228"]
        assert len(xss) == 1
        assert xss[0]["line"] == 6

    def test_cfg_taint_enabled_by_default(self):
        assert cfg_taint_enabled() is True

    def test_local_allowlist_and_dict_map_safe_but_mutated_stays_flagged(self, tmp_path):
        findings = _scan_py(
            tmp_path,
            """
            def safe_local_set(request, cursor):
                col = request.args.get("col")
                allowed = {"id", "name", "email"}
                if col not in allowed:
                    raise ValueError("bad")
                cursor.execute(f"SELECT {col} FROM users")

            def safe_local_dict(request, cursor):
                key = request.args.get("sort")
                sort_map = {"date": "created_at", "name": "username"}
                col = sort_map.get(key, "id")
                cursor.execute(f"SELECT * FROM users ORDER BY {col}")

            def unsafe_mutated_set(request, cursor):
                col = request.args.get("col")
                allowed = {"id", "name"}
                allowed.add(request.args.get("extra"))
                if col not in allowed:
                    raise ValueError("bad")
                cursor.execute(f"SELECT {col} FROM users")
            """,
        )
        sql = [f for f in findings if f.get("rule_id") == "SKY-D211"]
        assert len(sql) == 1
        assert sql[0]["symbol"] == "unsafe_mutated_set"

    def test_disjunctive_equality_allowlist_and_partial_or_tripwire(self, tmp_path):
        findings = _scan_py(
            tmp_path,
            """
            def safe_or_eq(request, cursor):
                order = request.args.get("order")
                if order == "ASC" or order == "DESC":
                    cursor.execute(f"SELECT * FROM t ORDER BY id {order}")

            def safe_and_neq_exit(request, cursor):
                order = request.args.get("order")
                if order != "ASC" and order != "DESC":
                    raise ValueError("bad")
                cursor.execute(f"SELECT * FROM t ORDER BY id {order}")

            def unsafe_partial_or(request, cursor):
                order = request.args.get("order")
                other = request.args.get("other")
                if order == "ASC" or other == "DESC":
                    cursor.execute(f"SELECT * FROM t ORDER BY id {order}")
            """,
        )
        sql = [f for f in findings if f.get("rule_id") == "SKY-D211"]
        assert len(sql) == 1
        assert sql[0]["symbol"] == "unsafe_partial_or"

    def test_urlparse_scheme_and_host_allowlist_for_redirect_and_ssrf(self, tmp_path):
        findings = _scan_py(
            tmp_path,
            """
            from urllib.parse import urlparse
            from flask import redirect
            import requests

            ALLOWED = {"api.example.com", "app.example.com"}

            def safe_redirect(request):
                next_url = request.args.get("next")
                p = urlparse(next_url)
                if p.scheme in ("http", "https") and p.netloc in ALLOWED:
                    return redirect(next_url)

            def safe_ssrf(request):
                url = request.args.get("url")
                p = urlparse(url)
                if p.scheme in ("http", "https") and p.hostname in ALLOWED:
                    requests.get(url)

            def unsafe_scheme_only(request):
                next_url = request.args.get("next")
                p = urlparse(next_url)
                if p.scheme in ("http", "https"):
                    return redirect(next_url)

            def unsafe_host_only(request):
                next_url = request.args.get("next")
                p = urlparse(next_url)
                if p.netloc in ALLOWED:
                    return redirect(next_url)

            def unsafe_javascript_scheme(request):
                next_url = request.args.get("next")
                p = urlparse(next_url)
                if p.scheme in ("http", "javascript") and p.netloc in ALLOWED:
                    return redirect(next_url)

            def unsafe_reassigned_after_guard(request):
                next_url = request.args.get("next")
                p = urlparse(next_url)
                if p.scheme in ("http", "https") and p.netloc in ALLOWED:
                    next_url = request.args.get("evil")
                    return redirect(next_url)
            """,
        )
        flagged_syms = {f["symbol"] for f in findings if f["rule_id"] in ("SKY-D230", "SKY-D216")}
        assert flagged_syms == {
            "unsafe_scheme_only",
            "unsafe_host_only",
            "unsafe_javascript_scheme",
            "unsafe_reassigned_after_guard",
        }

    def test_lazy_cfg_skips_clean_non_sink_files(self, tmp_path):
        from skylos.rules.danger.cfg_taint import _ENGINE_CACHE
        from skylos.rules.danger.danger import scan_ctx

        clean = tmp_path / "pure_math.py"
        clean.write_text(
            textwrap.dedent(
                """
                def compute(a, b):
                    x = a + b
                    y = x * 2
                    for i in range(5):
                        y += i
                    return y
                """
            )
        )
        _ENGINE_CACHE.clear()
        findings = scan_ctx(tmp_path, [clean])
        assert findings == []
        assert len(_ENGINE_CACHE) == 0
