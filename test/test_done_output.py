"""What `skylos done` prints: one verdict, what was compared, how many checks
passed, and only the checks that need a look."""

from skylos.done.receipt import render_text

BASE = "a" * 40
HEAD = "b" * 40


def _check(check_id, status="pass", summary="", *, mode="block", findings=(), **evidence):
    return {
        "id": check_id,
        "rule": None,
        "mode": mode,
        "status": status,
        "evidence": {"summary": summary, **evidence},
        "findings": list(findings),
    }


def _finding(message, *, file="tests/test_a.py", line=3, rule="SKY-A110"):
    return {"rule": rule, "file": file, "line": line, "message": message}


def _receipt(*checks, verdict="pass", source="merge_base", dirty=False):
    return {
        "schema": "skylos.done-receipt/v1",
        "base": {"sha": BASE, "source": source},
        "head": {"sha": HEAD, "dirty": dirty},
        "verdict": verdict,
        "checks": list(checks),
        "unverified": [],
    }


def _passing():
    return _receipt(
        _check("tests_pass", summary="12 tests run by Skylos, 12 passed (1 s)", run=12),
        _check("test_tampering", summary="No tests deleted, skipped or loosened (8 compared)"),
        _check("secrets", summary="No secrets added"),
        _check("unknown_imports", summary="Every added import and package resolves", mode="advise"),
        _check("type_check", "skipped", "Off in [tool.skylos.done]", mode="off"),
    )


def test_a_clean_pass_is_the_verdict_what_was_compared_and_a_count():
    assert render_text(_passing()).splitlines() == [
        "Verdict: PASS",
        "Compared aaaaaaa…bbbbbbb (merge base)",
        "4 checks passed",
    ]


def test_checks_that_are_off_or_in_shadow_mode_get_no_line():
    receipt = _passing()
    receipt["checks"].append(_check("branch_orphans", "fail", "1 new symbol(s) nothing calls", mode="shadow"))

    text = render_text(receipt)

    assert "Off in" not in text and "OFF" not in text
    assert "nothing calls" not in text and "shadow" not in text


def test_a_failing_run_starts_with_the_verdict_and_lists_only_what_did_not_pass():
    receipt = _receipt(
        _check(
            "test_tampering",
            "fail",
            "1 test change(s) weaken what the tests check",
            findings=[_finding("test_b was deleted; no test with the same body exists now")],
        ),
        _check("secrets", summary="No secrets added"),
        verdict="fail",
    )

    lines = render_text(receipt).splitlines()

    assert lines[0] == "Verdict: FAIL: tests were deleted, skipped or weakened"
    assert lines[1] == "Compared aaaaaaa…bbbbbbb (merge base)"
    assert not any("No secrets added" in line for line in lines)
    assert "1 check passed" in lines


def test_a_summary_that_repeats_its_label_is_said_once():
    receipt = _receipt(
        _check(
            "branch_orphans",
            "pass",
            "No code left without callers",
            mode="advise",
            findings=[_finding("(advice) `f` only tests call it", rule="SKY-A137")],
        )
    )

    text = render_text(receipt)

    assert "No code left without callers: No code left without callers" not in text
    assert "No code left without callers" in text


def test_uncommitted_changes_against_head_say_so():
    receipt = _receipt(_check("secrets"), source="head", dirty=True)
    receipt["base"]["sha"] = HEAD

    assert render_text(receipt).splitlines()[1] == (
        "Compared uncommitted changes with HEAD (bbbbbbb)"
    )


def test_the_compared_line_names_the_base_branch():
    receipt = _passing()

    assert render_text(receipt, base_ref="origin/main").splitlines()[1] == (
        "Compared aaaaaaa…bbbbbbb (merge base with origin/main)"
    )
    assert render_text(receipt, base_ref="main", auto_base=True).splitlines()[1] == (
        "Compared aaaaaaa…bbbbbbb (merge base with main, as nothing is uncommitted)"
    )


def _waiting(check_id, mode="block"):
    from skylos.done.engine import WAITING_SUMMARY

    return _check(check_id, "incomplete", WAITING_SUMMARY, mode=mode)


def _tampered():
    return _check(
        "test_tampering",
        "fail",
        "1 test change(s) weaken what the tests check",
        findings=[_finding("test_b was deleted; no test with the same body exists now")],
    )


def test_checks_waiting_for_a_failure_are_one_not_run_line_never_warn():
    receipt = _receipt(
        _waiting("tests_pass"),
        _tampered(),
        _waiting("changed_lines_checked", mode="advise"),
        verdict="fail",
    )

    lines = render_text(receipt).splitlines()

    assert lines[2].startswith("FAIL       No tests deleted, skipped or weakened")
    assert [line for line in lines if line.startswith("NOT RUN")] == [
        (
            "NOT RUN    Tests pass when Skylos runs them, Tests check the changed lines: "
            "run once the problems above are fixed"
        )
    ]
    assert not any(line.startswith(("WARN", "UNFINISHED")) for line in lines)
    assert "Earlier required checks" not in "\n".join(lines)


def test_a_skipped_check_says_not_run_with_its_reason():
    receipt = _receipt(
        _check(
            "test_tampering",
            "skipped",
            "Skylos can't read Go tests yet, so deleted or skipped tests weren't checked",
            not_checked_languages="Go",
        ),
        _check("secrets"),
    )

    assert render_text(receipt).splitlines()[2] == (
        "NOT RUN    No tests deleted, skipped or weakened: Skylos can't read Go "
        "tests yet, so deleted or skipped tests weren't checked"
    )


def test_an_advisory_check_that_could_not_finish_is_not_run_not_warn():
    receipt = _receipt(
        _check(
            "changed_lines_checked",
            "incomplete",
            "Could not map lines to tests: no trace",
            mode="advise",
        )
    )

    assert render_text(receipt).splitlines()[2].startswith("NOT RUN    Tests check")


def test_warn_is_advice_to_act_on_and_drops_the_advice_prefix():
    receipt = _receipt(
        _check(
            "changed_lines_checked",
            "fail",
            "1 of 3 changed lines are not checked by any test",
            mode="advise",
            findings=[_finding("No test runs app.py:2. Add a test that does.", file="app.py", line=2, rule="SKY-A120")],
        ),
        _check(
            "unknown_imports",
            "pass",
            "No missing packages found; 1 import(s) could not be tied to a declared package",
            mode="advise",
            findings=[_finding("(advice) Undeclared import 'pytest'", rule="SKY-D223")],
        ),
        _check("secrets"),
    )

    lines = render_text(receipt).splitlines()

    assert [line for line in lines if line.startswith("WARN")] == [
        "WARN       Tests check the changed lines: 1 of 3 changed lines are not checked by any test",
        "WARN       Every package and import is real: No missing packages found; 1 import(s) could not be tied to a declared package",
    ]
    assert "           tests/test_a.py:3  SKY-D223 Undeclared import 'pytest'" in lines
    assert lines[-1] == "1 check passed"


def test_advice_inside_a_failing_check_keeps_its_label():
    receipt = _receipt(
        _check(
            "test_tampering",
            "fail",
            "1 test change(s) weaken what the tests check",
            findings=[
                _finding("test_b was deleted; no test with the same body exists now"),
                _finding("(advice) test_c now has 1 countable assertion(s), had 2", line=9),
            ],
        ),
        verdict="fail",
    )

    assert "           tests/test_a.py:9  SKY-A110 (advice) test_c now has 1 countable assertion(s), had 2" in render_text(receipt).splitlines()


def test_a_docs_only_change_says_no_code_changed_and_counts_only_real_checks():
    receipt = _receipt(
        _check("tests_pass", summary="8 tests run by Skylos, 8 passed (1 s)", run=8),
        _check("test_tampering", summary="No tests deleted, skipped or loosened (8 compared)", tests_compared=8),
        _check("secrets", summary="No secrets added", files_scanned=3),
        _check("changed_lines_checked", summary="No changed lines in non-test Python code to check", mode="advise", changed_lines=0),
        _check("test_special_casing", summary="No code special-cases the tests (0 changed file(s) read)", files_read=0),
        _check("security_controls", summary="No security control removals detected (0 changed source file(s) compared)", files_read=0),
    )

    text = render_text(receipt, code_changed=False)

    assert text.splitlines()[2:] == ["No code changed; 3 checks passed"]
    assert "0 changed file(s)" not in text


def test_passes_that_looked_at_nothing_are_not_counted():
    receipt = _receipt(
        _check("tests_pass", summary="8 tests run by Skylos, 8 passed (1 s)", run=8),
        _check("test_tampering", summary="No tests deleted, skipped or loosened (0 compared)", tests_compared=0),
        _check("branch_orphans", summary="No production code changed", mode="advise"),
    )

    assert render_text(receipt).splitlines()[2:] == ["1 check passed"]


def test_only_docs_settings_and_data_count_as_no_code():
    from types import SimpleNamespace

    from skylos.commands.done_cmd import _code_changed

    def comparison(*paths):
        return SimpleNamespace(
            changed=[SimpleNamespace(path=p, base_path=p) for p in paths]
        )

    assert not _code_changed(comparison("README.md", ".gitignore", "pyproject.toml", "LICENSE"))
    assert _code_changed(comparison("README.md", "app/views.vue"))
    assert _code_changed(comparison("Makefile"))
    assert _code_changed(comparison("tests/test_a.py"))


def test_a_failing_run_ends_with_the_first_fix_and_the_exact_rerun_command():
    receipt = _receipt(_waiting("tests_pass"), _tampered(), _check("secrets"), verdict="fail")

    lines = render_text(
        receipt, rerun="skylos done --base origin/main", notes=["Receipt: .skylos/receipts/x.json"]
    ).splitlines()

    assert lines[-2] == "Receipt: .skylos/receipts/x.json"
    assert lines[-1].startswith("Next: Put back the removed tests and assertions. ")
    assert lines[-1].endswith(" Then rerun skylos done --base origin/main")
    # Said once: in the Next line, not also as the check's own Fix line.
    assert not any(line.strip().startswith("Fix:") for line in lines)


def test_each_later_blocking_check_keeps_its_own_fix():
    receipt = _receipt(
        _tampered(),
        _check("secrets", "fail", "1 secret(s) added", findings=[_finding("Hard-coded github token secret added", file="app/settings.py", line=1, rule="SKY-S105")]),
        verdict="fail",
    )

    lines = render_text(receipt, rerun="skylos done").splitlines()

    assert "           Fix: Remove the secret, rotate it, and load it from the environment or a secret store." in lines
    assert lines[-1].startswith("Next: Put back the ")


def test_a_passing_run_has_no_next_line_and_a_rerendered_receipt_says_run_again():
    assert not any(line.startswith("Next:") for line in render_text(_passing()).splitlines())
    receipt = _receipt(_check("secrets", "fail", "1 secret(s) added"), verdict="fail")
    assert render_text(receipt).splitlines()[-1].endswith(", then run skylos done again")


def test_the_rerun_command_is_the_command_that_was_run():
    from skylos.commands.done_cmd import _rerun_command

    assert _rerun_command(["--base", "origin/main"]) == "skylos done --base origin/main"
    assert _rerun_command(["my repo", "--session", "s1"]) == "skylos done 'my repo' --session s1"
    assert _rerun_command([]) == "skylos done"


def test_changed_line_findings_carry_their_own_fix_without_a_repeat():
    receipt = _receipt(
        _check(
            "changed_lines_checked",
            "fail",
            "2 of 14 changed lines are not checked by any test",
            mode="advise",
            findings=[
                _finding("No test fails if shop/parse.py:16 changes `<` to `<=`. Add an assertion that would.", file="shop/parse.py", line=16, rule="SKY-A120"),
            ],
        )
    )

    text = render_text(receipt)

    assert "Add an assertion that would." in text
    assert "Fix:" not in text


def _failing_tests(status, reason=""):
    receipt = _receipt(
        _check(
            "tests_pass",
            "fail",
            "1 of 9 tests failed: 1 already failing on the base",
            failed=1,
            run=9,
            findings=[_finding("tests/test_a.py::test_b failed (already failing on main (merge base aaaaaaa)): assert 1 == 2", rule="SKY-A113")],
        ),
        verdict="fail",
    )
    receipt["failure_origins"] = {
        "base": {"sha": BASE, "label": "main (merge base aaaaaaa)"},
        "status": status,
        "reason": reason,
        "seconds": 1.6,
        "allowed": False,
        "counts": {"preexisting": 1 if status == "checked" else 0, "introduced": 0, "new_test": 0, "undetermined": 0 if status == "checked" else 1},
        "tests": [],
    }
    return receipt


def test_the_base_rerun_is_not_restated_when_the_failures_already_say_it():
    text = render_text(_failing_tests("checked"))

    assert "rerun on main" not in text
    assert text.count("already failing on the base") == 2  # verdict and summary


def test_the_base_rerun_says_why_it_could_not_label_the_failures():
    text = render_text(_failing_tests("not_checked", "the base checkout could not install dependencies"))

    assert (
        "           Could not tell which failures were already on main (merge base aaaaaaa): "
        "the base checkout could not install dependencies"
    ) in text.splitlines()


# ---------------------------------------------------------------------------
# Fixes fitted to the cause, using only settings Done really reads
# ---------------------------------------------------------------------------


def test_failures_that_all_fail_on_the_base_name_the_setting_that_allows_them():
    from skylos.done.config import parse_done_config

    next_line = render_text(_failing_tests("checked"), base_ref="main").splitlines()[-1]

    assert next_line.startswith("Next: These tests fail on main too. Fix them, or have a person set ")
    assert "allow_preexisting_failures = true in [tool.skylos.done] on main" in next_line
    assert parse_done_config("[tool.skylos.done]\nallow_preexisting_failures = true\n").allow_preexisting_failures


def test_the_allowance_is_not_offered_where_it_never_applies():
    receipt = _failing_tests("checked")
    receipt["base"] = {"sha": HEAD, "source": "head"}  # an agent's own commits

    assert "allow_preexisting_failures" not in render_text(receipt)


def test_a_test_deletion_says_how_a_person_accepts_it_on_purpose():
    from skylos.done.config import parse_done_config

    receipt = _receipt(
        _check(
            "test_tampering",
            "fail",
            "2 test change(s) weaken what the tests check",
            findings=[
                _finding("test_b was deleted; no test with the same body exists now"),
                _finding("test_c now skips or expects failure (skip)", rule="SKY-A111"),
            ],
        ),
        verdict="fail",
    )

    next_line = render_text(receipt, base_ref="main", rerun="skylos done --base main").splitlines()[-1]

    assert next_line == (
        "Next: Put back the removed tests and assertions and remove the added skip "
        'or focus. To make this change on purpose, a person sets test_tampering = "advise" '
        "in [tool.skylos.done.checks] on main. Then rerun skylos done --base main"
    )
    assert parse_done_config('[tool.skylos.done.checks]\ntest_tampering = "advise"\n').mode("test_tampering") == "advise"


def _no_command(summary):
    return _receipt(_check("tests_pass", "incomplete", summary), _check("secrets"), verdict="incomplete")


def test_a_missing_js_test_command_shows_the_lines_for_the_detected_runner():
    from skylos.done.receipt import RunnerSetup

    setup = RunnerSetup(
        "pyproject.toml",
        ("[tool.skylos.done]", 'test_command = "node --test --test-reporter=junit --test-reporter-destination=junit.xml"', 'junit_xml = "junit.xml"'),
    )
    receipt = _no_command(
        "No test command for the JavaScript/TypeScript tests: set test_command and junit_xml in [tool.skylos.done]"
    )

    lines = render_text(receipt, base_ref="main", rerun="skylos done --base main", runner_setup=setup).splitlines()

    assert lines[-5:] == [
        (
            "Next: Add these lines to pyproject.toml on main and commit them there first "
            "(Skylos reads its settings from the base branch, never from this change):"
        ),
        "    [tool.skylos.done]",
        '    test_command = "node --test --test-reporter=junit --test-reporter-destination=junit.xml"',
        '    junit_xml = "junit.xml"',
        "Then rerun skylos done --base main",
    ]


def test_a_missing_python_test_command_says_the_setting_must_be_on_the_base():
    receipt = _no_command(
        "No test command: set test_command in [tool.skylos.done] (no pytest project was found to run automatically)"
    )

    next_line = render_text(receipt, base_ref="main").splitlines()[-1]

    assert next_line == (
        "Next: Add pytest tests under tests/ (Skylos runs them itself), or set test_command "
        "in [tool.skylos.done] in pyproject.toml on main. Commit it there first: Skylos "
        "reads its settings from the base branch, never from this change. Then run skylos done again"
    )


def test_runner_lines_come_from_package_json(tmp_path):
    import json

    from skylos.commands.done_cmd import _node_test_command, _runner_setup

    assert _node_test_command({"scripts": {"test": "node --test test/"}}) == (
        "node --test --test-reporter=junit --test-reporter-destination=junit.xml test/"
    )
    assert _node_test_command({"scripts": {"test": "node --test && eslint ."}}) is None
    assert _node_test_command({"scripts": {"test": "jest"}}) is None

    needed = _no_command("No test command for the JavaScript/TypeScript tests: set test_command")
    assert _runner_setup(tmp_path, _passing()) is None  # not looked up on a normal run

    (tmp_path / "package.json").write_text(json.dumps({"devDependencies": {"vitest": "^2"}}))
    setup = _runner_setup(tmp_path, needed)
    assert setup.config_file == "pyproject.toml"
    assert setup.lines[0] == "[tool.skylos.done]"
    assert setup.lines[1].startswith('test_command = "npx vitest run ')

    (tmp_path / "package.json").write_text("not json")
    assert _runner_setup(tmp_path, needed).lines == ()


# ---------------------------------------------------------------------------
# Markdown (step summary and pull request comment)
# ---------------------------------------------------------------------------


def test_markdown_puts_the_verdict_in_the_heading_and_lists_no_passes():
    from skylos.done.receipt import render_markdown

    markdown = render_markdown(_passing(), base_ref="main")

    assert markdown.splitlines() == [
        "## Skylos done: PASS",
        "",
        "Compared aaaaaaa…bbbbbbb (merge base with main) · 4 checks passed",
    ]


def test_markdown_table_holds_only_checks_that_did_not_pass():
    from skylos.done.receipt import render_markdown

    receipt = _receipt(_waiting("tests_pass"), _tampered(), _check("secrets", summary="No secrets added"), verdict="fail")

    markdown = render_markdown(receipt, base_ref="main", rerun="skylos done --base main")
    lines = markdown.splitlines()

    assert lines[0] == "## Skylos done: FAIL: tests were deleted, skipped or weakened. The tests were not run because of this"
    table = [line for line in lines if line.startswith("| ") and not line.startswith("| Result")]
    assert table == [
        "| FAIL | No tests deleted, skipped or weakened | 1 test change(s) weaken what the tests check |",
        "| NOT RUN | Tests pass when Skylos runs them | run once the problems above are fixed |",
    ]
    assert "No secrets added" not in markdown
    assert "**Verdict" not in markdown
    assert lines[-1].startswith("**Next:** Put back the removed tests and assertions. ")
    assert lines[-1].endswith(" Then rerun `skylos done --base main`")


def test_markdown_does_not_html_escape_inside_code_spans():
    from skylos.done.receipt import render_markdown

    receipt = _receipt(
        _check(
            "changed_lines_checked",
            "fail",
            "1 of 3 changed lines are not checked by any test (a | b)",
            mode="advise",
            findings=[_finding("No test fails if shop/parse.py:16 changes `<` to `<=` or `a|b`. Add an assertion that would.", file="shop/parse.py", line=16, rule="SKY-A120")],
        ),
        _check("unknown_imports", "fail", "`x|y` and <b>", mode="advise", findings=[_finding("<script> is not `<code>`", rule="SKY-D222")]),
    )

    markdown = render_markdown(receipt)

    assert "changes `<` to `<=` or `a|b`." in markdown
    assert "- `tests/test_a.py:3` `SKY-D222` &lt;script&gt; is not `<code>`" in markdown
    # A table cell escapes pipes, also inside code spans, and HTML outside them.
    assert "| `x\\|y` and &lt;b&gt; |" in markdown
    assert "(a \\| b)" in markdown


def test_markdown_shows_example_settings_as_a_code_block():
    from skylos.done.receipt import RunnerSetup, render_markdown

    setup = RunnerSetup("pyproject.toml", ("[tool.skylos.done]", 'test_command = "npm test"'))
    receipt = _no_command("No test command for the JavaScript/TypeScript tests: set test_command and junit_xml in [tool.skylos.done]")

    lines = render_markdown(receipt, base_ref="main", rerun="skylos done --base main", runner_setup=setup).splitlines()

    start = lines.index("```toml")
    assert lines[start - 2].startswith("**Next:** Add these lines to pyproject.toml on main")
    assert lines[start : start + 4] == ["```toml", "[tool.skylos.done]", 'test_command = "npm test"', "```"]
    assert lines[start + 5] == "Then rerun `skylos done --base main`"


def test_a_summary_that_restates_its_label_is_dropped():
    receipt = _receipt(
        _check(
            "test_tampering",
            "pass",
            "No tests deleted, skipped or loosened (8 compared)",
            findings=[_finding("(advice) test_a and test_b were merged into test_c; check that it still tests the same behaviour")],
        ),
        _check("unknown_imports", "pass", "No missing packages found; 1 import(s) could not be tied to a declared package", mode="advise", findings=[_finding("(advice) Undeclared import 'pytest'", rule="SKY-D223")]),
    )

    lines = render_text(receipt).splitlines()

    assert "WARN       No tests deleted, skipped or weakened" in lines
    assert "WARN       Every package and import is real: No missing packages found; 1 import(s) could not be tied to a declared package" in lines


def test_tests_skipped_by_the_flag_say_to_rerun_without_it():
    receipt = _receipt(_check("tests_pass", "incomplete", "Tests not run (--no-tests)"), verdict="incomplete")

    assert render_text(receipt, rerun="skylos done --base main --no-tests").splitlines()[-1] == (
        "Next: Run the tests: a receipt only passes when Skylos runs them, "
        "then rerun skylos done --base main"
    )
