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
    assert lines[-1] == "1 check passed"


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
