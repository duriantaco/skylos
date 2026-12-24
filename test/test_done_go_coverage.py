"""Regression checks for Go coverage in Done's original test invocation."""

from pathlib import Path

from skylos.cicd.pr_summary import SummaryInputs, brief_lines
from skylos.done.base import open_comparison
from skylos.done.go_coverage import (
    ProfileRequest,
    coverage_check,
    prepare_profile,
    read_profile,
)
from test.test_done_base_evidence import _new_repo, _write

_ENGINE = Path(__file__).resolve().parents[1] / "skylos" / "engines" / "go"
_OUTPUT = "internal/output/output.go"


def _change(tmp_path):
    module = (_ENGINE / "go.mod").read_text(encoding="utf-8")
    source = (_ENGINE / _OUTPUT).read_text(encoding="utf-8")
    root = _new_repo(
        tmp_path,
        {
            "go.mod": module,
            _OUTPUT: source.replace("return out", "return EngineOutput{}"),
        },
    )
    _write(root, _OUTPUT, source)
    return open_comparison(root, None)


def test_gotestsum_preserves_race_and_package_selection(tmp_path):
    comparison = _change(tmp_path)
    command = ("gotestsum", "--junitfile", "test.xml", "--", "-race", "./...")
    request = prepare_profile(comparison, command, tmp_path, {})
    assert request.argv == (
        *command[:4],
        f"-coverprofile={request.path}",
        "-race",
        "./...",
    )
    assert request.path.parent == tmp_path
    assert set(request.targets) == {_OUTPUT}
    assert prepare_profile(comparison, command[:3], tmp_path, {}).argv[-1] == "./..."
    assert (
        prepare_profile(
            comparison, ("gotestsum", "--raw-command", "--", "runner"), tmp_path, {}
        )
        is None
    )
    assert prepare_profile(comparison, ("npm", "test"), tmp_path, {}) is None
    disabled = (*command, "-cover=false")
    request = prepare_profile(comparison, disabled, tmp_path, {})
    assert request.argv == disabled
    assert coverage_check(read_profile(request)).status == "incomplete"


def test_separate_blocks_on_one_line_do_not_hide_each_other(tmp_path):
    report = tmp_path / "profile"
    report.write_text(
        "mode: set\nfile.go:8.2,8.15 1 1\nfile.go:8.16,8.24 1 0\n",
        encoding="utf-8",
    )
    request = ProfileRequest(
        (), report, {"file.go": [(8, 2), (8, 17)]}, {"file.go": "file.go"}
    )
    check = coverage_check(read_profile(request))
    assert check.status == "fail"
    assert check.unverified == [("file.go", 8)]
    assert check.evidence["partially_covered"] == 1
    assert check.evidence["not_run_by_tests"] == check.evidence["covered_only"] == 0


def test_explicit_go_profile_must_be_fresh_complete_and_from_this_module(tmp_path):
    comparison = _change(tmp_path)
    profile = comparison.root / "cover.out"
    command = ("go", "test", "-coverprofile", "cover.out", "./...")
    # These are the blocks recorded by go test -covermode=atomic in
    # internal/output. Declarations above them can move both returns.
    source = (_ENGINE / _OUTPUT).read_text(encoding="utf-8")
    early, final = (
        n
        for n, line in enumerate(source.splitlines(), 1)
        if line.strip() == "return out"
    )
    early_block = f"skylos/engines/go/{_OUTPUT}:{early}.3,{early + 1}.1 1"
    records = (
        "mode: atomic\n"
        f"{early_block} 0\n"
        f"skylos/engines/go/{_OUTPUT}:{final - 1}.2,{final}.12 2 2\n"
    )
    profile.write_text(records, encoding="utf-8")
    stale = prepare_profile(comparison, command, tmp_path, {})
    assert stale.argv == command
    assert "did not refresh" in read_profile(stale).problem
    profile.unlink()
    request = prepare_profile(comparison, command, tmp_path, {})
    for invalid in (
        "",
        records + "bad record\n",
        records.replace("skylos/engines/go", "example.org/other"),
    ):
        profile.write_text(invalid, encoding="utf-8")
        check = coverage_check(read_profile(request))
        assert check.status == "incomplete"
        assert check.evidence["not_checked"] == 2
        assert check.unverified == []

    profile.write_text(records, encoding="utf-8")
    check = coverage_check(read_profile(request))
    assert check.status == "fail"
    assert check.unverified == [(_OUTPUT, early)]
    assert check.evidence["covered_only"] == 1
    assert check.evidence["mutants"] == 0
    assert check.findings[0].line == early
    assert check.findings[0].rule == "SKY-A120"
    receipt = {
        "checks": [
            {
                "id": check.id,
                "status": check.status,
                "mode": "advise",
                "evidence": check.evidence,
            }
        ],
        "unverified": [{"file": _OUTPUT, "line": early}],
    }
    lines = brief_lines(
        SummaryInputs(
            done_receipt=receipt, change_map={"coverage": {"not_mapped": ["docs.md"]}}
        )
    )
    assert lines == [
        "**Go coverage** · 1 of 2 changed Go lines covered (execution only)",
        f"- `{_OUTPUT}:{early}` · uncovered Go statements",
    ]

    # A second test package can execute a block the first package missed.
    profile.write_text(records + f"{early_block} 1\n", encoding="utf-8")
    check = coverage_check(read_profile(request))
    assert check.status == "pass"
    assert check.evidence["covered_only"] == 2
    assert check.unverified == []
