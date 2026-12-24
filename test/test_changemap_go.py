from pathlib import Path

from skylos.changemap import build_change_map, render_markdown, render_text
from test.test_changemap import repo, write

_ENGINE = Path(__file__).resolve().parents[1] / "skylos" / "engines" / "go"
_SCOPE = "internal/scope/source_files.go"
_TESTS = "internal/scope/source_files_test.go"
_MAIN = "cmd/skylos-go/main.go"


def _sources(*paths):
    return {path: (_ENGINE / path).read_text(encoding="utf-8") for path in paths}


def test_go_map_finds_imported_and_test_callers_with_line_numbers(tmp_path):
    files = _sources("go.mod", _SCOPE, _TESTS, _MAIN)
    repo(tmp_path, files)
    write(
        tmp_path,
        {
            _SCOPE: files[_SCOPE].replace(
                "root, inventory string", "root, inventory string, limit int"
            )
        },
    )

    result = build_change_map(tmp_path, "HEAD")
    assert result["coverage"]["languages"] == ["Go"]
    assert result["coverage"]["not_mapped"] == []
    assert result["coverage"]["unparsed"] == []
    assert result["read_first"] == [f"{_SCOPE}::Load"]
    (load,) = result["symbols"]
    assert load["status"] == "modified"
    assert load["signature_change"] == "breaking"
    assert load["callers_not_updated"] == 1
    assert load["test_callers_not_updated"] == 2
    assert {c["file"] for c in load["callers"]} == {_MAIN, _TESTS}
    for caller in load["callers"]:
        assert caller["is_test"] == (caller["file"] == _TESTS)
        assert "Load(" in files[caller["file"]].splitlines()[caller["line"] - 1]
    assert "Coverage: Go only" in render_text(result)
    assert "```go\nfunc Load(" in render_markdown(result)


def test_go_map_separates_changed_tests_and_receiver_methods(tmp_path):
    path = "internal/analyzer/ssh_host_keys.go"
    files = _sources(path, _TESTS)
    repo(tmp_path, files)
    write(
        tmp_path,
        {
            path: files[path]
            .replace("node ast.Node, path string", "node ast.Node, filename string")
            .replace("a.addFinding(node, path,", "a.addFinding(node, filename,"),
            _TESTS: files[_TESTS].replace(
                "symlink inventory admitted", "unexpected symlink inventory"
            ),
        },
    )

    result = build_change_map(tmp_path, "HEAD")
    assert result["read_first"] == [f"{path}::Analyzer.reportSSHHostKey"]
    method, test = result["symbols"]
    assert method["kind"] == "method"
    assert method["breaking_callers"] == []
    assert {c["name"].rsplit(".", 1)[-1] for c in method["callers"]} == {
        "checkSSHHostKeyAssignment",
        "checkSSHHostKeyConfig",
    }
    assert test["is_test"]
    assert test["review"] is None
    assert test["name"] == "TestSourceInventoryRejectsSymlinkedInventoryAndParents"


def test_go_map_reports_an_incomplete_parse_instead_of_deleted_functions(tmp_path):
    files = _sources(_SCOPE)
    repo(tmp_path, files)
    write(tmp_path, {_SCOPE: files[_SCOPE].rstrip()[:-1]})
    result = build_change_map(tmp_path, "HEAD")
    assert result["coverage"]["not_mapped"] == []
    assert result["coverage"]["unparsed"] == [_SCOPE]
    assert result["symbols"] == []
