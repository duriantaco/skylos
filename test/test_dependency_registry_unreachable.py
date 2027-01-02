"""Regression tests for GHSA-4w4q-3g48-vh5f (fail-closed registry unreachability)."""

from __future__ import annotations

import http.client
import json
import sys
import urllib.error

from skylos import cli
from skylos.commands.verify_cmd import run_verify_command
from skylos.core.gate_outcome import INCOMPLETE, evaluate_gate
from skylos.reporting.report_page import build_report
from skylos.rules.ai_defect import dependency_hallucination as dep
from skylos.rules.ai_defect.manifest_dependency_hallucination import (
    STATUS_UNKNOWN,
    scan_manifest_dependency_hallucinations,
)


def _block_network(monkeypatch):
    def _blocked(*_args, **_kwargs):
        raise urllib.error.URLError("Tunnel connection failed: 403 Forbidden")

    monkeypatch.setattr("urllib.request.urlopen", _blocked)


def _run_cli(monkeypatch, args: list[str]) -> int:
    monkeypatch.setattr(sys, "argv", ["skylos", *args])
    try:
        cli.main()
        return 0
    except SystemExit as exc:
        return int(exc.code or 0)


def test_python_import_registry_unreachable_without_manifest_records_unverified(
    tmp_path, monkeypatch
):
    repo = tmp_path.resolve()
    target = repo / "fetch.py"
    target.write_text(
        "import json\n"
        "import github_repo_metadata_fetcher as ghf\n"
        "def fetch(raw):\n"
        "    return ghf.normalize(json.loads(raw))\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(dep, "_check_pypi_status", lambda *_args: "unknown")

    findings = dep.scan_python_dependency_hallucinations(repo, [target])

    assert list(findings) == []
    assert findings.registry_unreachable is True
    assert findings.registry_unverified == ("github_repo_metadata_fetcher",)
    assert findings.unverified_imports == {
        "github_repo_metadata_fetcher": "registry_unreachable"
    }


def test_pypi_failure_limit_keeps_skipped_packages_unverified(monkeypatch):
    attempts = []

    def unavailable(name, cache):
        attempts.append(name)
        return "unknown"

    monkeypatch.setattr(dep, "_check_pypi_status", unavailable)
    ctx = {"pypi_cache": {"cached": "exists"}}
    packages = ["first", "second", "third", "fourth"]
    for name in packages:
        assert dep._tracked_pypi_status(name, ctx) == "unknown"
    assert dep._tracked_pypi_status("cached", ctx) == "exists"
    assert attempts == packages[:3]
    assert ctx["registry_unreachable"] is True
    assert ctx["registry_unverified"] == set(packages)


def test_pypi_budget_counts_lookup_time_across_files(monkeypatch):
    now = 0.0
    attempts = []

    def lookup(name, cache):
        nonlocal now
        attempts.append(name)
        now += 5.0
        return "exists"

    monkeypatch.setattr("time.monotonic", lambda: now)
    monkeypatch.setattr(dep, "_check_pypi_status", lookup)
    ctx = {"pypi_cache": {}}
    for i in range(6):
        assert dep._tracked_pypi_status(f"pkg{i}", ctx) == "exists"
        now += 60.0  # Time spent scanning files between requests.
    assert dep._tracked_pypi_status("pending", ctx) == "unknown"
    assert attempts == [f"pkg{i}" for i in range(6)]
    assert ctx["registry_unreachable"] is True
    assert ctx["registry_unverified"] == {"pending"}


def test_pypi_deadline_records_unverified_without_a_request(monkeypatch):
    def unexpected_request(*args):
        raise AssertionError("A lookup started after the registry deadline")

    monkeypatch.setattr(dep, "_check_pypi_status", unexpected_request)
    ctx = {"pypi_cache": {}, "registry_deadline": 0.0}
    assert dep._tracked_pypi_status("pending", ctx) == "unknown"
    assert ctx["registry_unreachable"] is True
    assert ctx["registry_unverified"] == {"pending"}


def test_python_import_registry_unreachable_with_manifest_preserves_undeclared_and_flag(
    tmp_path, monkeypatch
):
    repo = tmp_path.resolve()
    (repo / "requirements.txt").write_text("requests==2.32.0\n", encoding="utf-8")
    target = repo / "fetch.py"
    target.write_text(
        "import github_repo_metadata_fetcher as ghf\n"
        "print(ghf)\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(dep, "_check_pypi_status", lambda *_args: "unknown")

    findings = dep.scan_python_dependency_hallucinations(repo, [target])

    assert any(
        item["rule_id"] == dep.RULE_ID_UNDECLARED
        and item["symbol"] == "github_repo_metadata_fetcher"
        for item in findings
    )
    assert findings.registry_unreachable is True
    assert findings.registry_unverified == ("github_repo_metadata_fetcher",)


def test_optional_and_repo_module_imports_do_not_trigger_registry_unreachable(
    tmp_path, monkeypatch
):
    repo = tmp_path.resolve()
    (repo / "scripts").mkdir()
    helper = repo / "scripts" / "helper.py"
    helper.write_text("VALUE = 1\n", encoding="utf-8")
    target = repo / "app.py"
    target.write_text(
        "import json\n"
        "import sys\n"
        "sys.path.insert(0, 'scripts')\n"
        "import helper\n"
        "try:\n"
        "    import optional_missing_pkg\n"
        "except ImportError:\n"
        "    optional_missing_pkg = None\n"
        "if optional_missing_pkg is not None:\n"
        "    optional_missing_pkg.run()\n"
        "print(json.dumps(helper.VALUE))\n",
        encoding="utf-8",
    )
    _block_network(monkeypatch)

    findings = dep.scan_python_dependency_hallucinations(repo, [target, helper])

    assert list(findings) == []
    assert findings.registry_unreachable is False
    assert findings.registry_unverified == ()
    assert findings.unverified_imports == {}


def test_manifest_dependency_registry_unreachable_tracks_supported_ecosystems_only(
    tmp_path,
):
    repo = tmp_path / "mixed"
    repo.mkdir()
    (repo / "requirements.txt").write_text("fake-pypi-pkg==1.0.0\n", encoding="utf-8")
    (repo / "package.json").write_text(
        json.dumps({"dependencies": {"fake-npm-pkg": "2.0.0"}}),
        encoding="utf-8",
    )
    (repo / "Cargo.toml").write_text(
        '[dependencies]\nserde = "1.0.0"\n',
        encoding="utf-8",
    )

    findings = scan_manifest_dependency_hallucinations(
        repo,
        status_checker=lambda *_args: STATUS_UNKNOWN,
    )

    assert list(findings) == []
    assert findings.registry_unreachable is True
    assert findings.registries_unreachable == ("npm", "pypi")
    assert {(row["ecosystem"], row["name"]) for row in findings.unverified_dependencies} == {
        ("PyPI", "fake-pypi-pkg"),
        ("npm", "fake-npm-pkg"),
    }

    cargo_only = tmp_path / "cargo_only"
    cargo_only.mkdir()
    (cargo_only / "Cargo.toml").write_text(
        '[dependencies]\nserde = "1.0.0"\n',
        encoding="utf-8",
    )
    cargo_findings = scan_manifest_dependency_hallucinations(
        cargo_only,
        status_checker=lambda *_args: STATUS_UNKNOWN,
    )
    assert cargo_findings.registry_unreachable is False
    assert cargo_findings.registries_unreachable == ()


def test_cli_ai_defects_gate_exits_2_when_pypi_unreachable_and_1_when_reachable(
    tmp_path, monkeypatch, capsys
):
    repo = tmp_path.resolve()
    (repo / "fetch.py").write_text(
        "import json\n"
        "import github_repo_metadata_fetcher as ghf\n"
        "def fetch(raw):\n"
        "    return ghf.normalize(json.loads(raw))\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SKYLOS_JOBS", "1")
    _block_network(monkeypatch)

    blocked_out = repo / "blocked.json"
    blocked_code = _run_cli(
        monkeypatch,
        [
            str(repo),
            "--ai-defects",
            "--gate",
            "--force",
            "--format",
            "json",
            "-o",
            str(blocked_out),
            "--no-grep-verify",
        ],
    )
    _ = capsys.readouterr()
    blocked_data = json.loads(blocked_out.read_text(encoding="utf-8"))

    assert blocked_code == 2
    assert blocked_data["gate"]["verdict"] == "incomplete"
    assert blocked_data["gate"]["passed"] is False
    assert any("PyPI" in reason for reason in blocked_data["gate"]["reasons"])
    coverage = blocked_data["analysis_summary"]["analysis_coverage"]
    assert coverage["exit_blocking"] is True
    assert [reason["code"] for reason in coverage["blocking_reasons"]] == [
        "dependency_registry_unreachable"
    ]
    assert blocked_data["analysis_summary"]["dependency_imports"] == {
        "unverified_import_count": 1,
        "unverified_imports": ["github_repo_metadata_fetcher"],
        "registry_unreachable": True,
        "registries_unreachable": ["pypi"],
        "registry_unverified_count": 1,
        "registry_unverified": ["github_repo_metadata_fetcher"],
    }
    assert blocked_data["assessment"]["coverage"]["status"] == "incomplete"
    assert (
        "dependency_registry_unreachable"
        in blocked_data["assessment"]["coverage"]["reasons"]
    )
    assert evaluate_gate(blocked_data, {}).verdict == INCOMPLETE
    report = build_report(blocked_data, config={}, project_root=repo)
    assert any("PyPI" in gap for gap in report["coverage_gaps"])

    monkeypatch.setattr(dep, "_check_pypi_status", lambda *_args: "missing")
    reachable_out = repo / "reachable.json"
    reachable_code = _run_cli(
        monkeypatch,
        [
            str(repo),
            "--ai-defects",
            "--gate",
            "--format",
            "json",
            "-o",
            str(reachable_out),
            "--no-grep-verify",
        ],
    )
    _ = capsys.readouterr()
    reachable_data = json.loads(reachable_out.read_text(encoding="utf-8"))

    assert reachable_code == 1
    assert reachable_data["gate"]["verdict"] == "failed"
    assert any(
        item.get("rule_id") == "SKY-D222"
        for item in reachable_data.get("ai_defects", [])
    )


def test_cli_gate_passes_offline_for_stdlib_only_or_ignored_rules(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setenv("SKYLOS_JOBS", "1")
    _block_network(monkeypatch)

    clean_repo = (tmp_path / "clean").resolve()
    clean_repo.mkdir()
    (clean_repo / "app.py").write_text(
        "import json\ndef dump(x):\n    return json.dumps(x)\n",
        encoding="utf-8",
    )
    clean_out = clean_repo / "out.json"
    clean_code = _run_cli(
        monkeypatch,
        [
            str(clean_repo),
            "--ai-defects",
            "--gate",
            "--format",
            "json",
            "-o",
            str(clean_out),
            "--no-grep-verify",
        ],
    )
    _ = capsys.readouterr()
    assert clean_code == 0

    ignored_repo = (tmp_path / "ignored").resolve()
    ignored_repo.mkdir()
    (ignored_repo / "pyproject.toml").write_text(
        '[tool.skylos]\nignore = ["SKY-D222", "SKY-D225"]\n',
        encoding="utf-8",
    )
    (ignored_repo / "app.py").write_text(
        "import github_repo_metadata_fetcher as ghf\nprint(ghf)\n",
        encoding="utf-8",
    )
    ignored_out = ignored_repo / "out.json"
    ignored_code = _run_cli(
        monkeypatch,
        [
            str(ignored_repo),
            "--ai-defects",
            "--gate",
            "--format",
            "json",
            "-o",
            str(ignored_out),
            "--no-grep-verify",
        ],
    )
    _ = capsys.readouterr()
    assert ignored_code == 0

    selected_out = clean_repo / "selected.json"
    # Unrelated --select should not block on dependency registry unreachability.
    blocked_result = {
        "analysis_summary": {
            "selected_rules": ["SKY-D211"],
            "dependency_imports": {
                "unverified_import_count": 1,
                "unverified_imports": ["github_repo_metadata_fetcher"],
                "registry_unreachable": True,
                "registries_unreachable": ["pypi"],
                "registry_unverified_count": 1,
                "registry_unverified": ["github_repo_metadata_fetcher"],
            },
        }
    }
    assert evaluate_gate(blocked_result, {}).verdict != INCOMPLETE
    assert not selected_out.exists()


def test_cli_manifest_only_repo_exits_2_when_registry_blocked(
    tmp_path, monkeypatch, capsys
):
    repo = tmp_path.resolve()
    (repo / "requirements.txt").write_text("nonexistent-pkg-xyz==1.2.3\n", encoding="utf-8")
    monkeypatch.setenv("SKYLOS_JOBS", "1")
    _block_network(monkeypatch)

    out_file = repo / "out.json"
    code = _run_cli(
        monkeypatch,
        [
            str(repo),
            "--ai-defects",
            "--gate",
            "--format",
            "json",
            "-o",
            str(out_file),
            "--no-grep-verify",
        ],
    )
    _ = capsys.readouterr()
    data = json.loads(out_file.read_text(encoding="utf-8"))

    assert code == 2
    assert data["gate"]["verdict"] == "incomplete"
    assert data["analysis_summary"]["dependency_imports"]["registry_unreachable"] is True
    assert "nonexistent-pkg-xyz==1.2.3" in (
        data["analysis_summary"]["dependency_imports"]["registry_unverified"]
    )


def test_verify_command_reports_registry_unreachable_distinctly(
    tmp_path, monkeypatch
):
    repo = tmp_path.resolve()
    (repo / "fetch.py").write_text(
        "import json\n"
        "import github_repo_metadata_fetcher as ghf\n"
        "def fetch(raw):\n"
        "    return ghf.normalize(json.loads(raw))\n",
        encoding="utf-8",
    )
    # Include an unsupported language file so verify already has another
    # incomplete check; PyPI unreachability must still be reported distinctly.
    (repo / "helper.rs").write_text("fn main() {}\n", encoding="utf-8")
    monkeypatch.setenv("SKYLOS_JOBS", "1")
    _block_network(monkeypatch)

    blocked_out = repo / "verify_blocked.json"
    blocked_code = run_verify_command(
        [str(repo), "--format", "json", "-o", str(blocked_out)]
    )
    blocked = json.loads(blocked_out.read_text(encoding="utf-8"))

    assert blocked_code == 2
    assert blocked["status"] == "incomplete"
    assert "could not reach PyPI" in blocked["summary"]
    reg_checks = [
        check
        for check in blocked["coverage"]["checks"]
        if check.get("id") == "dependency_registry_verification"
    ]
    assert len(reg_checks) == 1
    assert reg_checks[0]["outcome"] == "incomplete"
    assert reg_checks[0]["registries_unreachable"] == ["pypi"]
    assert reg_checks[0]["unverified_packages"] == ["github_repo_metadata_fetcher"]
    assert reg_checks[0]["reasons"] == [{"code": "registry_unreachable", "count": 1}]

    # Disabling dependency hallucinations removes the registry check.
    py_only = (tmp_path / "py_only").resolve()
    py_only.mkdir()
    (py_only / "fetch.py").write_text(
        "import json\n"
        "import github_repo_metadata_fetcher as ghf\n"
        "def fetch(raw):\n"
        "    return ghf.normalize(json.loads(raw))\n",
        encoding="utf-8",
    )
    nodh_out = py_only / "verify_nodh.json"
    nodh_code = run_verify_command(
        [
            str(py_only),
            "--no-dependency-hallucinations",
            "--format",
            "json",
            "-o",
            str(nodh_out),
        ]
    )
    nodh = json.loads(nodh_out.read_text(encoding="utf-8"))
    assert nodh_code == 0
    assert nodh["status"] == "pass"


def test_cli_all_checks_gate_exits_2_and_preserves_other_findings_when_pypi_blocked(
    tmp_path, monkeypatch, capsys
):
    repo = tmp_path.resolve()
    (repo / "app.py").write_text(
        "import os\n"
        "import github_repo_metadata_fetcher as ghf\n"
        "def run(user_cmd):\n"
        "    os.system(user_cmd)\n"
        "    return ghf.normalize(user_cmd)\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SKYLOS_JOBS", "1")
    _block_network(monkeypatch)

    out_file = repo / "all.json"
    code = _run_cli(
        monkeypatch,
        [
            str(repo),
            "-a",
            "--gate",
            "--format",
            "json",
            "-o",
            str(out_file),
            "--no-grep-verify",
        ],
    )
    _ = capsys.readouterr()
    data = json.loads(out_file.read_text(encoding="utf-8"))

    assert code == 2
    assert data["gate"]["verdict"] == "incomplete"
    assert any("PyPI" in reason for reason in data["gate"]["reasons"])
    assert data["analysis_summary"]["dependency_imports"]["registry_unreachable"] is True
    assert len(data.get("danger", [])) >= 1


def test_http_exception_and_cross_host_redirect_fail_closed(
    tmp_path, monkeypatch, capsys
):
    repo = tmp_path.resolve()
    target = repo / "fetch.py"
    target.write_text(
        "import github_repo_metadata_fetcher as ghf\nprint(ghf)\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SKYLOS_JOBS", "1")

    # 1) http.client.RemoteDisconnected (not an OSError) must fail closed, not exit 0.
    def _remote_disconnect(*_args, **_kwargs):
        raise http.client.RemoteDisconnected("proxy closed connection")

    monkeypatch.setattr("urllib.request.urlopen", _remote_disconnect)
    out_disconnect = repo / "disconnect.json"
    code = _run_cli(
        monkeypatch,
        [
            str(repo),
            "--ai-defects",
            "--gate",
            "--format",
            "json",
            "-o",
            str(out_disconnect),
            "--no-grep-verify",
        ],
    )
    _ = capsys.readouterr()
    assert code == 2
    assert json.loads(out_disconnect.read_text(encoding="utf-8"))["gate"]["verdict"] == "incomplete"

    # 2) Corporate captive-portal redirect returning HTTP 200 on another host must NOT pass as "exists".
    class _PortalResponse:
        status = 200

        def geturl(self):
            return "https://login.corp.invalid/blocked"

        def close(self):
            return None

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda *_a, **_k: _PortalResponse())
    out_portal = repo / "portal.json"
    code_portal = _run_cli(
        monkeypatch,
        [
            str(repo),
            "--ai-defects",
            "--gate",
            "--format",
            "json",
            "-o",
            str(out_portal),
            "--no-grep-verify",
        ],
    )
    _ = capsys.readouterr()
    assert code_portal == 2
    portal_data = json.loads(out_portal.read_text(encoding="utf-8"))
    assert portal_data["gate"]["verdict"] == "incomplete"
    assert portal_data["analysis_summary"]["dependency_imports"]["registry_unreachable"] is True


def test_unexpected_dependency_scanner_crash_fails_closed(
    tmp_path, monkeypatch, capsys
):
    repo = tmp_path.resolve()
    (repo / "fetch.py").write_text(
        "import github_repo_metadata_fetcher as ghf\nprint(ghf)\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SKYLOS_JOBS", "1")
    monkeypatch.setattr(
        dep,
        "scan_python_dependency_hallucinations",
        lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("unexpected parser crash")),
    )

    out_file = repo / "crash.json"
    code = _run_cli(
        monkeypatch,
        [
            str(repo),
            "--ai-defects",
            "--gate",
            "--format",
            "json",
            "-o",
            str(out_file),
            "--no-grep-verify",
        ],
    )
    _ = capsys.readouterr()
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert code == 2
    assert data["gate"]["verdict"] == "incomplete"
    assert any(
        err.get("kind") == "dependency_hallucination_scan_error"
        for err in data.get("analysis_errors", [])
    )


def test_uncheckable_npm_specs_do_not_falsely_flag_registry_unreachable(tmp_path):
    repo = tmp_path / "workspace_pkg"
    repo.mkdir()
    (repo / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {
                    "local-lib": "file:../local-lib",
                    "ws-pkg": "workspace:*",
                }
            }
        ),
        encoding="utf-8",
    )
    findings = scan_manifest_dependency_hallucinations(
        repo,
        status_checker=lambda *_args: STATUS_UNKNOWN,
    )
    assert list(findings) == []
    assert findings.registry_unreachable is False
    assert findings.registries_unreachable == ()


def test_registry_redirect_handler_blocks_cross_host_and_http_downgrade():
    from skylos.core.dependency_registry_coverage import _RegistryRedirectHandler

    handler = _RegistryRedirectHandler(frozenset({"pypi.org", "registry.npmjs.org"}))
    req = urllib.request.Request("https://pypi.org/simple/demo/")

    same_host = handler.redirect_request(
        req, None, 301, "Moved", {}, "https://pypi.org/simple/demo/index.html"
    )
    assert same_host is not None
    assert same_host.full_url == "https://pypi.org/simple/demo/index.html"

    for bad_url in (
        "https://captive.portal.invalid/login",
        "https://registry.npmjs.org/demo",
        "http://pypi.org/simple/demo/",
    ):
        try:
            handler.redirect_request(req, None, 302, "Found", {}, bad_url)
        except urllib.error.URLError:
            pass
        else:
            raise AssertionError(f"Expected redirect to {bad_url!r} to be rejected")


def test_cli_non_gate_and_concise_exit_2_when_pypi_blocked(
    tmp_path, monkeypatch, capsys
):
    repo = tmp_path.resolve()
    (repo / "fetch.py").write_text(
        "import github_repo_metadata_fetcher as ghf\nprint(ghf)\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SKYLOS_JOBS", "1")
    _block_network(monkeypatch)

    concise_code = _run_cli(
        monkeypatch,
        [
            str(repo),
            "--ai-defects",
            "--format",
            "concise",
            "--no-grep-verify",
        ],
    )
    concise_io = capsys.readouterr()
    assert concise_code == 2
    assert "PyPI" in concise_io.err

    rich_code = _run_cli(
        monkeypatch,
        [
            str(repo),
            "--ai-defects",
            "--no-grep-verify",
        ],
    )
    rich_io = capsys.readouterr()
    assert rich_code == 2
    assert "PyPI" in (rich_io.out + rich_io.err)


def test_verify_diff_preserves_incomplete_when_out_of_range_finding_dropped(
    tmp_path, monkeypatch
):
    from skylos.verify_change import verify_change_diff

    repo = tmp_path.resolve()
    target = repo / "app.py"
    target.write_text(
        "import os\n"
        "def old_func(cmd):\n"
        "    os.system(cmd)\n"
        "\n"
        "import github_repo_metadata_fetcher as ghf\n"
        "def new_func(x):\n"
        "    return ghf.normalize(x)\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SKYLOS_JOBS", "1")
    _block_network(monkeypatch)

    diff_text = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -4,0 +5,3 @@\n"
        "+import github_repo_metadata_fetcher as ghf\n"
        "+def new_func(x):\n"
        "+    return ghf.normalize(x)\n"
    )

    def fake_git(_cwd, args):
        if args[:2] == ["rev-parse", "--show-toplevel"]:
            return str(repo) + "\n"
        if args[:2] == ["rev-parse", "--verify"]:
            return "deadbeef\n"
        if args[0] == "diff":
            return diff_text
        if args[0] == "ls-files":
            return ""
        return None

    payload = verify_change_diff(repo, ref="HEAD", git_runner=fake_git)
    assert payload["findings"] == []
    assert payload["status"] == "incomplete"
    assert payload["coverage"]["state"] == "incomplete"
    assert any(
        check.get("id") == "dependency_registry_verification"
        and check.get("outcome") == "incomplete"
        for check in payload["coverage"]["checks"]
    )
