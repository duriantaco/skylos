"""Release artefact checks shared by publish.yml and dist-check.yml."""

from __future__ import annotations

import importlib.util
import io
import json
import struct
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
RELEASE = REPO / "tools" / "release"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, RELEASE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


bgw = _load("build_go_wheels")
bd = _load("build_dist")


# Minimal executable headers for each GOOS/GOARCH the release builds.
def _elf(machine):
    header = bytearray(64)
    header[:4] = b"\x7fELF"
    header[4], header[5] = 2, 1
    struct.pack_into("<H", header, 18, machine)
    return bytes(header)


def _macho(cpu):
    return b"\xcf\xfa\xed\xfe" + struct.pack("<I", cpu) + bytes(24)


def _pe(machine):
    data = bytearray(0x100)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, machine)
    return bytes(data)


BINARIES = {
    "linux/amd64": _elf(0x3E),
    "linux/arm64": _elf(0xB7),
    "darwin/amd64": _macho(0x01000007),
    "darwin/arm64": _macho(0x0100000C),
    "windows/amd64": _pe(0x8664),
    "windows/arm64": _pe(0xAA64),
}


def _pure_wheel(dist: Path, *, with_engine=False) -> Path:
    path = dist / "skylos-9.9.9-py3-none-any.whl"
    files = {
        "skylos/__init__.py": b"__version__ = '9.9.9'\n",
        "skylos-9.9.9.dist-info/METADATA": b"Name: skylos\nVersion: 9.9.9\n",
        "skylos-9.9.9.dist-info/WHEEL": (
            b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n"
        ),
    }
    if with_engine:
        files["skylos/engines/go/skylos-go"] = BINARIES["linux/amd64"]
    record = "".join(
        f"{name},{bgw._record_hash(data)},{len(data)}\n" for name, data in files.items()
    ) + "skylos-9.9.9.dist-info/RECORD,,\n"
    with zipfile.ZipFile(path, "w") as wheel:
        for name, data in files.items():
            wheel.writestr(name, data)
        wheel.writestr("skylos-9.9.9.dist-info/RECORD", record)
    return path


def _sdist(dist: Path, *, with_engine=False) -> Path:
    path = dist / "skylos-9.9.9.tar.gz"
    with tarfile.open(path, "w:gz") as sdist:
        names = ["skylos-9.9.9/pyproject.toml"]
        if with_engine:
            names.append("skylos-9.9.9/skylos/engines/go/skylos-go")
        for name in names:
            info = tarfile.TarInfo(name)
            info.size = 3
            sdist.addfile(info, io.BytesIO(b"abc"))
    return path


def _dist(tmp_path, *, binaries=None, skip=(), pure_engine=False, sdist_engine=False):
    dist = tmp_path / "dist"
    dist.mkdir()
    pure = _pure_wheel(dist, with_engine=pure_engine)
    _sdist(dist, with_engine=sdist_engine)
    binaries = {**BINARIES, **(binaries or {})}
    for target in bgw.default_targets("go1.22.12"):
        if target.label in skip:
            continue
        engine = tmp_path / f"engine-{target.goos}-{target.goarch}"
        engine.write_bytes(binaries[target.label])  # skylos: ignore[SKY-D324] pytest fixture under tmp_path
        bgw.make_platform_wheel(pure, engine, target, dist)
    return dist


def test_complete_dist_verifies(tmp_path):
    lines = bd.verify(_dist(tmp_path))

    assert len(lines) == 8
    assert all(line.startswith("ok  ") for line in lines)
    assert any("(linux/amd64 engine)" in line for line in lines)
    assert any("(windows/arm64 engine)" in line for line in lines)
    assert lines[-1].endswith("(no engine binary)")


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        # A darwin/arm64 wheel carrying the x86_64 engine.
        ({"binaries": {"darwin/arm64": BINARIES["darwin/amd64"]}}, "expected ('Mach-O', 'arm64')"),
        # A Linux wheel carrying a Windows binary.
        ({"binaries": {"linux/amd64": BINARIES["windows/amd64"]}}, "expected ('ELF', 'x86_64')"),
        ({"binaries": {"windows/amd64": b"not a binary"}}, "is not an executable"),
        ({"skip": ("windows/arm64",)}, "no platform wheel for windows/arm64"),
        ({"pure_engine": True}, "the pure wheel must not contain a Go engine"),
        ({"sdist_engine": True}, "the sdist must not contain"),
    ],
)
def test_broken_dist_is_rejected_with_the_reason(tmp_path, kwargs, message):
    with pytest.raises(bd.DistError) as raised:
        bd.verify(_dist(tmp_path, **kwargs))
    assert message in str(raised.value)


def test_tampered_wheel_fails_its_record_check(tmp_path):
    dist = _dist(tmp_path)
    wheel = next(dist.glob("*win_amd64.whl"))
    with zipfile.ZipFile(wheel) as source:
        members = {name: source.read(name) for name in source.namelist()}
    members["skylos/__init__.py"] = b"tampered = True\n"
    with zipfile.ZipFile(wheel, "w") as target:
        for name, data in members.items():
            target.writestr(name, data)

    with pytest.raises(bd.DistError, match="RECORD does not match skylos/__init__.py"):
        bd.verify(dist)


@pytest.mark.parametrize(
    ("tags", "target"),
    [
        (["manylinux_2_17_x86_64", "manylinux2014_x86_64", "musllinux_1_1_x86_64"], "linux/amd64"),
        (["manylinux_2_17_aarch64", "manylinux2014_aarch64"], "linux/arm64"),
        (["macosx_10_15_x86_64"], "darwin/amd64"),
        (["macosx_11_0_arm64"], "darwin/arm64"),
        (["win_amd64"], "windows/amd64"),
        (["win_arm64"], "windows/arm64"),
    ],
)
def test_platform_tags_name_one_target(tags, target):
    assert bd.target_for_tags(tags) == target


def test_mixed_platform_tags_are_rejected():
    with pytest.raises(bd.DistError):
        bd.target_for_tags(["manylinux2014_x86_64", "win_amd64"])


def test_cli_reports_a_broken_dist_with_exit_one(tmp_path, capsys):
    dist = _dist(tmp_path, skip=("linux/arm64",))
    assert bd.main(["verify", "--dist", str(dist)]) == 1
    assert "no platform wheel for linux/arm64" in capsys.readouterr().err


# --- workflows --------------------------------------------------------------


def _workflow(name):
    return yaml.safe_load((REPO / ".github" / "workflows" / name).read_text(encoding="utf-8"))


def _on(workflow):
    return workflow.get("on", workflow.get(True))


def _steps(job):
    return [step.get("run", "") or step.get("uses", "") for step in job["steps"]]


def test_dist_check_runs_on_packaging_pull_requests_without_secrets():
    workflow = _workflow("dist-check.yml")
    paths = _on(workflow)["pull_request"]["paths"]
    for path in (
        ".github/workflows/publish.yml",
        ".github/workflows/dist-check.yml",
        "tools/release/**",
        "pyproject.toml",
        "MANIFEST.in",
        "skylos/engines/go/**",
    ):
        assert path in paths
    assert workflow["permissions"] == {"contents": "read"}
    text = (REPO / ".github" / "workflows" / "dist-check.yml").read_text(encoding="utf-8")
    assert "secrets." not in text
    assert "twine upload" not in text
    assert "id-token" not in text


def test_dist_check_and_publish_share_the_build_script():
    check = _workflow("dist-check.yml")
    publish = _workflow("publish.yml")
    build = check["jobs"]["build"]
    names = [step.get("name") for step in build["steps"]]
    assert names.index("Set up Go") < names.index("Build sdist and wheels")
    assert names.index("Build sdist and wheels") < names.index("Smoke test the bundled Go engine")
    check_runs = "\n".join(_steps(build))
    assert "python tools/release/build_dist.py build --out dist" in check_runs
    assert "python tools/release/build_dist.py smoke --dist dist" in check_runs
    assert "twine check dist/*" in check_runs

    publish_steps = publish["jobs"]["build"]["steps"]
    publish_names = [step.get("name") for step in publish_steps]
    publish_runs = "\n".join(_steps(publish["jobs"]["build"]))
    assert "python tools/release/build_dist.py build --out dist" in publish_runs
    assert "python tools/release/build_dist.py smoke --dist dist" in publish_runs
    assert (
        publish_names.index("Set up Go")
        < publish_names.index("Build sdist and wheels")
        < publish_names.index("Smoke test the bundled Go engine")
        < publish_names.index("Check dist contents")
    )
    # Keep fresh release builds aligned with PR checks and preserve the Go
    # version for historical tags whose published wheels used older macOS tags.
    check_go = next(step for step in build["steps"] if step.get("name") == "Set up Go")
    publish_go = next(step for step in publish_steps if step.get("name") == "Set up Go")
    historical_go = next(
        step for step in publish_steps if step.get("name") == "Set up Go for historical tags"
    )
    assert check_go["uses"] == publish_go["uses"] == historical_go["uses"]
    version_file = check_go["with"]["go-version-file"]
    assert version_file == publish_go["with"]["go-version-file"] == "tools/release/go-version.txt"
    assert (REPO / version_file).read_text(encoding="utf-8").strip()
    assert publish_go["if"] == f"hashFiles('{version_file}') != ''"
    assert historical_go["if"] == f"hashFiles('{version_file}') == ''"
    assert historical_go["with"]["go-version"] == "1.22.12"
    assert publish_names.index("Set up Go for historical tags") < publish_names.index("Build sdist and wheels")


def test_dist_check_installs_the_wheels_on_macos_and_windows():
    install = _workflow("dist-check.yml")["jobs"]["install"]
    assert install["needs"] == "build"
    assert install["strategy"]["matrix"]["os"] == ["macos-latest", "windows-latest"]
    assert "python tools/release/build_dist.py smoke --dist dist" in "\n".join(_steps(install))


def test_every_action_in_dist_check_is_pinned_to_a_commit():
    for job in _workflow("dist-check.yml")["jobs"].values():
        for step in job["steps"]:
            if "uses" in step:
                ref = step["uses"].split("@", 1)[1]
                assert len(ref) == 40 and all(c in "0123456789abcdef" for c in ref)


def test_dist_check_passes_the_skylos_actions_audit():
    from skylos.rules.config.cicd.github_actions import scan_github_actions_file

    path = REPO / ".github" / "workflows" / "dist-check.yml"
    assert scan_github_actions_file(str(path), root=str(REPO)) == []


def test_smoke_env_strips_pythonpath_and_pythonhome(monkeypatch):
    monkeypatch.setenv("PYTHONPATH", "/some/source/checkout")
    monkeypatch.setenv("PYTHONHOME", "/some/python")
    env = bd._smoke_env("/tmp/smoke-scratch")
    assert "PYTHONPATH" not in env
    assert "PYTHONHOME" not in env
    assert env["SKYLOS_NO_UPDATE_CHECK"] == "1"
    assert env["HOME"] == "/tmp/smoke-scratch"


@pytest.fixture
def smoke_payload():
    return {
        "analysis_errors": [],
        "definitions": {
            "SmokeApp": {"name": "SmokeApp", "file": "SmokeApp.java"},
            "smokePhpEntry": {"name": "smokePhpEntry", "file": "smoke.php"},
            "smoke_rust_entry": {"name": "smoke_rust_entry", "file": "lib.rs"},
        },
        "unused_functions": [
            {"name": "app.unused_release_smoke_helper", "file": "app.py"},
            {"name": "unusedGoSmokeHelper", "file": "main.go"},
            {"name": "unusedTsSmokeHelper", "file": "app.ts"},
        ],
        "danger": [{"rule_id": "SKY-D211", "file": "app.py"}],
    }


def _mock_smoke_cli(monkeypatch, payload, *, gate_exit=1, gate_verdict="failed"):
    def run(command, **kwargs):
        if "--gate" not in command:
            return subprocess.CompletedProcess(command, 0, json.dumps(payload), "")
        report = {"gate": {"verdict": gate_verdict, "exit_code": gate_exit}}
        return subprocess.CompletedProcess(command, gate_exit, json.dumps(report), "")

    monkeypatch.setattr(bd.subprocess, "run", run)


def test_smoke_cli_scan_verifies_languages_security_and_gate_exit(
    tmp_path, monkeypatch, smoke_payload
):
    _mock_smoke_cli(monkeypatch, smoke_payload)
    summary = bd.smoke_cli_scan(
        tmp_path / "skylos", tmp_path, env=bd._smoke_env(str(tmp_path))
    )
    fixture = tmp_path / "smoke-fixture"
    assert {file.name for file in fixture.iterdir()} == {
        "app.py",
        "go.mod",
        "main.go",
        "app.ts",
        "SmokeApp.java",
        "smoke.php",
        "lib.rs",
    }
    assert set(summary["unused_functions"]) == {
        "app.unused_release_smoke_helper",
        "unusedGoSmokeHelper",
        "unusedTsSmokeHelper",
    }
    assert summary["danger_rules"] == ["SKY-D211"]
    assert summary["gate_exit_code"] == 1


@pytest.mark.parametrize(
    ("symbol", "filename"),
    [
        ("SmokeApp", "SmokeApp.java"),
        ("smokePhpEntry", "smoke.php"),
        ("smoke_rust_entry", "lib.rs"),
    ],
)
def test_smoke_cli_scan_rejects_missing_parser_definitions(
    tmp_path, monkeypatch, smoke_payload, symbol, filename
):
    del smoke_payload["definitions"][symbol]
    _mock_smoke_cli(monkeypatch, smoke_payload)
    with pytest.raises(bd.DistError, match=f"{filename}: {symbol}"):
        bd.smoke_cli_scan(tmp_path / "skylos", tmp_path, env={})


@pytest.mark.parametrize(
    "symbol",
    ("app.unused_release_smoke_helper", "unusedGoSmokeHelper", "unusedTsSmokeHelper"),
)
def test_smoke_cli_scan_rejects_missing_unused_functions(
    tmp_path, monkeypatch, smoke_payload, symbol
):
    smoke_payload["unused_functions"] = [
        finding
        for finding in smoke_payload["unused_functions"]
        if finding["name"] != symbol
    ]
    _mock_smoke_cli(monkeypatch, smoke_payload)
    with pytest.raises(bd.DistError, match=symbol.rsplit(".", 1)[-1]):
        bd.smoke_cli_scan(tmp_path / "skylos", tmp_path, env={})


@pytest.mark.parametrize(
    ("bucket", "findings", "expected_error"),
    [
        ("analysis_errors", [{"kind": "import_error"}], "analysis errors"),
        ("danger", [], "SKY-D211"),
        ("danger", [{"rule_id": "SKY-D211", "file": "main.go"}], "SKY-D211"),
    ],
)
def test_smoke_cli_scan_rejects_invalid_scan_findings(
    tmp_path, monkeypatch, smoke_payload, bucket, findings, expected_error
):
    smoke_payload[bucket] = findings
    _mock_smoke_cli(monkeypatch, smoke_payload)
    with pytest.raises(bd.DistError, match=expected_error):
        bd.smoke_cli_scan(tmp_path / "skylos", tmp_path, env={})


@pytest.mark.parametrize(
    ("gate_exit", "verdict", "expected_error"),
    [(0, "passed", "expected exit code 1"), (1, "incomplete", "blocking verdict")],
)
def test_smoke_cli_scan_requires_gate_failure(
    tmp_path, monkeypatch, smoke_payload, gate_exit, verdict, expected_error
):
    _mock_smoke_cli(monkeypatch, smoke_payload, gate_exit=gate_exit, gate_verdict=verdict)
    with pytest.raises(bd.DistError, match=expected_error):
        bd.smoke_cli_scan(tmp_path / "skylos", tmp_path, env={})


def test_smoke_python_fixture_reports_a_blocking_security_finding(tmp_path):
    (tmp_path / "app.py").write_text(bd._SMOKE_PY_SOURCE, encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from skylos.entry import main; raise SystemExit(main())",
            str(tmp_path),
            "--danger",
            "--no-grep-verify",
            "--format",
            "json",
            "--gate",
        ],
        cwd=REPO,
        env=bd._smoke_env(str(tmp_path)),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1, result.stderr
    payload = json.loads(result.stdout)
    assert not payload["analysis_errors"]
    assert any(
        finding["rule_id"] == "SKY-D211" and Path(finding["file"]).name == "app.py"
        for finding in payload["danger"]
    )
    assert payload["gate"]["verdict"] == "failed"


def test_smoke_env_strips_skylos_overrides_and_sets_utf8(monkeypatch):
    monkeypatch.setenv("SKYLOS_GO_BIN", "/custom/go")
    monkeypatch.setenv("SKYLOS_DIFF_BASE", "origin/main")
    monkeypatch.setenv("XDG_CONFIG_HOME", "/tmp/xdg")
    env = bd._smoke_env("/tmp/scratch")
    assert "SKYLOS_GO_BIN" not in env
    assert "SKYLOS_DIFF_BASE" not in env
    assert "XDG_CONFIG_HOME" not in env
    assert env["SKYLOS_NO_UPDATE_CHECK"] == "1"
    assert env["PYTHONUTF8"] == "1"


def test_smoke_cli_scan_accepts_namespaced_rust_definition_and_rejects_incomplete_coverage(
    tmp_path, monkeypatch, smoke_payload
):
    # Rust namespaces lib.rs under TMPDIR segments containing `/src/`.
    smoke_payload["definitions"]["smoke_rust_entry"]["name"] = "nested.smoke_rust_entry"
    _mock_smoke_cli(monkeypatch, smoke_payload)
    summary = bd.smoke_cli_scan(tmp_path / "skylos", tmp_path, env={})
    assert summary["gate_exit_code"] == 1

    smoke_payload["analysis_summary"] = {
        "analysis_coverage": {"status": "incomplete", "incomplete_languages": ["go"]}
    }
    _mock_smoke_cli(monkeypatch, smoke_payload)
    with pytest.raises(bd.DistError, match="incomplete coverage"):
        bd.smoke_cli_scan(tmp_path / "skylos", tmp_path, env={})


def test_file_worker_accepts_uppercase_python_suffix(tmp_path):
    from skylos.analysis.file_worker import _process_file_worker

    upper = tmp_path / "APP.PY"
    upper.write_text("def unused_upper():\n    return 1\n", encoding="utf-8")
    out = _process_file_worker(
        upper,
        "APP",
        enable_quality_rules=False,
        enable_danger_rules=False,
        project_root=tmp_path,
    )
    assert out is not None
    defs = out[0]
    assert any(getattr(d, "name", "").endswith("unused_upper") for d in defs)
