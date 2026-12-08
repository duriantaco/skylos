import json
from pathlib import Path
import subprocess

import pytest

from skylos.analyzer import analyze
from skylos.rules.quality.cargo_dependencies import scan_cargo_dependencies


def _write(root, relative, text):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _package(root, name, manifest=""):
    _write(
        root,
        "Cargo.toml",
        f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n'
        + manifest,
    )


def _workspace(root, *members):
    workspace_members = ", ".join(f'"{name}"' for name in members)
    _write(
        root,
        "Cargo.toml",
        f'[workspace]\nresolver = "2"\nmembers = [{workspace_members}]\n',
    )


def _scan(root, **kwargs):
    result = json.loads(analyze(str(root), conf=40, **kwargs))
    assert not result.get("analysis_errors")
    return result


def _dependencies(quality):
    return {finding["name"] for finding in quality if finding["rule_id"] == "SKY-U005"}


def test_cargo_keeps_dependency_used_in_shared_path_module(tmp_path):
    _workspace(tmp_path, "app", "art")
    _package(tmp_path / "art", "art")
    _write(tmp_path, "art/src/lib.rs", "pub fn render() {}\n")
    _package(
        tmp_path / "app",
        "app",
        '[dependencies]\nart = { path = "../art" }\nunused_dep = "1"\n',
    )
    _write(
        tmp_path,
        "app/src/main.rs",
        '#[path = "../../shared.rs"]\nmod shared;\n'
        "fn main() { shared::render(); }\n",
    )
    _write(tmp_path, "shared.rs", "pub fn render() { art::render(); }\n")

    assert _dependencies(scan_cargo_dependencies(tmp_path)) == {"unused_dep"}
    quality = _scan(tmp_path, enable_quality=True, enable_dead_code=False)["quality"]
    assert _dependencies(quality) == {"unused_dep"}


def test_cargo_respects_excluded_packages_and_unseen_modules(tmp_path):
    _workspace(tmp_path, "app", "healthy", "excluded")
    _package(tmp_path / "app", "app", '[dependencies]\npossibly_used = "1"\n')
    _package(tmp_path / "healthy", "healthy", '[dependencies]\nunused_dep = "1"\n')
    _package(tmp_path / "excluded", "excluded", '[dependencies]\nhidden_dep = "1"\n')
    _write(
        tmp_path,
        "app/src/main.rs",
        '#[path = "../../excluded/shared.rs"]\nmod shared;\n'
        "fn main() { shared::render(); }\n",
    )
    _write(tmp_path, "healthy/src/main.rs", "fn main() {}\n")
    _write(tmp_path, "excluded/src/main.rs", "fn main() {}\n")
    _write(tmp_path, "excluded/shared.rs", "pub fn render() { possibly_used::render(); }\n")

    result = _scan(tmp_path, enable_quality=True, exclude_folders=["excluded"])
    assert _dependencies(result["quality"]) == {"unused_dep"}


def test_cargo_dependency_findings_require_a_whole_project_scan(tmp_path):
    _package(tmp_path, "app", '[dependencies]\nunused_dep = "1"\n')
    _write(tmp_path, "pyproject.toml", "[tool.skylos]\n")
    source = _write(tmp_path, "src/main.rs", "fn main() {}\n")
    assert _dependencies(_scan(tmp_path, enable_quality=True)["quality"]) == {"unused_dep"}
    for target in (source, source.parent):
        result = _scan(target, enable_quality=True)
        assert not _dependencies(result.get("quality", []))

    for args in (
        ("init", "-q"),
        ("add", "--", "Cargo.toml", "pyproject.toml", "src/main.rs"),
        (
            "-c", "user.name=fixture", "-c", "user.email=fixture@example.com",
            "-c", "commit.gpgsign=false", "commit", "-qm", "initial",
        ),
    ):
        subprocess.run(["git", *args], cwd=tmp_path, check=True)
    source.write_text("fn main() { let _value = 1; }\n", encoding="utf-8")
    result = _scan(tmp_path, enable_quality=True, changed_files=[str(source)])
    assert not _dependencies(result.get("quality", []))


@pytest.mark.parametrize(
    "entry",
    [
        '#[cfg_attr(feature = "alt", path = "alternate.rs")]\n'
        "mod selected;\nfn main() { selected::render(); }\n",
        '#[cfg_attr(feature = "alt", cfg_attr(unix, path = "alternate.rs"))]\n'
        "mod selected;\nfn main() { selected::render(); }\n",
        'fn main() { #[path = "alternate.rs"] mod selected; selected::render(); }\n',
    ],
)
def test_orphan_scan_abstains_when_package_has_unmodeled_file_module(tmp_path, entry):
    _workspace(tmp_path, "app", "healthy")
    _package(tmp_path / "app", "app", "[features]\nalt = []\n")
    _package(tmp_path / "healthy", "healthy")
    _write(tmp_path, "app/src/main.rs", entry)
    _write(tmp_path, "app/src/selected.rs", "pub fn render() {}\n")
    _write(tmp_path, "app/src/alternate.rs", "pub fn render() {}\n")
    _write(tmp_path, "healthy/src/main.rs", "fn main() {}\n")
    _write(tmp_path, "healthy/src/unwired.rs", "pub fn orphan() {}\n")

    result = _scan(tmp_path)
    assert {
        Path(item["file"]).relative_to(tmp_path)
        for item in result["unused_files"]
        if item["rule_id"] == "SKY-E003"
    } == {Path("healthy/src/unwired.rs")}


def test_rust_const_name_checks_respect_the_pattern_scope(tmp_path):
    _package(tmp_path, "app")
    _write(
        tmp_path,
        "src/main.rs",
        "mod elsewhere { const draw: u8 = 9; }\n"
        "const SIZE: u8 = 2;\n"
        "fn draw() -> u8 { 1 }\n"
        "fn render(draw: u8) -> u8 { match draw { SIZE => 1, _ => draw } }\n"
        "fn main() { render(0); }\n",
    )

    result = _scan(tmp_path)
    assert {item["simple_name"] for item in result["unused_functions"]} == {"draw"}
    assert "SIZE" not in {item["simple_name"] for item in result.get("unused_variables", [])}
