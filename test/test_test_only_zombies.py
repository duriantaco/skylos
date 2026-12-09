from __future__ import annotations

import json
from pathlib import Path

from skylos.analyzer import analyze


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def test_test_only_findings_require_complete_project_scope(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "pyproject.toml": '[project]\nname = "catalog"\nversion = "0.1.0"\n',
            "app.py": 'from catalog.labels import title\nif __name__ == "__main__":\n    print(title())\n',
            "catalog/labels.py": 'def title():\n    return "spring"\n',
            "catalog/test_labels.py": (
                "from catalog.labels import title\n"
                'def test_title():\n    assert title() == "spring"\n'
            ),
        },
    )
    full = json.loads(analyze(str(tmp_path)))
    partial = json.loads(analyze(str(tmp_path / "catalog")))
    assert full["test_only_dead_code"] == []
    assert partial["test_only_dead_code"] == []
    assert (
        partial["analysis_summary"]["test_only_zombie_analysis"]["status"]
        == "incomplete_scope"
    )


def test_rust_cfg_that_allows_production_use_keeps_helpers_live(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "Cargo.toml": (
                '[package]\nname = "catalog"\nversion = "0.1.0"\n'
                'edition = "2021"\n[features]\ndisplay = []\n'
            ),
            "src/main.rs": """fn label() -> &'static str { "spring" }
fn test_label() -> &'static str { "test" }
#[cfg(any(test, feature = "display"))]
fn display() -> &'static str { label() }
fn main() {
    #[cfg(feature = "display")]
    println!("{}", display());
}
#[cfg(test)]
mod tests {
    #[test]
    fn labels() {
        assert_eq!(super::display(), "spring");
        assert_eq!(super::test_label(), "test");
    }
}
""",
        },
    )
    result = json.loads(analyze(str(tmp_path)))
    assert {item["name"] for item in result["test_only_dead_code"]} == {"test_label"}


def test_rust_custom_library_target_keeps_its_public_api_live(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "Cargo.toml": (
                '[package]\nname = "catalog"\nversion = "0.1.0"\n'
                'edition = "2021"\n[lib]\npath = "engine/catalog.rs"\n'
            ),
            "engine/catalog.rs": """pub fn label() -> &'static str { "spring" }
fn sample() -> &'static str { "test" }
#[cfg(test)]
mod tests {
    #[test]
    fn labels() {
        assert_eq!(super::label(), "spring");
        assert_eq!(super::sample(), "test");
    }
}
""",
        },
    )
    result = json.loads(analyze(str(tmp_path)))
    assert {item["name"] for item in result["test_only_dead_code"]} == {"sample"}


def test_ts_constructor_keeps_its_production_helper_live(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "package.json": '{"name":"catalog","private":true}',
            "src/app.ts": """
export function productionLabel() { return "catalog"; }
export function sampleLabel() { return "sample"; }
class Catalog {
    constructor() { productionLabel(); }
}
new Catalog();
""",
            "tests/labels.test.ts": """
import { productionLabel, sampleLabel } from "../src/app";
expect(productionLabel()).toBe("catalog");
expect(sampleLabel()).toBe("sample");
""",
        },
    )
    result = json.loads(analyze(str(tmp_path)))
    assert {item["name"] for item in result["test_only_dead_code"]} == {"sampleLabel"}


def test_python_app_zombie_cascade_vs_library_safe(tmp_path: Path):
    app = tmp_path / "app"
    _write_files(
        app,
        {
            "app.py": """from services import live_service

def main():
    return live_service()

if __name__ == "__main__":
    main()
""",
            "services.py": """def live_service():
    return 1

def legacy_checkout():
    return _legacy_tax(100)

def _legacy_tax(amount):
    return amount * 0.1
""",
            "tests/test_legacy.py": """from services import legacy_checkout, live_service

def test_all():
    assert live_service() == 1
    assert legacy_checkout() == 10.0
""",
        },
    )
    rep = json.loads(analyze(str(app), enable_danger=False, enable_quality=False))
    zombies = {z["name"]: z for z in rep.get("test_only_dead_code", [])}
    assert "legacy_checkout" in zombies
    assert "_legacy_tax" in zombies
    assert "live_service" not in zombies
    assert zombies["legacy_checkout"]["cascade_count"] == 2
    assert "tests/test_legacy.py" in zombies["legacy_checkout"]["pinning_tests"]

    lib = tmp_path / "mylib"
    _write_files(
        lib,
        {
            "pyproject.toml": '[build-system]\nrequires = ["setuptools"]\n[project]\nname = "mylib"\nversion = "0.1.0"\n',
            "mylib/__init__.py": 'from .core import public_api\n__all__ = ["public_api"]\n',
            "mylib/core.py": """def public_api(x):
    return x + 1

def _internal_zombie(x):
    return x * 2
""",
            "tests/test_core.py": """from mylib.core import public_api, _internal_zombie

def test_core():
    assert public_api(1) == 2
    assert _internal_zombie(2) == 4
""",
        },
    )
    lib_rep = json.loads(analyze(str(lib), enable_danger=False, enable_quality=False))
    lib_zombies = {z["name"] for z in lib_rep.get("test_only_dead_code", [])}
    assert "public_api" not in lib_zombies
    assert "_internal_zombie" in lib_zombies


def test_go_internal_zombie_vs_public_library(tmp_path: Path):
    app = tmp_path / "goapp"
    _write_files(
        app,
        {
            "go.mod": "module example.com/goapp\n\ngo 1.22\n",
            "cmd/app/main.go": """package main

import "example.com/goapp/internal/calc"

func main() {
    _ = calc.Live()
}
""",
            "internal/calc/calc.go": """package calc

func Live() int { return 1 }

func legacyFlow() int {
    return legacyLeaf()
}

func legacyLeaf() int { return 42 }
func OptionalAPI() int { return 7 }
""",
            "internal/calc/calc_test.go": """package calc

import "testing"

func TestLegacy(t *testing.T) {
    if legacyFlow() != 42 || OptionalAPI() != 7 {
        t.Fatal("bad")
    }
}
""",
        },
    )
    rep = json.loads(analyze(str(app), enable_danger=False, enable_quality=False))
    zombies = {z["name"]: z for z in rep.get("test_only_dead_code", [])}
    assert "legacyFlow" in zombies
    assert "legacyLeaf" in zombies
    assert "Live" not in zombies
    assert "OptionalAPI" not in zombies
    assert zombies["legacyFlow"]["cascade_count"] == 2

    lib = tmp_path / "golib"
    _write_files(
        lib,
        {
            "go.mod": "module example.com/golib\n\ngo 1.22\n",
            "lib.go": """package golib

func PublicAPI() int { return 7 }
""",
            "lib_test.go": """package golib

import "testing"

func TestPublicAPI(t *testing.T) {
    if PublicAPI() != 7 {
        t.Fatal("bad")
    }
}
""",
        },
    )
    lib_rep = json.loads(analyze(str(lib), enable_danger=False, enable_quality=False))
    assert not lib_rep.get("test_only_dead_code")


def test_ts_and_rust_zombies_vs_libraries(tmp_path: Path):
    ts_app = tmp_path / "tsapp"
    _write_files(
        ts_app,
        {
            "package.json": '{"name": "tsapp", "private": true}\n',
            "src/server.ts": """import { liveRoute } from "./routes";
app.get("/ok", liveRoute);
""",
            "src/routes.ts": """export function liveRoute() { return "ok"; }
export function oldMigration() { return oldStep(); }
function oldStep() { return 1; }
""",
            "tests/routes.test.ts": """import { oldMigration } from "../src/routes";
expect(oldMigration()).toBe(1);
""",
        },
    )
    rep = json.loads(analyze(str(ts_app), enable_danger=False, enable_quality=False))
    ts_zombies = {z["name"]: z for z in rep.get("test_only_dead_code", [])}
    assert "oldMigration" in ts_zombies
    assert "oldStep" in ts_zombies
    assert "liveRoute" not in ts_zombies

    ts_lib = tmp_path / "tslib"
    _write_files(
        ts_lib,
        {
            "package.json": '{"name": "tslib", "exports": {".": "./src/index.ts"}}\n',
            "src/index.ts": "export function pubHelper(x: number) { return x + 1; }\n",
            "tests/index.test.ts": 'import { pubHelper } from "../src/index"; pubHelper(1);\n',
        },
    )
    lib_rep = json.loads(
        analyze(str(ts_lib), enable_danger=False, enable_quality=False)
    )
    assert not lib_rep.get("test_only_dead_code")

    rs_app = tmp_path / "rsapp"
    _write_files(
        rs_app,
        {
            "Cargo.toml": '[package]\nname = "rsapp"\nversion = "0.1.0"\nedition = "2021"\n',
            "src/main.rs": """fn main() {
    let _ = live_fn();
}

fn live_fn() -> i32 { 1 }

fn legacy_fn() -> i32 {
    legacy_inner()
}

fn legacy_inner() -> i32 { 2 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_legacy() {
        assert_eq!(legacy_fn(), 2);
    }
}
""",
        },
    )
    rs_rep = json.loads(analyze(str(rs_app), enable_danger=False, enable_quality=False))
    rs_zombies = {z["name"]: z for z in rs_rep.get("test_only_dead_code", [])}
    assert "legacy_fn" in rs_zombies
    assert "legacy_inner" in rs_zombies
    assert "live_fn" not in rs_zombies
    assert rs_zombies["legacy_fn"]["cascade_count"] == 2

    rs_lib = tmp_path / "rslib"
    _write_files(
        rs_lib,
        {
            "Cargo.toml": '[package]\nname = "rslib"\nversion = "0.1.0"\nedition = "2021"\n',
            "src/lib.rs": """pub fn exported_fn() -> i32 { 1 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_exported() {
        assert_eq!(exported_fn(), 1);
    }
}
""",
        },
    )
    rs_lib_rep = json.loads(
        analyze(str(rs_lib), enable_danger=False, enable_quality=False)
    )
    assert not rs_lib_rep.get("test_only_dead_code")


def test_class_method_zombies_and_rust_standalone_test_attr(tmp_path: Path):
    py_app = tmp_path / "py_cls"
    _write_files(
        py_app,
        {
            "app.py": """from dataclasses import dataclass

@dataclass
class Billing:
    rate: int = 1

    def active_total(self, n):
        return getattr(self, "rate", 1) * n

    def deprecated_discount(self, n):
        return n * 0.5

def main():
    return Billing().active_total(10)

if __name__ == "__main__":
    main()
""",
            "tests/test_billing.py": """from app import Billing

def test_old_discount():
    assert Billing().deprecated_discount(10) == 5.0
""",
        },
    )
    py_rep = json.loads(analyze(str(py_app), enable_danger=False, enable_quality=False))
    py_names = {z["name"] for z in py_rep.get("test_only_dead_code", [])}
    assert "Billing.deprecated_discount" in py_names
    assert "Billing.active_total" not in py_names

    rs_app = tmp_path / "rs_standalone"
    _write_files(
        rs_app,
        {
            "Cargo.toml": '[package]\nname = "rsstandalone"\nversion = "0.1.0"\nedition = "2021"\n',
            "src/main.rs": """fn main() {
    let _ = keep_me();
}

fn keep_me() -> i32 { 1 }
fn orphan_helper() -> i32 { 2 }

#[test]
fn standalone_unit_test() {
    assert_eq!(orphan_helper(), 2);
}
""",
        },
    )
    rs_rep = json.loads(analyze(str(rs_app), enable_danger=False, enable_quality=False))
    rs_names = {z["name"] for z in rs_rep.get("test_only_dead_code", [])}
    assert "orphan_helper" in rs_names
    assert "keep_me" not in rs_names


def test_rust_cfg_field_nested_cfg_not_test_and_long_trait_where(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "Cargo.toml": '[package]\nname = "rsedge"\nversion = "0.1.0"\nedition = "2021"\n',
            "src/lib.rs": """pub struct Sink {
    pub active: bool,
    #[cfg(test)]
    hooks: Option<u32>,
}

impl Sink {
    pub fn run(&self) -> i32 {
        self.live_helper()
    }

    fn live_helper(&self) -> i32 {
        prod_only_helper()
    }
}

#[cfg(not(test))]
fn prod_only_helper() -> i32 {
    42
}

pub(crate) trait LongDatabase: Sized + Send + Sync + 'static
where
    Self: Clone + Default + PartialEq + Eq + std::fmt::Debug,
    String: From<i32> + AsRef<str> + Send + Sync + 'static,
    Vec<u8>: Send + Sync + Clone + Default + 'static,
    Option<String>: Send + Sync + Clone + Default + 'static,
{
    fn add_session(&self) -> i32 {
        1
    }
}

fn dead_only_in_feature_tests() -> i32 {
    99
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    struct TestFixture {
        val: i32,
    }

    fn make_fixture() -> TestFixture {
        TestFixture { val: dead_only_in_feature_tests() }
    }

    #[test]
    fn checks_helpers() {
        let s = Sink { active: true, hooks: None };
        assert_eq!(s.live_helper(), 42);
        assert_eq!(make_fixture().val, 99);
    }
}
""",
        },
    )
    rep = json.loads(analyze(str(tmp_path), enable_danger=False, enable_quality=False))
    names = {z["name"] for z in rep.get("test_only_dead_code", [])}
    assert "dead_only_in_feature_tests" in names, (
        f"nested cfg(all(test, ...)) must still pin zombies: {names}"
    )
    assert "live_helper" not in names, (
        f"#[cfg(test)] on struct field must NOT mask impl Sink: {names}"
    )
    assert "prod_only_helper" not in names, f"#[cfg(not(test))] is prod code: {names}"
    assert "add_session" not in names, (
        f"long-where trait method must be preserved: {names}"
    )
    assert "TestFixture" not in names and "make_fixture" not in names, (
        f"items inside cfg(all(test,...)) mod are tests: {names}"
    )


def test_rust_workspace_per_crate_library_vs_binary_zombies(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "Cargo.toml": '[workspace]\nmembers = ["crates/common", "crates/cli"]\n',
            "crates/common/Cargo.toml": '[package]\nname = "common"\nversion = "0.1.0"\nedition = "2021"\n',
            "crates/common/src/lib.rs": """pub fn public_lib_api() -> i32 { 1 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t() { assert_eq!(public_lib_api(), 1); }
}
""",
            "crates/cli/Cargo.toml": '[package]\nname = "cli"\nversion = "0.1.0"\nedition = "2021"\n',
            "crates/cli/src/main.rs": """mod util;
fn main() {
    let _ = util::live_cli();
}
""",
            "crates/cli/src/util.rs": """pub fn live_cli() -> i32 { 2 }
pub fn dead_cli_pub_helper() -> i32 { 3 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t() { assert_eq!(dead_cli_pub_helper(), 3); }
}
""",
        },
    )
    rep = json.loads(analyze(str(tmp_path), enable_danger=False, enable_quality=False))
    names = {z["name"] for z in rep.get("test_only_dead_code", [])}
    assert "dead_cli_pub_helper" in names, (
        f"pub fn in pure binary crate should be caught: {names}"
    )
    assert "public_lib_api" not in names, (
        f"pub fn in sibling library crate must be preserved: {names}"
    )
    assert "live_cli" not in names
