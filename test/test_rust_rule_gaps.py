from __future__ import annotations

import json
from textwrap import dedent

from skylos.analyzer import analyze
from skylos.rules.quality.cargo_dependencies import scan_cargo_dependencies
from skylos.visitors.languages.rust import scan_rust_file


def _scan_rs(tmp_path, code: str, filename: str = "src/lib.rs", config: dict | None = None):
    path = tmp_path / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(code).lstrip())
    return scan_rust_file(str(path), config or {})


def test_rust_quality_metrics_flags_and_exemptions(tmp_path):
    branches = "\n".join(f"    if x == {i} {{ acc += {i}; }}" for i in range(12))
    long_lines = "\n".join(f"    let v{i} = {i};" for i in range(55))
    code = f"""
    pub fn complex_and_long(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32, x: i32) -> i32 {{
        let mut acc = a + b + c + d + e + f;
        if a > 0 {{
            if b > 0 {{
                if c > 0 {{
                    if d > 0 {{
                        if e > 0 {{
                            acc += 1;
                        }}
                    }}
                }}
            }}
        }}
    {branches}
    {long_lines}
        acc
    }}

    trait ManyArgs {{
        fn run(&self, a: i32, b: i32, c: i32, d: i32, e: i32, f: i32);
    }}
    struct S;
    impl ManyArgs for S {{
        fn run(&self, a: i32, b: i32, c: i32, d: i32, e: i32, f: i32) {{
            let _ = a + b + c + d + e + f;
        }}
    }}

    #[test]
    fn huge_test(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32) {{
    {long_lines}
        let _ = a + b + c + d + e + f;
    }}
    """
    quality = _scan_rs(tmp_path, code)[6]
    by_name: dict[str, set[str]] = {}
    for item in quality:
        by_name.setdefault(item["name"], set()).add(item["rule_id"])
    assert {"SKY-Q301", "SKY-Q302", "SKY-Q306", "SKY-C303", "SKY-C304"} <= by_name["complex_and_long"]
    assert "SKY-C303" not in by_name.get("S.run", set())
    assert "huge_test" not in by_name

    # External `#[cfg(test)] mod test_helpers;` file must be skipped entirely.
    (tmp_path / "src" / "lib.rs").write_text("#[cfg(test)]\nmod test_helpers;\n")
    ext_quality = _scan_rs(tmp_path, code, filename="src/test_helpers.rs")[6]
    assert ext_quality == []


def test_rust_quality_signals_common_and_edge_cases(tmp_path):
    code = """
    use std::fs;
    use std::sync::Mutex;
    use std::thread;
    use std::time::Duration;
    use regex::Regex;

    async fn bad_async(lock: &Mutex<i32>) {
        thread::sleep(Duration::from_secs(1));
        let _ = fs::read_to_string("/tmp/a");
        let guard = lock.lock().unwrap();
        do_work().await;
        println!("{guard}");
    }

    async fn bad_async_fallthrough_lock(lock: &Mutex<i32>, flag: bool) {
        let guard = lock.lock().unwrap();
        if flag {
            drop(guard);
            return;
        }
        // On flag == false, guard is still held across .await!
        do_work().await;
    }

    async fn edge_safe_async(lock: &Mutex<i32>, tlock: &tokio::sync::Mutex<i32>, flag: bool) {
        tokio::task::spawn_blocking(|| {
            let _ = std::fs::read_to_string("/tmp/a");
        }).await.unwrap();
        let _ = tokio::fs::read_to_string("/tmp/b").await;
        // Temporary guard dropped immediately at semicolon.
        let _ = lock.lock().unwrap();
        do_work().await;
        // Guard dropped on both branches before any .await.
        let guard = lock.lock().unwrap();
        if flag {
            drop(guard);
            do_work().await;
            return;
        }
        drop(guard);
        // tokio::sync::Mutex is async-safe.
        let tg = tlock.lock().await;
        do_work().await;
        let _ = tg;
    }

    fn bad_signals(res: Result<i32, std::io::Error>, items: &[&str]) {
        match res {
            Ok(_) => {}
            Err(_) => {}
        }
        if let Err(_) = res {}
        for item in items {
            let re = Regex::new("^[a-z]+$").unwrap();
            let _ = re.is_match(item);
        }
        todo!("finish me");
        unimplemented!();
    }

    fn edge_safe_signals(res: Result<i32, std::io::Error>, items: &[&str]) -> Option<Regex> {
        match res {
            Ok(_) => {}
            // Receiver closed intentionally; comment on line above.
            Err(_) => {}
        }
        match res {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => { return None; }
        }
        for _ in items {
            return Some(Regex::new("^[a-z]+$").unwrap());
        }
        let _re = Regex::new("^[a-z]+$").unwrap();
        None
    }

    fn edge_safe_exhaustive_err(res: Result<i32, std::io::Error>) {
        match res {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                println!("{e}");
            }
            Err(_) => {}
        }
        match res {
            Ok(_) => {}
            Err(_would_block) => {}
        }
    }

    trait Platform {
        fn unix_only(&self);
    }
    struct Win;
    impl Platform for Win {
        fn unix_only(&self) {
            unimplemented!();
        }
    }

    #[cfg(windows)]
    fn windows_stub() {
        unimplemented!("not supported on Windows");
    }

    #[cfg(test)]
    mod tests {
        use std::sync::Mutex;
        #[test]
        fn ok_todo_in_test() {
            todo!("test placeholder");
        }
    }
    """
    quality = _scan_rs(tmp_path, code)[6]
    by_fn: dict[str, list[str]] = {}
    for item in quality:
        by_fn.setdefault(item["name"], []).append(item["rule_id"])
    assert by_fn["bad_async"].count("SKY-Q401") == 3
    assert by_fn["bad_async_fallthrough_lock"] == ["SKY-Q401"]
    assert "edge_safe_async" not in by_fn
    assert by_fn["bad_signals"].count("SKY-L007") == 2
    assert by_fn["bad_signals"].count("SKY-L026") == 2
    assert "SKY-P402" in by_fn["bad_signals"]
    assert "edge_safe_signals" not in by_fn
    assert "edge_safe_exhaustive_err" not in by_fn
    assert "Win.unix_only" not in by_fn
    assert "windows_stub" not in by_fn
    assert "tests.ok_todo_in_test" not in by_fn


def test_cargo_unused_dependencies_workspace_and_edge_cases(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        dedent(
            """
            [workspace]
            members = ["crates/core-lib", "crates/app"]

            [workspace.dependencies]
            serde = "1.0"
            ws-opt = { version = "0.1", optional = true }
            """
        ).lstrip()
    )
    core_dir = tmp_path / "crates" / "core-lib"
    (core_dir / "src").mkdir(parents=True)
    (core_dir / "Cargo.toml").write_text(
        dedent(
            """
            [package]
            name = "my-core-pkg"
            version = "0.1.0"
            edition = "2021"

            [lib]
            name = "cool_core"
            """
        ).lstrip()
    )
    (core_dir / "src" / "lib.rs").write_text("pub fn ping() {}\n")

    app_dir = tmp_path / "crates" / "app"
    (app_dir / "src").mkdir(parents=True)
    (app_dir / "Cargo.toml").write_text(
        dedent(
            """
            [package]
            name = "demo-app"
            version = "0.1.0"
            edition = "2021"

            [dependencies]
            serde = { workspace = true }
            ws-opt = { workspace = true }
            my-core-pkg = { path = "../core-lib" }
            dead-crate = "0.2"
            commented-only = "0.3"
            opt-crate = { version = "0.1", optional = true }
            feat-crate = "0.1"
            openssl-sys = "0.9"
            askama = "0.12"
            askama-filters = "0.12"
            shared-feat = { version = "0.2", features = ["extra"] }

            [features]
            extra = ["dep:opt-crate", "feat-crate/std"]
            """
        ).lstrip()
    )
    (tmp_path / "Cargo.lock").write_text(
        dedent(
            """
            [[package]]
            name = "demo-app"
            version = "0.1.0"
            dependencies = ["serde", "dead-crate", "commented-only", "shared-feat", "my-core-pkg"]

            [[package]]
            name = "other-dep"
            version = "1.0.0"
            dependencies = ["shared-feat"]
            """
        ).lstrip()
    )
    # Nested block comment mentions commented_only; should NOT rescue commented-only.
    (app_dir / "src" / "main.rs").write_text(
        dedent(
            """
            /* outer /* inner commented_only::fake() */ still commented_only::x */
            use serde::Serialize;
            use askama::Template;
            fn main() {
                let _s = "dead_crate";
                cool_core::ping();
            }
            """
        ).lstrip()
    )
    findings = scan_cargo_dependencies(tmp_path)
    assert sorted((f["rule_id"], f["name"]) for f in findings) == [
        ("SKY-U005", "commented-only"),
        ("SKY-U005", "dead-crate"),
    ]


def test_rust_orphan_file_and_unused_private_const_edge_cases(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        dedent(
            """
            [package]
            name = "demo"
            version = "0.1.0"
            edition = "2021"
            """
        ).lstrip()
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "main.rs").write_text(
        dedent(
            """
            mod wired;

            const BUF_SIZE: usize = 16;
            const USED_CONST: i32 = 1;
            const MATCH_CONST: i32 = 2;
            const DEAD_CONST: i32 = 3;
            const _IGNORED_CONST: i32 = 4;
            const _: () = ();
            pub const PUBLIC_CONST: i32 = 5;
            static DEAD_STATIC: i32 = 6;
            extern "C" {
                static FOREIGN_SYM: i32;
            }

            fn main() {
                let _buf = [0u8; BUF_SIZE];
                let x = USED_CONST + wired::helper();
                println!("{x}");
                match x {
                    MATCH_CONST => {}
                    _ => {}
                }
            }
            """
        ).lstrip()
    )
    (src / "wired.rs").write_text("pub fn helper() -> i32 { 1 }\n")
    (src / "forgotten.rs").write_text("pub fn ghost() -> i32 { 9 }\n")

    report = json.loads(analyze(str(tmp_path), conf=40))
    unused_vars = {item["simple_name"] for item in report.get("unused_variables", [])}
    assert "DEAD_CONST" in unused_vars
    assert "DEAD_STATIC" in unused_vars
    assert not (
        unused_vars
        & {"BUF_SIZE", "USED_CONST", "MATCH_CONST", "_IGNORED_CONST", "PUBLIC_CONST", "FOREIGN_SYM"}
    )
    unused_files = {item["basename"] for item in report.get("unused_files", [])}
    assert "forgotten.rs" in unused_files
    assert "wired.rs" not in unused_files

    # A crate that uses `include!()` must abstain from orphan-file findings.
    (src / "main.rs").write_text('fn main() { include!("forgotten.rs"); }\n')
    inc_report = json.loads(analyze(str(tmp_path), conf=40))
    inc_unused_files = {item["basename"] for item in inc_report.get("unused_files", [])}
    assert "forgotten.rs" not in inc_unused_files


def test_rust_security_patterns_common_and_edge_cases(tmp_path):
    code = """
    use tower_http::cors::{Any, AllowOrigin, CorsLayer};
    use jsonwebtoken::{Algorithm, Validation, dangerous};
    use rand::rngs::SmallRng;
    use rand::SeedableRng;
    use tera::Tera;
    use handlebars::Handlebars;
    use zip::ZipArchive;
    use axum::extract::Query;
    use std::fs::File;
    use std::path::Path;

    const STATIC_TPL: &str = "<h1>{{ title }}</h1>";

    fn cors_cases() {
        let _ = CorsLayer::permissive();
        let _ = CorsLayer::very_permissive();
        let _ = CorsLayer::new().allow_origin(Any).allow_credentials(true);
        let _ = CorsLayer::new().allow_origin(AllowOrigin::any()).allow_credentials(true);
        // Safe: comment mentions allow_origin(Any) with allow_credentials(true)
        let _ = CorsLayer::new()
            // never allow_origin(Any)
            .allow_origin("https://app.example.com".parse().unwrap())
            .allow_credentials(true);
    }

    fn jwt_cases(tok: &str) {
        let _ = dangerous::insecure_decode::<()>(tok);
        let mut v = Validation::new(Algorithm::HS256);
        v.insecure_disable_signature_validation();
    }

    fn jwt_validation_parameter(config: &mut Validation) {
        config.insecure_disable_signature_validation();
    }

    fn rng_cases() -> u64 {
        let mut session_token_rng = SmallRng::seed_from_u64(42);
        let a = session_token_rng.next_u64();
        // Non-security lexer/game RNG must stay quiet
        let mut parse_token_rng = SmallRng::seed_from_u64(7);
        a + parse_token_rng.next_u64()
    }

    fn timing_cases(
        provided: &str,
        expected_hmac: &str,
        actual_hash: &str,
        expected_hash: &str,
        fn_signature: &str,
        other_fn_signature: &str,
        alg: Algorithm,
    ) -> bool {
        let bad = provided == expected_hmac;
        let ok_checksum = actual_hash != expected_hash;
        let ok_compiler = fn_signature == other_fn_signature;
        let ok_enum = alg == Algorithm::HS256;
        let ok_len = expected_hmac.len() == provided.len();
        bad && ok_checksum && ok_compiler && ok_enum && ok_len
    }

    fn timing_safe(provided: &[u8], expected_hmac: &[u8]) -> bool {
        use subtle::ConstantTimeEq;
        provided.ct_eq(expected_hmac).into()
    }

    fn zip_cases(archive: &mut ZipArchive<File>, dest: &Path) {
        let file = archive.by_index(0).unwrap();
        let out = dest.join(file.name());
        let _ = File::create(out);
    }

    fn zip_safe_logging_only(archive: &mut ZipArchive<File>) {
        let file = archive.by_index(0).unwrap();
        println!("entry: {}", file.name());
        let _ = File::create("fixed_manifest.json");
    }

    fn zip_safe_enclosed(archive: &mut ZipArchive<File>, dest: &Path) {
        let file = archive.by_index(0).unwrap();
        if let Some(enclosed) = file.enclosed_name() {
            let _ = File::create(dest.join(enclosed));
        }
    }

    async fn handler_cases(Query(tpl): Query<String>) {
        // Real SSTI: request parameter flows into template source
        let _ = Tera::one_off(&tpl, &tera::Context::new(), true);
        // Safe: module const template in handler must NOT flag SSTI
        let _ = Tera::one_off(STATIC_TPL, &tera::Context::new(), true);
        let mut t = Tera::default();
        t.autoescape_on(vec![]);
        let mut hb = Handlebars::new();
        hb.register_escape_fn(handlebars::no_escape);
        let _ = hb.render_template(&tpl, &());
        let _ = hb.render_template(STATIC_TPL, &());
        // Unsafe env mutation inside async fn
        std::env::set_var("KEY", "VAL");
        unsafe {
            let _: i32 = std::mem::uninitialized();
        }
    }

    fn sync_startup_main() {
        // Sync single-threaded startup must NOT flag env::set_var even if tests spawn threads
        std::env::set_var("CLI_MODE", "1");
    }

    #[cfg(test)]
    mod tests {
        use jsonwebtoken::dangerous;
        #[test]
        fn test_spawns_threads() {
            std::thread::spawn(|| {});
            let _ = dangerous::insecure_decode::<()>("x");
        }
    }
    """
    danger = _scan_rs(tmp_path, code)[7]
    rules = [f["rule_id"] for f in danger]
    assert rules.count("SKY-D247") == 4
    assert rules.count("SKY-D246") == 3
    assert rules.count("SKY-D250") == 1
    assert rules.count("SKY-D253") == 1
    assert rules.count("SKY-D215") == 1
    assert rules.count("SKY-D349") == 2
    assert rules.count("SKY-D355") == 2
    assert rules.count("SKY-D200") == 2
