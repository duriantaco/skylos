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
    (src / "lib.rs").write_text("pub const LIB_PUBLIC_CONST: i32 = 5;\n")
    (src / "wired.rs").write_text("pub fn helper() -> i32 { 1 }\n")
    (src / "forgotten.rs").write_text("pub fn ghost() -> i32 { 9 }\n")

    report = json.loads(analyze(str(tmp_path), conf=40))
    unused_vars = {item["simple_name"] for item in report.get("unused_variables", [])}
    assert "DEAD_CONST" in unused_vars
    assert "DEAD_STATIC" in unused_vars
    assert "PUBLIC_CONST" in unused_vars
    assert not (
        unused_vars
        & {"BUF_SIZE", "USED_CONST", "MATCH_CONST", "_IGNORED_CONST", "LIB_PUBLIC_CONST", "FOREIGN_SYM"}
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


def test_rust_effective_visibility_with_macros_and_private_workspace(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/internal", "crates/app"]\nresolver = "2"\n'
    )
    (tmp_path / "crates/internal/src").mkdir(parents=True)
    (tmp_path / "crates/internal/Cargo.toml").write_text(
        '[package]\nname = "internal"\nversion = "0.1.0"\nedition = "2021"\npublish = false\n'
    )
    (tmp_path / "crates/internal/src/lib.rs").write_text(
        dedent(
            """
            #[derive(Debug)]
            pub struct Config { pub name: String }

            pub fn used_across_ws() -> i32 {
                println!("hello {}", 1);
                inner::reexported_pub()
            }

            pub fn public_across_ws() -> i32 { 42 }

            mod inner {
                pub fn reexported_pub() -> i32 { 7 }
                pub fn dead_hidden_pub() -> i32 {
                    let v = vec![1, 2, 3];
                    v.len() as i32
                }
            }

            #[cfg(feature = "extra")]
            #[cfg(test)]
            mod stacked_tests {
                use rstest::{fixture, rstest};

                #[fixture]
                fn db_fixture() -> i32 { 1 }

                #[rstest]
                fn parameterized_case(db_fixture: i32) {
                    let _value = db_fixture;
                }
            }
            """
        ).lstrip()
    )
    (tmp_path / "crates/app/src").mkdir(parents=True)
    (tmp_path / "crates/app/Cargo.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n'
        '[dependencies]\ninternal = { path = "../internal" }\n'
    )
    (tmp_path / "crates/app/src/main.rs").write_text(
        "pub fn unused_binary_helper() {}\n"
        "fn main() { println!(\"{}\", internal::used_across_ws()); }\n"
    )

    rep = json.loads(analyze(str(tmp_path), conf=40, enable_quality=False, enable_danger=False))
    dead_fns = {item["simple_name"] for item in rep.get("unused_functions", [])}
    assert "dead_hidden_pub" in dead_fns
    assert "unused_binary_helper" in dead_fns
    assert "public_across_ws" not in dead_fns
    assert "used_across_ws" not in dead_fns
    assert "reexported_pub" not in dead_fns
    assert "db_fixture" not in dead_fns
    assert "parameterized_case" not in dead_fns

    opaque_root = tmp_path / "opaque_crate"
    (opaque_root / "src").mkdir(parents=True)
    (opaque_root / "Cargo.toml").write_text(
        '[package]\nname = "opaque"\nversion = "0.1.0"\nedition = "2021"\n'
    )
    (opaque_root / "src/lib.rs").write_text(
        dedent(
            """
            generate_public_api!();
            mod hidden {
                pub fn maybe_exported() -> i32 { 1 }
            }
            """
        ).lstrip()
    )
    opaque_rep = json.loads(
        analyze(str(opaque_root), conf=40, enable_quality=False, enable_danger=False)
    )
    opaque_dead = {item["simple_name"] for item in opaque_rep.get("unused_functions", [])}
    assert "maybe_exported" not in opaque_dead


def test_rust_unused_struct_fields_common_and_edge_cases(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "fields_demo"\nversion = "0.1.0"\nedition = "2021"\n'
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src/main.rs").write_text(
        dedent(
            """
            use std::marker::PhantomData;

            #[derive(Debug, Clone)]
            struct Holder<T> {
                pub public_field: i32,
                live_field: i32,
                destructured_field: i32,
                write_only_field: i32,
                dead_method_only_field: i32,
                _ignored_field: i32,
                marker: PhantomData<T>,
                guard: TempDir,
            }

            struct TempDir;

            #[derive(Serialize)]
            struct WirePayload {
                wire_only: String,
            }

            #[repr(C)]
            struct FfiLayout {
                abi_slot: u32,
            }

            impl<T> Holder<T> {
                fn new() -> Self {
                    Self {
                        public_field: 1,
                        live_field: 2,
                        destructured_field: 3,
                        write_only_field: 4,
                        dead_method_only_field: 5,
                        _ignored_field: 6,
                        marker: PhantomData,
                        guard: TempDir,
                    }
                }
                fn touch(&mut self) -> i32 {
                    self.write_only_field = 9;
                    self.live_field
                }
                fn dead_reader(&self) -> i32 {
                    self.dead_method_only_field
                }
            }

            fn main() {
                let mut h = Holder::<u8>::new();
                let _ = h.touch();
                let Holder { destructured_field, .. } = h;
                let _ = destructured_field;
                let _w = WirePayload { wire_only: String::new() };
                let _f = FfiLayout { abi_slot: 0 };
            }
            """
        ).lstrip()
    )
    rep = json.loads(analyze(str(tmp_path), conf=40, enable_quality=False, enable_danger=False))
    dead_vars = {item["simple_name"] for item in rep.get("unused_variables", [])}
    assert "write_only_field" in dead_vars
    assert "dead_method_only_field" in dead_vars
    for keep in (
        "public_field",
        "live_field",
        "destructured_field",
        "_ignored_field",
        "marker",
        "guard",
        "wire_only",
        "abi_slot",
    ):
        assert keep not in dead_vars


def test_cargo_dev_and_build_dependencies_edge_cases(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        dedent(
            """
            [package]
            name = "dep_sections"
            version = "0.1.0"
            edition = "2021"

            [dependencies]
            used_dep = "1"

            [dev-dependencies]
            doc_only_dev = "1"
            dead_dev_dep = "1"

            [build-dependencies]
            build_mod_dep = "1"
            dead_build_dep = "1"
            """
        ).lstrip()
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src/lib.rs").write_text(
        dedent(
            """
            /// ```
            /// use doc_only_dev::check;
            /// check();
            /// ```
            pub fn run() {
                let _ = used_dep::go();
            }
            """
        ).lstrip()
    )
    (tmp_path / "src/cli_meta.rs").write_text(
        "pub fn help() { let _ = build_mod_dep::render(); }\n"
    )
    (tmp_path / "build.rs").write_text(
        '#[path = "src/cli_meta.rs"]\nmod cli_meta;\nfn main() { cli_meta::help(); }\n'
    )

    findings = scan_cargo_dependencies(tmp_path)
    by_name = {f["name"]: f["metadata"]["dependency_section"] for f in findings}
    assert by_name == {
        "dead_dev_dep": "dev-dependencies",
        "dead_build_dep": "build-dependencies",
    }


def test_rust_cross_file_security_and_destructure_taint(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        dedent(
            """
            [package]
            name = "xfile_sec"
            version = "0.1.0"
            edition = "2021"

            [dependencies]
            axum = "0.7"
            sqlx = "0.8"
            """
        ).lstrip()
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src/db.rs").write_text(
        dedent(
            """
            pub async fn find_user(pool: &sqlx::PgPool, name: &str) {
                let q = format!("SELECT * FROM users WHERE name = '{}'", name);
                let _ = sqlx::query(&q).fetch_one(pool).await;
            }
            pub async fn safe_user(pool: &sqlx::PgPool, name: &str) {
                let _ = sqlx::query("SELECT * FROM users WHERE name = $1").bind(name).fetch_one(pool).await;
            }
            """
        ).lstrip()
    )
    (tmp_path / "src/files.rs").write_text(
        dedent(
            """
            use std::path::{Component, Path, PathBuf};

            pub fn read_doc(path: &str) -> std::io::Result<String> {
                std::fs::read_to_string(path)
            }

            pub fn sanitize_path(raw: &str) -> PathBuf {
                let mut buf = PathBuf::new();
                for comp in Path::new(raw).components() {
                    if let Component::Normal(seg) = comp {
                        buf.push(seg);
                    }
                }
                buf
            }
            """
        ).lstrip()
    )
    (tmp_path / "src/exec.rs").write_text(
        dedent(
            """
            use std::process::Command;
            pub fn run_tool(arg: &str) {
                let _ = Command::new("sh").arg("-c").arg(arg).status();
            }
            """
        ).lstrip()
    )
    (tmp_path / "src/main.rs").write_text(
        dedent(
            """
            mod db;
            mod files;
            mod exec;
            use axum::extract::{Json, Query};

            struct ReqParams { path: String }

            async fn handler(Query(q): Query<String>, Json(body): Json<ReqParams>, pool: sqlx::PgPool) {
                db::find_user(&pool, &q).await;
                db::safe_user(&pool, &q).await;
                let _ = files::read_doc(&q);
                let _ = files::sanitize_path(&q);
                exec::run_tool(&q);
                let ReqParams { path, .. } = body;
                let _ = std::fs::read_to_string(path);
            }

            fn main() {}
            """
        ).lstrip()
    )

    rep = json.loads(analyze(str(tmp_path), conf=40, enable_quality=False, enable_danger=True))
    main_danger = [
        (d["rule_id"], d["message"])
        for d in rep.get("danger", [])
        if str(d.get("file", "")).endswith("main.rs")
    ]
    assert any(r == "SKY-D211" and "db::find_user" in m for r, m in main_danger)
    assert any(r == "SKY-D215" and "files::read_doc" in m for r, m in main_danger)
    assert any(r == "SKY-D212" and "exec::run_tool" in m for r, m in main_danger)
    assert sum(1 for r, _ in main_danger if r == "SKY-D215") == 2
    assert not any("safe_user" in m for _, m in main_danger)
    assert not any("sanitize_path" in m for _, m in main_danger)


def test_rust_rudra_unsafe_soundness_common_and_edge_cases(tmp_path):
    code = """
    use std::io::Read;
    use std::marker::PhantomData;
    use std::mem::ManuallyDrop;

    struct RawBox<T>(*mut T);
    unsafe impl<T> Send for RawBox<T> {}
    unsafe impl<T> Sync for RawBox<T> {}

    struct SafeBox<T>(*mut T);
    unsafe impl<T: Send> Send for SafeBox<T> {}
    unsafe impl<T> Sync for SafeBox<T> where T: Sync {}

    struct MarkerOnly<T> {
        _m: PhantomData<fn() -> T>,
        count: usize,
    }
    unsafe impl<T> Send for MarkerOnly<T> {}

    unsafe fn double_free_risk<T: Clone>(p: *const T) -> T {
        let val = std::ptr::read(p);
        let cloned = val.clone();
        std::mem::forget(val);
        cloned
    }

    unsafe fn safe_manually_drop<T: Clone>(p: *const T) -> T {
        let val = ManuallyDrop::new(std::ptr::read(p));
        val.clone()
    }

    unsafe fn safe_copy_bound<T: Copy>(p: *const T) -> T {
        let val = std::ptr::read(p);
        assert!(true);
        val
    }

    fn uninit_read_bug<R: Read>(r: &mut R, n: usize) -> Vec<u8> {
        let mut buf = Vec::with_capacity(n);
        unsafe {
            buf.set_len(n);
            let _ = r.read_exact(&mut buf);
        }
        buf
    }

    fn safe_resize_read<R: Read>(r: &mut R, n: usize) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.resize(n, 0);
        let _ = r.read_exact(&mut buf);
        buf
    }
    """
    danger = _scan_rs(tmp_path, code)[7]
    d200 = [f["message"] for f in danger if f["rule_id"] == "SKY-D200"]
    assert any("unsafe impl Send" in m and "RawBox" in m for m in d200)
    assert any("unsafe impl Sync" in m and "RawBox" in m for m in d200)
    assert any("Panic-safety double-free" in m and "val" in m for m in d200)
    assert any("set_len()" in m and "buf" in m for m in d200)
    assert len(d200) == 4


def test_rust_effective_visibility_non_fn_items_and_unnameable_public_type(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "vis_items"\nversion = "0.1.0"\nedition = "2021"\n'
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src/lib.rs").write_text(
        dedent(
            """
            mod hidden {
                #[derive(Debug)]
                pub struct HiddenDeadStruct { pub x: i32 }
                pub type HiddenDeadAlias = u64;
                pub const HIDDEN_DEAD_CONST: usize = 9;

                pub struct HiddenDeadHolder { pub x: i32 }
                impl HiddenDeadHolder {
                    pub fn dead_hidden_method(&self) -> i32 { self.x }
                }

                pub struct ExposedToken { pub id: u32 }
                impl ExposedToken {
                    pub fn token_id(&self) -> u32 { self.id }
                }

                pub struct Reexported { pub v: i32 }
                impl Reexported {
                    pub fn api_method(&self) -> i32 { self.v }
                }

                #[repr(C)]
                pub struct FfiHeader { pub magic: u32 }
            }

            pub use hidden::Reexported;

            pub fn issue_token() -> hidden::ExposedToken {
                hidden::ExposedToken { id: 1 }
            }
            """
        ).lstrip()
    )

    rep = json.loads(analyze(str(tmp_path), conf=40, enable_quality=False, enable_danger=False))
    dead_classes = {item["simple_name"] for item in rep.get("unused_classes", [])}
    dead_vars = {item["simple_name"] for item in rep.get("unused_variables", [])}
    dead_fns = {item["simple_name"] for item in rep.get("unused_functions", [])}

    assert "HiddenDeadStruct" in dead_classes
    assert "HiddenDeadAlias" in dead_classes
    assert "HIDDEN_DEAD_CONST" in dead_vars
    assert "dead_hidden_method" in dead_fns

    assert "ExposedToken" not in dead_classes
    assert "token_id" not in dead_fns
    assert "Reexported" not in dead_classes
    assert "api_method" not in dead_fns
    assert "FfiHeader" not in dead_classes


def test_cargo_workspace_dependencies_unused_and_target_inherited(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        dedent(
            """
            [workspace]
            members = ["crates/*"]
            resolver = "2"

            [workspace.dependencies]
            used_regular = "1.0"
            used_in_target = "1.0"
            unused_ws_dep = "1.0"
            """
        ).lstrip()
    )
    (tmp_path / "crates/app/src").mkdir(parents=True)
    (tmp_path / "crates/app/Cargo.toml").write_text(
        dedent(
            """
            [package]
            name = "app"
            version = "0.1.0"
            edition = "2021"

            [dependencies]
            used_regular = { workspace = true }

            [target.'cfg(unix)'.dependencies]
            used_in_target = { workspace = true }
            """
        ).lstrip()
    )
    (tmp_path / "crates/app/src/main.rs").write_text(
        "fn main() { let _ = used_regular::go(); let _ = used_in_target::unix(); }\n"
    )

    findings = scan_cargo_dependencies(tmp_path)
    ws_hits = [
        f["name"]
        for f in findings
        if f.get("metadata", {}).get("dependency_section") == "workspace.dependencies"
    ]
    assert ws_hits == ["unused_ws_dep"]

    excluded_hits = scan_cargo_dependencies(tmp_path, exclude_folders=["crates/app"])
    assert not [
        f for f in excluded_hits
        if f.get("metadata", {}).get("dependency_section") == "workspace.dependencies"
    ]


def test_rust_interprocedural_impl_two_hop_cross_crate_and_diesel(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/db", "crates/api"]\nresolver = "2"\n'
    )
    (tmp_path / "crates/db/src").mkdir(parents=True)
    (tmp_path / "crates/db/Cargo.toml").write_text(
        '[package]\nname = "db"\nversion = "0.1.0"\nedition = "2021"\n'
        '[dependencies]\nsqlx = "0.8"\n'
    )
    (tmp_path / "crates/db/src/lib.rs").write_text(
        dedent(
            """
            pub async fn cross_crate_sql(pool: &sqlx::PgPool, name: &str) {
                let q = format!("SELECT * FROM users WHERE name = '{}'", name);
                let _ = sqlx::query(&q).fetch_one(pool).await;
            }
            """
        ).lstrip()
    )
    (tmp_path / "crates/api/src").mkdir(parents=True)
    (tmp_path / "crates/api/Cargo.toml").write_text(
        dedent(
            """
            [package]
            name = "api"
            version = "0.1.0"
            edition = "2021"

            [dependencies]
            axum = "0.7"
            sqlx = "0.8"
            diesel = "2"
            db = { path = "../db" }
            """
        ).lstrip()
    )
    (tmp_path / "crates/api/src/repo.rs").write_text(
        dedent(
            """
            pub struct UserRepo { pub pool: sqlx::PgPool }
            impl UserRepo {
                pub async fn find_by_name(&self, name: &str) {
                    let q = format!("SELECT * FROM users WHERE name = '{}'", name);
                    let _ = sqlx::query(&q).fetch_one(&self.pool).await;
                }
            }
            """
        ).lstrip()
    )
    (tmp_path / "crates/api/src/low.rs").write_text(
        "pub fn raw_read(p: &str) -> std::io::Result<String> { std::fs::read_to_string(p) }\n"
    )
    (tmp_path / "crates/api/src/service.rs").write_text(
        "use crate::low;\npub fn two_hop_read(p: &str) -> std::io::Result<String> { low::raw_read(p) }\n"
    )
    (tmp_path / "crates/api/src/main.rs").write_text(
        dedent(
            """
            mod repo;
            mod service;
            mod low;
            use std::sync::Arc;
            use axum::extract::{Query, State};

            async fn h_repo(Query(q): Query<String>, State(r): State<Arc<repo::UserRepo>>) {
                r.find_by_name(&q).await;
            }

            async fn h_two_hop(Query(p): Query<String>) {
                let _ = service::two_hop_read(&p);
            }

            async fn h_cross_crate(Query(q): Query<String>, pool: sqlx::PgPool) {
                db::cross_crate_sql(&pool, &q).await;
            }

            fn h_diesel(Query(q): Query<String>, conn: &mut diesel::PgConnection) {
                let bad = format!("SELECT * FROM u WHERE name = '{}'", q);
                let _ = diesel::sql_query(bad).execute(conn);
                let _ = diesel::sql_query("SELECT * FROM u WHERE name = $1").bind(q.clone()).execute(conn);
                let _unexec = diesel::sql_query(format!("SELECT * FROM u WHERE id = '{}'", q));
            }

            fn h_unsafe_tainted(Query(raw): Query<String>, ptr: *const u8) {
                unsafe {
                    let _ = String::from_utf8_unchecked(raw.into_bytes());
                }
                let local = b"ascii".to_vec();
                unsafe {
                    let _ = String::from_utf8_unchecked(local);
                    let _ = std::slice::from_raw_parts(ptr, 4);
                }
            }

            fn main() {}
            """
        ).lstrip()
    )

    rep = json.loads(analyze(str(tmp_path), conf=40, enable_quality=False, enable_danger=True))
    main_d = [
        (d["rule_id"], d.get("line"), d.get("message", ""))
        for d in rep.get("danger", [])
        if str(d.get("file", "")).endswith("main.rs")
    ]
    assert any(r == "SKY-D211" and "repo::UserRepo::find_by_name" in m for r, _, m in main_d)
    assert any(r == "SKY-D215" and "service::two_hop_read" in m for r, _, m in main_d)
    assert any(r == "SKY-D211" and "db::cross_crate_sql" in m for r, _, m in main_d)
    assert sum(1 for r, l, _ in main_d if r == "SKY-D211" and 19 <= (l or 0) <= 24) == 1
    assert not [r for r, l, _ in main_d if r == "SKY-D200" and 26 <= (l or 0) <= 35]


def test_rust_pub_use_reexport_postgres_bincode_tar_and_enum_fields(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/db", "crates/api"]\nresolver = "2"\n'
    )
    (tmp_path / "crates/db/src").mkdir(parents=True)
    (tmp_path / "crates/db/Cargo.toml").write_text(
        '[package]\nname = "db"\nversion = "0.1.0"\nedition = "2021"\n'
    )
    (tmp_path / "crates/db/src/inner.rs").write_text(
        dedent(
            """
            use sqlx::PgPool;

            pub async fn reexported_sql(pool: &PgPool, val: &str) {
                let q = format!("SELECT * FROM u WHERE name = '{}'", val);
                let _ = sqlx::query(&q).fetch_all(pool).await;
            }

            pub async fn safe_reexported(pool: &PgPool, val: &str) {
                let _ = sqlx::query("SELECT * FROM u WHERE name = $1").bind(val).fetch_all(pool).await;
            }
            """
        ).lstrip()
    )
    (tmp_path / "crates/db/src/lib.rs").write_text(
        dedent(
            """
            mod inner;
            pub use inner::*;
            pub use inner::reexported_sql as run_renamed;

            enum PrivateMsg {
                Active { keep: i32, dead_variant_field: i32, _ignored: i32 },
                #[allow(dead_code)]
                Allowed { allowed_field: i32 },
            }

            impl PrivateMsg {
                fn make() -> Self {
                    Self::Active { keep: 1, dead_variant_field: 2, _ignored: 3 }
                }

                fn allowed() -> Self {
                    Self::Allowed { allowed_field: 0 }
                }

                fn keep(self) -> i32 {
                    match self {
                        Self::Active { keep, .. } => keep,
                        Self::Allowed { .. } => 0,
                    }
                }
            }

            #[derive(serde::Serialize)]
            enum SerializedMsg {
                Payload { kept_for_serde: i32 },
            }

            pub enum PublicMsg {
                Visible { external_field: i32 },
            }

            pub fn consume() -> i32 {
                let m = PrivateMsg::make();
                let _a = PrivateMsg::allowed();
                let _s = SerializedMsg::Payload { kept_for_serde: 4 };
                let _p = PublicMsg::Visible { external_field: 5 };
                m.keep()
            }
            """
        ).lstrip()
    )
    (tmp_path / "crates/api/src").mkdir(parents=True)
    (tmp_path / "crates/api/Cargo.toml").write_text(
        '[package]\nname = "api"\nversion = "0.1.0"\nedition = "2021"\n\n'
        '[dependencies]\ndb = { path = "../db" }\n'
    )
    (tmp_path / "crates/api/src/main.rs").write_text(
        dedent(
            """
            use std::collections::HashMap;
            use axum::extract::Query;
            use tokio_postgres::Client;

            async fn handler(
                Query(params): Query<HashMap<String, String>>,
                Query(nums): Query<HashMap<String, i32>>,
                pg: &Client,
                pool: &sqlx::PgPool,
            ) {
                let q = params.get("q").unwrap();
                db::reexported_sql(pool, q).await;
                db::run_renamed(pool, q).await;
                db::safe_reexported(pool, q).await;

                let bad_sql = format!("SELECT * FROM t WHERE a = '{}'", q);
                let _ = pg.query(&bad_sql, &[]).await;
                let _ = pg.batch_execute(&bad_sql).await;
                let _ = pg.query("SELECT * FROM t WHERE a = $1", &[&q]).await;
                let n = nums.get("n").unwrap();
                let num_sql = format!("SELECT * FROM t WHERE id = {}", n);
                let _ = pg.query(&num_sql, &[]).await;

                let _: Result<String, _> = bincode::deserialize(q.as_bytes());
                let local = b"trusted";
                let _: Result<String, _> = bincode::deserialize(local);
                let _: Result<String, _> = bincode::options().with_limit(1024).deserialize(q.as_bytes());

                let mut ar = tar::Archive::new(std::io::Cursor::new(q.as_bytes()));
                let _ = ar.unpack("/tmp/out");
            }

            fn main() { let _ = handler; }
            """
        ).lstrip()
    )

    rep = json.loads(analyze(str(tmp_path), conf=40, enable_quality=False, enable_danger=True))
    main_d = [
        (d["rule_id"], d.get("line"))
        for d in rep.get("danger", [])
        if str(d.get("file", "")).endswith("main.rs")
    ]
    assert ("SKY-D211", 12) in main_d, main_d  # db::reexported_sql
    assert ("SKY-D211", 13) in main_d, main_d  # db::run_renamed
    assert ("SKY-D211", 14) not in main_d, main_d  # db::safe_reexported
    assert ("SKY-D211", 17) in main_d, main_d  # pg.query dynamic
    assert ("SKY-D211", 18) in main_d, main_d  # pg.batch_execute dynamic
    assert ("SKY-D211", 19) not in main_d, main_d  # pg.query parameterized $1
    assert ("SKY-D211", 22) not in main_d, main_d  # HashMap<String, i32> numeric
    assert not [rule for rule, _ in main_d if rule in {"SKY-D233", "SKY-D215"}], main_d

    unused_vars = {x["name"] for x in rep.get("unused_variables", [])}
    assert "PrivateMsg::Active.dead_variant_field" in unused_vars
    assert "PrivateMsg::Active.keep" not in unused_vars
    assert "PrivateMsg::Active._ignored" not in unused_vars
    assert "PrivateMsg::Allowed.allowed_field" not in unused_vars
    assert "SerializedMsg::Payload.kept_for_serde" not in unused_vars
    assert "PublicMsg::Visible.external_field" not in unused_vars
