"""Tests for polyglot SCA reachability (npm, Go, Rust) via enrich_with_reachability."""

from __future__ import annotations

import json
from pathlib import Path
from textwrap import dedent

from skylos.rules.sca.polyglot_reachability import (
    TIER_IMPORTED,
    TIER_NOT_IMPORTED,
    TIER_UNKNOWN,
    TIER_UNREACHABLE,
    TIER_USED,
)
from skylos.rules.sca.reachability import enrich_with_reachability


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(text).lstrip("\n"), encoding="utf-8")
    return path


def _finding(
    ecosystem: str,
    pkg: str,
    version: str = "1.0.0",
    vuln_id: str = "GHSA-0000-0000-0001",
    *,
    malicious: bool = False,
) -> dict:
    meta = {
        "ecosystem": ecosystem,
        "package_name": pkg,
        "package_version": version,
        "vuln_id": vuln_id,
    }
    if malicious:
        meta["malicious"] = True
    return {
        "rule_id": "SKY-SCA001",
        "severity": "HIGH",
        "message": f"Vulnerability in {pkg}",
        "file": "lockfile",
        "line": 1,
        "metadata": meta,
    }


def test_npm_reachability_distinguishes_used_imported_dev_test_unused_transitive_and_malicious(tmp_path):
    _write(
        tmp_path,
        "package.json",
        json.dumps(
            {
                "name": "demo",
                "dependencies": {
                    "lodash": "^4.17.20",
                    "@acme/sdk": "^1.0.0",
                    "axios": "^1.6.0",
                    "unused-pkg": "^2.0.0",
                    "test-only-pkg": "^1.0.0",
                    "side-effect-pkg": "^1.0.0",
                    "evil-pkg": "^1.0.0",
                },
                "devDependencies": {
                    "eslint-helper": "^3.0.0",
                },
            }
        ),
    )
    _write(
        tmp_path,
        "src/app.ts",
        """
        import { template } from "lodash/template";
        import type { UnusedType } from "unused-pkg";
        import "side-effect-pkg";
        import sdk from "@acme/sdk";
        // import fake from "unused-pkg";
        export { default as http } from "axios";

        export function render(input: string) {
          return template(input)({});
        }
        export function ping() {
          return sdk.connect();
        }
        """,
    )
    _write(
        tmp_path,
        "src/app.test.ts",
        """
        import helper from "test-only-pkg";
        import lint from "eslint-helper";
        helper();
        lint();
        """,
    )

    findings = [
        _finding("npm", "lodash", "4.17.20", "GHSA-1"),
        _finding("npm", "@acme/sdk", "1.0.0", "GHSA-2"),
        _finding("npm", "axios", "1.6.0", "GHSA-3"),
        _finding("npm", "unused-pkg", "2.0.0", "GHSA-4"),
        _finding("npm", "test-only-pkg", "1.0.0", "GHSA-5"),
        _finding("npm", "eslint-helper", "3.0.0", "GHSA-6"),
        _finding("npm", "side-effect-pkg", "1.0.0", "GHSA-7"),
        _finding("npm", "transitive-lib", "0.5.0", "GHSA-8"),
        _finding("npm", "evil-pkg", "1.0.0", "MAL-2026-1", malicious=True),
    ]
    enriched = enrich_with_reachability(findings, tmp_path)
    by_pkg = {f["metadata"]["package_name"]: f["metadata"] for f in enriched}

    assert by_pkg["lodash"]["reachability_tier"] == TIER_USED
    assert by_pkg["lodash"]["reachability_verdict"] == "reachable"
    assert by_pkg["lodash"]["reachability_call_sites"] == [{"file": "src/app.ts", "line": 9}]

    assert by_pkg["@acme/sdk"]["reachability_tier"] == TIER_USED
    assert by_pkg["@acme/sdk"]["reachability_call_sites"] == [{"file": "src/app.ts", "line": 12}]

    assert by_pkg["axios"]["reachability_tier"] == TIER_IMPORTED
    assert by_pkg["axios"]["reachability_verdict"] == "inconclusive"

    assert by_pkg["unused-pkg"]["reachability_tier"] == TIER_NOT_IMPORTED
    assert by_pkg["unused-pkg"]["reachability_verdict"] == "unreachable_static"

    assert by_pkg["test-only-pkg"]["reachability_tier"] == TIER_NOT_IMPORTED
    assert "test files" in by_pkg["test-only-pkg"]["reachability_reason"]

    assert by_pkg["eslint-helper"]["reachability_tier"] == TIER_UNREACHABLE
    assert "dev-only" in by_pkg["eslint-helper"]["reachability_reason"]

    assert by_pkg["side-effect-pkg"]["reachability_tier"] == TIER_USED
    assert "side-effect" in by_pkg["side-effect-pkg"]["reachability_reason"]

    assert by_pkg["transitive-lib"]["reachability_tier"] == TIER_UNKNOWN
    assert by_pkg["transitive-lib"]["reachability_verdict"] == "inconclusive"

    # Malicious packages must never receive a reachability verdict.
    assert "reachability_tier" not in by_pkg["evil-pkg"]
    assert "reachability_verdict" not in by_pkg["evil-pkg"]


def test_npm_commonjs_require_and_dynamic_import(tmp_path):
    _write(tmp_path, "package.json", json.dumps({"dependencies": {"qs": "6.11.0", "chalk": "5.0.0"}}))
    _write(
        tmp_path,
        "server.cjs",
        """
        const { parse } = require("qs");
        async function run(raw) {
          const mod = await import("chalk");
          return parse(raw);
        }
        """,
    )
    findings = [
        _finding("npm", "qs", "6.11.0", "GHSA-qs"),
        _finding("npm", "chalk", "5.0.0", "GHSA-chalk"),
    ]
    enrich_with_reachability(findings, tmp_path)
    by_pkg = {f["metadata"]["package_name"]: f["metadata"] for f in findings}
    assert by_pkg["qs"]["reachability_tier"] == TIER_USED
    assert by_pkg["qs"]["reachability_call_sites"] == [{"file": "server.cjs", "line": 4}]
    assert by_pkg["chalk"]["reachability_tier"] == TIER_USED


def test_go_reachability_handles_subpackages_aliases_blank_imports_and_tests(tmp_path):
    _write(
        tmp_path,
        "go.mod",
        """
        module example.com/app

        go 1.22

        require (
            github.com/gin-gonic/gin v1.9.1
            github.com/lib/pq v1.10.9
            github.com/unused/direct v1.0.0
            github.com/testonly/assert v1.2.0
            golang.org/x/net v0.20.0 // indirect
        )
        """,
    )
    _write(
        tmp_path,
        "main.go",
        """
        package main

        import (
            web "github.com/gin-gonic/gin/render"
            _ "github.com/lib/pq"
        )

        func main() {
            _ = web.WriteJSON(nil, nil)
        }
        """,
    )
    _write(
        tmp_path,
        "main_test.go",
        """
        package main

        import "github.com/testonly/assert"

        func TestSomething() { assert.Equal(1, 1) }
        """,
    )

    findings = [
        _finding("Go", "github.com/gin-gonic/gin", "1.9.1", "GO-1"),
        _finding("Go", "github.com/lib/pq", "1.10.9", "GO-2"),
        _finding("Go", "github.com/unused/direct", "1.0.0", "GO-3"),
        _finding("Go", "github.com/testonly/assert", "1.2.0", "GO-4"),
        _finding("Go", "golang.org/x/net", "0.20.0", "GO-5"),
    ]
    enrich_with_reachability(findings, tmp_path)
    by_mod = {f["metadata"]["package_name"]: f["metadata"] for f in findings}

    assert by_mod["github.com/gin-gonic/gin"]["reachability_tier"] == TIER_USED
    assert by_mod["github.com/gin-gonic/gin"]["reachability_call_sites"] == [
        {"file": "main.go", "line": 9}
    ]
    assert by_mod["github.com/lib/pq"]["reachability_tier"] == TIER_USED
    assert by_mod["github.com/unused/direct"]["reachability_tier"] == TIER_NOT_IMPORTED
    assert by_mod["github.com/testonly/assert"]["reachability_tier"] == TIER_NOT_IMPORTED
    assert "test files" in by_mod["github.com/testonly/assert"]["reachability_reason"]
    assert by_mod["golang.org/x/net"]["reachability_tier"] == TIER_UNKNOWN


def test_rust_reachability_normalizes_hyphens_and_isolates_cfg_test_and_dev_deps(tmp_path):
    _write(
        tmp_path,
        "Cargo.toml",
        """
        [package]
        name = "demo"
        version = "0.1.0"

        [dependencies]
        serde-json = "1.0.0"
        unused-crate = "0.2.0"
        cfg-test-crate = "0.3.0"

        [dev-dependencies]
        proptest = "1.4.0"
        """,
    )
    _write(
        tmp_path,
        "src/lib.rs",
        """
        use serde_json::from_str;

        pub fn parse(raw: &str) {
            let _ = from_str::<()>(raw);
        }

        #[cfg(test)]
        mod tests {
            use cfg_test_crate::check;
            fn it_works() {
                check();
            }
        }
        """,
    )
    _write(
        tmp_path,
        "tests/integration.rs",
        """
        use proptest::proptest;
        fn run() { proptest(); }
        """,
    )

    findings = [
        _finding("crates.io", "serde-json", "1.0.0", "RUSTSEC-1"),
        _finding("crates.io", "unused-crate", "0.2.0", "RUSTSEC-2"),
        _finding("crates.io", "cfg-test-crate", "0.3.0", "RUSTSEC-3"),
        _finding("crates.io", "proptest", "1.4.0", "RUSTSEC-4"),
        _finding("crates.io", "transitive-crate", "0.9.0", "RUSTSEC-5"),
    ]
    enrich_with_reachability(findings, tmp_path)
    by_crate = {f["metadata"]["package_name"]: f["metadata"] for f in findings}

    assert by_crate["serde-json"]["reachability_tier"] == TIER_USED
    assert by_crate["serde-json"]["reachability_call_sites"] == [{"file": "src/lib.rs", "line": 4}]
    assert by_crate["unused-crate"]["reachability_tier"] == TIER_NOT_IMPORTED
    assert by_crate["cfg-test-crate"]["reachability_tier"] == TIER_NOT_IMPORTED
    assert "test files" in by_crate["cfg-test-crate"]["reachability_reason"]
    assert by_crate["proptest"]["reachability_tier"] == TIER_UNREACHABLE
    assert by_crate["transitive-crate"]["reachability_tier"] == TIER_UNKNOWN


def test_polyglot_reachability_ignores_symlinks_outside_repo(tmp_path):
    outside = tmp_path / "outside.ts"
    outside.write_text('import x from "lodash";\nx();\n', encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    _write(repo, "package.json", json.dumps({"dependencies": {"lodash": "4.17.20"}}))
    _write(repo, "src/index.ts", "export const ok = 1;\n")
    (repo / "src" / "link.ts").symlink_to(outside)

    findings = [_finding("npm", "lodash", "4.17.20", "GHSA-link")]
    enrich_with_reachability(findings, repo)
    assert findings[0]["metadata"]["reachability_tier"] == TIER_NOT_IMPORTED
