from textwrap import dedent

from skylos.visitors.languages.rust import scan_rust_file
from skylos.visitors.languages.typescript import scan_typescript_file


def _quality_ts(tmp_path, source):
    source = dedent(source).lstrip()
    path = tmp_path / "service.ts"
    path.write_text(source)
    lines = source.splitlines()
    return [
        (finding["rule_id"], lines[finding["line"] - 1].strip())
        for finding in scan_typescript_file(str(path))[6]
    ]


def test_node_blocking_call_uses_the_visible_binding_and_skips_cli(tmp_path):
    source = """
        import fs from "node:fs";
        export async function server() {
            fs.readFileSync("real");
            {
                const fs = { readFileSync: (name: string) => name };
                fs.readFileSync("local");
            }
            require("node:fs").readFileSync("inline");
        }
        function other() {
            const helper = require("node:fs");
            return helper;
        }
        const helper = { readFileSync: (name: string) => name };
        export async function second() { return helper.readFileSync("another"); }
    """
    quality = _quality_ts(tmp_path, source)
    assert [line for rule, line in quality if rule == "SKY-Q401"] == [
        'fs.readFileSync("real");',
        'require("node:fs").readFileSync("inline");',
    ]
    cli = _quality_ts(tmp_path, "#!/usr/bin/env node\n" + dedent(source))
    assert not any(rule == "SKY-Q401" for rule, _ in cli)


def test_effect_callback_requires_a_react_or_preact_hook(tmp_path):
    quality = _quality_ts(
        tmp_path,
        """
        import { useEffect as effect } from "react";
        import * as Preact from "preact/hooks";
        function useEffect(work: () => Promise<void>) { void work(); }
        export function Component() {
            effect(async () => { return; }, []);
            Preact.useLayoutEffect(async () => { return; }, []);
            useEffect(async () => { return; });
        }
        export function Shadowed(effect: typeof useEffect) {
            effect(async () => { return; });
        }
        """,
    )
    assert [line for rule, line in quality if rule == "SKY-Q406"] == [
        "effect(async () => { return; }, []);",
        "Preact.useLayoutEffect(async () => { return; }, []);",
    ]


def test_unawaited_try_return_uses_a_proven_callee_and_is_reported_once(tmp_path):
    quality = _quality_ts(
        tmp_path,
        """
        import { promises as files } from "node:fs";
        async function load() { return 1; }
        function read() { return 2; }
        function other() {
            async function read() { return 3; }
            return read;
        }
        const local = { promises: { readFile: () => 4 } };
        export async function service(result: boolean) {
            try {
                try {
                    if (result) return load();
                    return files.readFile("file");
                } catch { return read(); }
            } catch { return 0; }
            try { return local.promises.readFile(); }
            catch { return -1; }
        }
        export async function shadowed(Promise: { all: () => number }) {
            try { return Promise.all(); }
            catch { return -1; }
        }
        export async function globalPromise(values: unknown[]) {
            try { return Promise.all(values); }
            catch { return -1; }
        }
        """,
    )
    assert [line for rule, line in quality if rule == "SKY-Q410"] == [
        "if (result) return load();",
        'return files.readFile("file");',
        "try { return Promise.all(values); }",
    ]


def test_nan_and_self_comparisons_need_stable_operands(tmp_path):
    quality = _quality_ts(
        tmp_path,
        """
        let value = 0;
        const cursor = { get next() { return ++value; } };
        export function getter() { return cursor.next === cursor.next; }
        export function shadowed(a: number, NaN: number) { return a === NaN; }
        export function builtin(a: number) { return a === NaN; }
        export function self(a: number) { return a === a; }
        export function idiom(a: number) { return a !== a; }
        """,
    )
    assert [line for rule, line in quality if rule == "SKY-L003"] == [
        "export function builtin(a: number) { return a === NaN; }",
        "export function self(a: number) { return a === a; }",
    ]


def test_rust_guards_follow_lexical_scope_and_fallthrough_paths(tmp_path):
    path = tmp_path / "lock_usage.rs"
    path.write_text(
        dedent(
            """
            use std::sync::Mutex as Lock;

            async fn block_release(lock: &Lock<i32>) {
                let guard = lock.lock().unwrap();
                { std::mem::drop(guard); }
                async {}.await;
            }

            async fn branch_release(lock: &Lock<i32>, flag: bool) {
                let guard = lock.lock().unwrap();
                if flag { drop(guard); }
                else { drop(guard); }
                async {}.await;
            }

            async fn early_return(lock: &Lock<i32>, flag: bool) {
                let guard = lock.lock().unwrap();
                if flag { return; }
                drop(guard);
                async {}.await;
            }

            async fn held_on_fallthrough(lock: &Lock<i32>, flag: bool) {
                let guard = lock.lock().unwrap();
                if flag { drop(guard); return; }
                async {}.await;
            }

            async fn nested_lock() {
                let lock = Lock::new(0);
                {
                    let guard = lock.lock().unwrap();
                    async {}.await;
                    let _ = *guard;
                }
            }

            async fn shadowed_lock(lock: &Lock<i32>) {
                {
                    let lock = tokio::sync::Mutex::new(0);
                    let guard = lock.lock().await;
                    async {}.await;
                    let _ = *guard;
                }
            }
            """
        ).lstrip()
    )
    quality = scan_rust_file(str(path), {})[6]
    assert {hit["name"] for hit in quality if hit["rule_id"] == "SKY-Q401"} == {
        "held_on_fallthrough",
        "nested_lock",
    }


def test_rust_guard_walk_reports_many_guards_once_at_a_deep_await(
    tmp_path, monkeypatch
):
    from skylos.visitors.languages.rust.quality_async import _LockWalk

    depth = 240
    guards = 128
    pending_counts = []
    suspend = _LockWalk._suspend

    def count_pending(walk):
        pending_counts.append(len(walk.pending))
        suspend(walk)

    monkeypatch.setattr(_LockWalk, "_suspend", count_pending)
    path = tmp_path / "nested.rs"
    source = "use std::sync::RwLock;\nasync fn work(lock: &RwLock<i32>, flag: bool) {\n"
    source += "".join(f"let guard_{i} = lock.read().unwrap();\n" for i in range(guards))
    source += "if flag { " * depth + "async {}.await;" + " }" * depth + "\n}"
    path.write_text(source)
    quality = scan_rust_file(
        str(path), {}, enable_danger_rules=False, enable_dead_code=False
    )[6]
    assert sum(hit["rule_id"] == "SKY-Q401" for hit in quality) == guards
    assert pending_counts == [guards]
