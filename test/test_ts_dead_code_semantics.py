"""Core UAT tests for TS/JS AST semantics, exports, decorators, JSX, and re-exports."""

from __future__ import annotations

import json
from pathlib import Path

from skylos.analyzer import analyze
from skylos.visitors.languages.typescript.jsx_runtime import classic_jsx_bindings
from skylos.visitors.languages.typescript.package_exports import (
    _emitted_suffix,
    package_export_pattern_files,
)

PKG = {"name": "app", "private": True, "type": "module", "main": "src/main.ts"}


def _project(root: Path, files: dict[str, str], package: dict | None = None) -> None:
    for rel, src in {"package.json": json.dumps(package or PKG), **files}.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(src, encoding="utf-8")


def _scan(root: Path, *, enable_quality: bool = False) -> dict:
    res = json.loads(
        analyze(
            str(root),
            conf=0,
            grep_verify=True,
            grep_cache=False,
            enable_danger=False,
            enable_quality=enable_quality,
            enable_secrets=False,
            enable_dependency_hallucinations=False,
        )
    )
    assert not res.get("analysis_errors"), res.get("analysis_errors")
    return res


def _in(res: dict, category: str, fname: str) -> set[str]:
    return {
        (x.get("full_name") or x["name"])
        for x in res.get(category, ())
        if not x.get("folded_into") and Path(x["file"]).name == fname
    }


def _all_in(res: dict, category: str, fname: str) -> set[str]:
    return {
        (x.get("full_name") or x["name"])
        for x in res.get(category, ())
        if Path(x["file"]).name == fname
    }


def _dead_anywhere(res: dict, fname: str) -> set[str]:
    return {
        (x.get("full_name") or x["name"])
        for category in (
            "unused_functions",
            "unused_exports",
            "unused_variables",
            "unused_classes",
            "unused_imports",
        )
        for x in res.get(category, ())
        if Path(x["file"]).name == fname
    }


def _unused_files(res: dict) -> set[str]:
    return {Path(x["file"]).name for x in res.get("unused_files", ())}


def test_separated_named_aliased_and_default_exports(tmp_path: Path):
    _project(
        tmp_path,
        {
            "src/lib.ts": (
                "function deadSep() { return 1; }\n"
                "function internalOnly() { return 2; }\n"
                "function liveSep() { return internalOnly(); }\n"
                "function deadAliasImpl() { return 3; }\n"
                "function liveAliasImpl() { return 4; }\n"
                "\n\n\n"
                "export { deadSep, internalOnly, liveSep, deadAliasImpl as deadAlias, liveAliasImpl as liveAlias };\n"
            ),
            "src/def_dead.ts": "function deadDef() { return 1; }\nexport const ok = 1;\nexport default deadDef;\n",
            "src/def_live.ts": "function liveDef() { return 2; }\nexport default liveDef;\n",
            "src/main.ts": (
                'import { liveSep, liveAlias } from "./lib";\n'
                'import { ok } from "./def_dead";\n'
                'import liveDef from "./def_live";\n'
                "console.log(liveSep(), liveAlias(), ok, liveDef());\n"
            ),
        },
    )
    res = _scan(tmp_path)
    lib_dead = _dead_anywhere(res, "lib.ts")
    assert "deadSep" in _in(res, "unused_functions", "lib.ts")
    assert "internalOnly" in _in(res, "unused_exports", "lib.ts")
    assert "deadAlias" in _in(res, "unused_exports", "lib.ts")
    assert not {"liveSep", "liveAlias", "liveAliasImpl"} & lib_dead
    assert "deadDef" in _in(res, "unused_functions", "def_dead.ts")
    assert "liveDef" not in _dead_anywhere(res, "def_live.ts")


def test_export_equals_import_require_and_url_loaders_do_not_consume_exports(tmp_path: Path):
    deep_url = "String(\n" * 1050 + 'new URL("./lazy_deep.js", import.meta.url)' + "\n)" * 1050
    _project(
        tmp_path,
        {
            "src/legacy.cts": "class LegacyApi { run() { return 1; } }\nexport = LegacyApi;\n",
            "src/asset.ts": "export function neverCalled() { return 1; }\n",
            "src/worker.ts": "export function workerHelper() { return 1; }\nself.postMessage('ready');\n",
            "src/lazy.ts": "export function lazyFn() { return 1; }\n",
            "src/lazy2.ts": "export function lazyFn2() { return 2; }\n",
            "src/lazy3.ts": "export function lazyFn3() { return 3; }\n",
            "src/lazy_deep.ts": "export function lazyDeepFn() { return 4; }\n",
            "src/lazy_q.ts": "export function lazyQFn() { return 5; }\n",
            "src/lazy_sp.ts": "export function lazySpFn() { return 6; }\n",
            "src/lazy_snap.ts": "export function lazySnapFn() { return 7; }\n",
            "src/lazy_dir.ts": "export function lazyDirFn() { return 8; }\n",
            "src/mut_orig.ts": "export function staleOrig() { return 0; }\n",
            "src/mut_other.ts": "export function mutTarget() { return 9; }\n",
            "src/restore_orig.ts": "export function restoreLive() { return 10; }\n",
            "src/restore_other.ts": "export function restoreDead() { return 0; }\n",
            "src/closure_orig.ts": "export function closureDead() { return 0; }\n",
            "src/closure_other.ts": "export function closureLive() { return 11; }\n",
            "src/cond_a.ts": "export function condAFn() { return 12; }\n",
            "src/cond_b.ts": "export function condBFn() { return 13; }\n",
            "src/loop_orig.ts": "export function loopLive() { return 14; }\n",
            "src/rep_snap.ts": "export function repSnapFn() { return 15; }\n",
            "src/unk_restore.ts": "export function unkRestoreFn() { return 16; }\n",
            "src/chain_orig.ts": "export function chainOrigFn() { return 17; }\n",
            "src/chain_other.ts": "export function chainOtherFn() { return 0; }\n",
            "src/orphan.ts": "export function orphanFn() { return 0; }\n",
            "src/main.ts": (
                'import { readFileSync } from "node:fs";\n'
                'import LegacyApi = require("./legacy.cjs");\n'
                'import UnusedReq = require("./legacy.cjs");\n'
                'const assetUrl = new URL("./asset.js", import.meta.url);\n'
                "const assetData = readFileSync(assetUrl);\n"
                'const worker = new Worker(new URL("./worker.js", import.meta.url));\n'
                'const lazy = import(new URL("./lazy.js", import.meta.url).href);\n'
                'const u = new URL("./lazy2.js", import.meta.url);\n'
                "function h(u: number) { u = 1; return u; }\n"
                "const lazy2 = import(u.href);\n"
                'const u3 = new URL("./lazy3.js", import.meta.url);\n'
                "const { href: link3 } = u3;\n"
                "const lazy3 = import(link3);\n"
                f"const deepVal = {deep_url};\n"
                "const lazyDeep = import(deepVal);\n"
                'const qUrl = new URL("./lazy_q.js", import.meta.url);\n'
                'qUrl.search = "?v=2";\n'
                "const lazyQ = import(qUrl.href);\n"
                'const spUrl = new URL("./lazy_sp.js", import.meta.url);\n'
                'spUrl.searchParams.set("v", "1");\n'
                "const lazySp = import(spUrl.href);\n"
                'const snapUrl = new URL("./lazy_snap.js", import.meta.url);\n'
                "const snapHref = snapUrl.href;\n"
                'snapUrl.pathname = "/elsewhere.js";\n'
                "const lazySnap = import(snapHref);\n"
                'const dirUrl = new URL("./lazy_dir.js", import.meta.url);\n'
                "const lazyDir = import(dirUrl);\n"
                'dirUrl.pathname = "/elsewhere.js";\n'
                'const mutUrl = new URL("./mut_orig.js", import.meta.url);\n'
                'mutUrl.pathname = mutUrl.pathname.replace("mut_orig", "mut_other");\n'
                "const mutImp = import(mutUrl.href);\n"
                'const restUrl = new URL("./restore_orig.js", import.meta.url);\n'
                "const savedPath = restUrl.pathname;\n"
                'restUrl.pathname = restUrl.pathname.replace("restore_orig", "restore_other");\n'
                "restUrl.pathname = savedPath;\n"
                "const restImp = import(restUrl);\n"
                'const clsUrl = new URL("./closure_orig.js", import.meta.url);\n'
                "const loadCls = () => import(clsUrl);\n"
                'clsUrl.pathname = clsUrl.pathname.replace("closure_orig", "closure_other");\n'
                "const clsImp = loadCls();\n"
                'const condUrl = new URL("./cond_a.js", import.meta.url);\n'
                'if (Math.random() > 0.5) { condUrl.pathname = condUrl.pathname.replace("cond_a", "cond_b"); }\n'
                "const condHref = condUrl.href;\n"
                "const condImp = import(condHref);\n"
                'const loopUrl = new URL("./loop_orig.js", import.meta.url);\n'
                "const loopImp = import(loopUrl);\n"
                'for (const p of ["/a", "/b"]) { loopUrl.pathname = p; }\n'
                'const repUrl = new URL("./rep_snap.js", import.meta.url);\n'
                + "".join(f"const rs{i} = repUrl.pathname; repUrl.pathname = rs{i};\n" for i in range(15))
                + "const repImp = import(repUrl);\n"
                + 'const unkUrl = new URL("./unk_restore.js", import.meta.url);\n'
                + "const unkSaved = unkUrl.pathname;\n"
                + "unkUrl.pathname = Date.now().toString();\n"
                + "unkUrl.pathname = unkSaved;\n"
                + "const unkImp = import(unkUrl);\n"
                + 'const cu0 = new URL("./chain_orig.js", import.meta.url);\n'
                + "".join(f'const cu{i} = new URL("./chain_other.js", import.meta.url); cu{i}.pathname = cu{i - 1}.pathname;\n' for i in range(1, 161))
                + "const cuImp = import(cu160);\n"
                + "console.log(new LegacyApi().run(), h(2), assetData, worker, lazy, lazy2, lazy3, lazyDeep, lazyQ, lazySp, lazySnap, lazyDir, mutImp, restImp, clsImp, condImp, loopImp, repImp, unkImp, cuImp);\n"
            ),
        },
    )
    res = _scan(tmp_path)
    assert "LegacyApi" not in _dead_anywhere(res, "legacy.cts")
    assert "UnusedReq" in _in(res, "unused_imports", "main.ts")
    assert "asset.ts" not in _unused_files(res)
    assert "neverCalled" in _dead_anywhere(res, "asset.ts")
    assert "workerHelper" in _dead_anywhere(res, "worker.ts")
    assert "worker.ts" not in _unused_files(res)
    assert "lazyFn" not in _dead_anywhere(res, "lazy.ts")
    assert "lazyFn2" not in _dead_anywhere(res, "lazy2.ts")
    assert "lazyFn3" not in _dead_anywhere(res, "lazy3.ts")
    assert "lazyDeepFn" not in _dead_anywhere(res, "lazy_deep.ts")
    assert "lazyQFn" not in _dead_anywhere(res, "lazy_q.ts")
    assert "lazySpFn" not in _dead_anywhere(res, "lazy_sp.ts")
    assert "lazySnapFn" not in _dead_anywhere(res, "lazy_snap.ts")
    assert "lazy_dir.ts" not in _unused_files(res)
    assert "lazyDirFn" not in _dead_anywhere(res, "lazy_dir.ts")
    assert "mut_orig.ts" in _unused_files(res)
    assert "staleOrig" in _dead_anywhere(res, "mut_orig.ts")
    assert "mut_other.ts" not in _unused_files(res)
    assert "mutTarget" not in _dead_anywhere(res, "mut_other.ts")
    assert "restore_orig.ts" not in _unused_files(res)
    assert "restoreLive" not in _dead_anywhere(res, "restore_orig.ts")
    assert "restore_other.ts" in _unused_files(res)
    assert "closure_other.ts" not in _unused_files(res)
    assert "closureLive" not in _dead_anywhere(res, "closure_other.ts")
    assert "closure_orig.ts" in _unused_files(res)
    assert "cond_a.ts" not in _unused_files(res) and "cond_b.ts" not in _unused_files(res)
    assert "condAFn" not in _dead_anywhere(res, "cond_a.ts") and "condBFn" not in _dead_anywhere(res, "cond_b.ts")
    assert "loop_orig.ts" not in _unused_files(res)
    assert "loopLive" not in _dead_anywhere(res, "loop_orig.ts")
    assert "rep_snap.ts" not in _unused_files(res)
    assert "repSnapFn" not in _dead_anywhere(res, "rep_snap.ts")
    assert "unk_restore.ts" not in _unused_files(res)
    assert "unkRestoreFn" not in _dead_anywhere(res, "unk_restore.ts")
    assert "chain_orig.ts" not in _unused_files(res)
    assert "chainOrigFn" not in _dead_anywhere(res, "chain_orig.ts")
    assert "chain_other.ts" in _unused_files(res)
    assert "orphan.ts" in _unused_files(res)


def test_generators_abstract_classes_recursion_decorators_and_overrides(tmp_path: Path):
    _project(
        tmp_path,
        {
            "src/core.ts": (
                "const registry: unknown[] = [];\n"
                "function deprecated<T extends abstract new (...args: any) => any>(value: T, _ctx: ClassDecoratorContext) { registry.push(value); }\n"
                "function Get(path: string) { return (value: unknown, _ctx: ClassMethodDecoratorContext) => { registry.push([path, value]); }; }\n"
                "function* deadGen() { yield 1; }\n"
                "abstract class DeadBase { deadM() { return 1; } }\n"
                "@deprecated class Registered { }\n"
                "class BaseSvc { describe() { return 'base'; } }\n"
                "function renderBase(b: BaseSvc) { return b.describe(); }\n"
                "class Svc extends BaseSvc {\n"
                "  private rec(): number { return this.rec(); }\n"
                "  @Get('/x') routeHandler() { return 1; }\n"
                "  plainUnused() { return 2; }\n"
                "  override describe() { return 'svc'; }\n"
                "}\n"
                "export function make() { return [renderBase(new Svc()), registry]; }\n"
                "export const deadExpr = function () { return 1; };\n"
            ),
            "src/main.ts": 'import { make } from "./core";\nconsole.log(make());\n',
        },
    )
    res = _scan(tmp_path)
    fns = _in(res, "unused_functions", "core.ts")
    assert {"deadGen", "Svc.rec", "Svc.plainUnused", "deadExpr"} <= fns
    assert "DeadBase" in _in(res, "unused_classes", "core.ts")
    assert "Registered" not in _dead_anywhere(res, "core.ts")
    assert not {"Svc.routeHandler", "Svc.describe", "BaseSvc.describe"} & _all_in(res, "unused_functions", "core.ts")


def test_jsx_runtime_modes_underscore_components_and_ambient_dmts(tmp_path: Path):
    _project(
        tmp_path,
        {
            "tsconfig.json": '{"compilerOptions":{"jsx":"react"}}',
            "src/types.d.mts": "export interface AmbientOnly { id: string; }\n",
            "src/main.tsx": (
                'import React from "react";\n'
                "const _Badge = () => <span />;\n"
                "const $Dead = () => <span />;\n"
                "export const App = () => <_Badge />;\n"
                "console.log(App());\n"
            ),
            "preserve/tsconfig.json": '{"compilerOptions":{"jsx":"preserve"}}',
            "rn/tsconfig.json": '{"compilerOptions":{"jsx":"react-native"}}',
            "malformed/tsconfig.json": '{"compilerOptions":{"jsx":[]}}',
            "malformed/src/Button.tsx": "export const Button = () => <div />;\n",
        },
        package={**PKG, "main": "src/main.tsx"},
    )
    jsx = b"const x = <div />;"
    assert classic_jsx_bindings(str(tmp_path / "src/main.tsx"), jsx, has_fragment=False) == ("React",)
    assert classic_jsx_bindings(str(tmp_path / "preserve/a.tsx"), jsx, has_fragment=False) == ()
    assert classic_jsx_bindings(str(tmp_path / "rn/a.tsx"), jsx, has_fragment=False) == ()
    assert classic_jsx_bindings(str(tmp_path / "malformed/a.tsx"), jsx, has_fragment=False) == ()
    assert _emitted_suffix(tmp_path / "rn/a.tsx", False, {"jsx": "react-native"}) == ".js"
    assert _emitted_suffix(tmp_path / "malformed/src/Button.tsx", False, {"jsx": []}) == ".js"
    package_export_pattern_files(str(tmp_path / "malformed"), {"./*": "./dist/*.js"})
    res = _scan(tmp_path)
    assert "React" not in _dead_anywhere(res, "main.tsx")
    assert "_Badge" not in _dead_anywhere(res, "main.tsx")
    assert "$Dead" in _in(res, "unused_functions", "main.tsx")
    assert "types.d.mts" not in _unused_files(res)


def test_multi_star_barrels_default_identity_namespaces_and_dead_branches(tmp_path: Path):
    _project(
        tmp_path,
        {
            "src/a.ts": (
                "export interface UsedParam { x: number; }\n"
                "export interface DeadType { y: number; }\n"
                "export function usedA(p: UsedParam) { return p.x; }\n"
                "export function deadA() { return 1; }\n"
                "export function twice(x: number) { return x * 2; }\n"
                "export default twice;\n"
            ),
            "src/b.ts": "export function deadB() { return 2; }\n",
            "src/barrel.ts": 'export * from "./a";\nexport * from "./b";\n',
            "src/shared.ts": "export default function common() { return 42; }\n",
            "src/left.ts": 'export { default as common } from "./shared";\n',
            "src/right.ts": 'export { default as common } from "./shared";\n',
            "src/diamond.ts": 'export * from "./left";\nexport * from "./right";\n',
            "src/ambig1.mjs": "export function clash() { return 1; }\nexport function uniqueEnum() { return 2; }\n",
            "src/ambig2.mjs": "export function clash() { return 3; }\n",
            "src/ambig_barrel.mjs": 'export * from "./ambig1.mjs";\nexport * from "./ambig2.mjs";\n',
            "src/ns.ts": "export namespace API {\n  export function go() { return 29; }\n  export function stay() { return 0; }\n}\n",
            "src/ns2.ts": "export namespace NS2 {\n  export function run() { return 7; }\n  export function idle() { return 0; }\n}\n",
            "src/ns2_barrel.ts": 'export * from "./ns2";\n',
            "src/types.ts": "export interface Shape { x: number; }\n",
            "src/dead_branch_lib.ts": (
                "export function keepCall() { return 1; }\n"
                "export function keepParam() { return 2; }\n"
                "export function keepVarParam() { return 4; }\n"
                "export function shadowImp() { return 3; }\n"
            ),
            "src/shadow_req.ts": "export function unusedReq() { return 1; }\n",
            "src/fake_cr.ts": "export function unusedCr() { return 1; }\n",
            "src/fwd_req.ts": "export function liveFwd() { return 2; }\n",
            "src/main.ts": (
                'import { usedA, twice } from "./barrel";\n'
                'import * as diamond from "./diamond";\n'
                'import * as ab from "./ambig_barrel.mjs";\n'
                'import { API } from "./ns";\n'
                'import * as ns2Barrel from "./ns2_barrel";\n'
                'import type { Shape } from "./types";\n'
                'import { keepCall, keepParam, keepVarParam, shadowImp } from "./dead_branch_lib";\n'
                "function onlyInDeadBranch() { return 9; }\n"
                "function fakeLoader(require: (spec: string) => { unusedReq: () => number }) {\n"
                '  return require("./shadow_req").unusedReq();\n'
                "}\n"
                "function createRequire() { return (_spec: string) => ({ unusedCr: () => 0 }); }\n"
                "function fakeCrLoader() {\n"
                "  const require = createRequire();\n"
                '  return require("./fake_cr").unusedCr();\n'
                "}\n"
                "function forwardReal(require: NodeRequire) {\n"
                '  return require("./fwd_req").liveFwd();\n'
                "}\n"
                "if (false) {\n"
                "  const s: Shape = { x: 1 };\n"
                "  onlyInDeadBranch();\n"
                "  keepCall();\n"
                "  API.stay();\n"
                "  function log(x = keepParam) { return x; }\n"
                "  function logVar(a = keepVarParam) { var keepVarParam = 1; return a; }\n"
                "  let shadowImp = () => 0;\n"
                "  console.log(s, log(), logVar(), shadowImp());\n"
                "}\n"
                "const key = 'common';\n"
                "const { go } = API;\n"
                'const runVal = ns2Barrel.NS2["r\\u0075n"]();\n'
                "console.log(usedA({ x: 1 }), twice(4), (diamond as any)[key](), Object.keys(ab), go(), runVal, fakeLoader(() => ({ unusedReq: () => 0 })), fakeCrLoader(), forwardReal(require));\n"
            ),
        },
    )
    res = _scan(tmp_path, enable_quality=True)
    assert "deadA" in _in(res, "unused_functions", "a.ts")
    assert "deadB" in _in(res, "unused_functions", "b.ts")
    assert "DeadType" in _in(res, "unused_exports", "a.ts")
    assert not {"usedA", "twice", "UsedParam"} & _dead_anywhere(res, "a.ts")
    assert "common" not in _dead_anywhere(res, "shared.ts")
    assert "uniqueEnum" not in _dead_anywhere(res, "ambig1.mjs")
    assert "clash" in _in(res, "unused_functions", "ambig1.mjs")
    assert "clash" in _in(res, "unused_functions", "ambig2.mjs")
    assert "API.go" not in _dead_anywhere(res, "ns.ts")
    assert "API.stay" in _in(res, "unused_functions", "ns.ts")
    assert "NS2.run" not in _dead_anywhere(res, "ns2.ts")
    assert "NS2.idle" in _in(res, "unused_functions", "ns2.ts")
    assert not {"Shape", "keepCall", "keepParam", "keepVarParam"} & _all_in(res, "unused_imports", "main.ts")
    assert "shadowImp" in _in(res, "unused_imports", "main.ts")
    assert "shadow_req.ts" in _unused_files(res)
    assert "unusedReq" in _dead_anywhere(res, "shadow_req.ts")
    assert "fake_cr.ts" in _unused_files(res)
    assert "unusedCr" in _dead_anywhere(res, "fake_cr.ts")
    assert "fwd_req.ts" not in _unused_files(res)
    assert "liveFwd" not in _dead_anywhere(res, "fwd_req.ts")
    assert "onlyInDeadBranch" in _in(res, "unused_functions", "main.ts")
    assert any(
        item.get("rule_id") == "SKY-UC002" and Path(item["file"]).name == "main.ts"
        for item in res.get("quality", ())
    )

    pub_pkg = tmp_path / "pub_pkg"
    _project(
        pub_pkg,
        {
            "src/pub.ts": (
                "export namespace PubAPI { export function pubGo() { return 1; } }\n"
                "function internalDead() { return 0; }\n"
            )
        },
        package={"name": "pub-pkg", "main": "./src/pub.ts"},
    )
    pub_res = _scan(pub_pkg)
    assert "PubAPI.pubGo" not in _dead_anywhere(pub_res, "pub.ts")
    assert "internalDead" in _in(pub_res, "unused_functions", "pub.ts")

    cr_pkg = tmp_path / "cr_provenance"
    _project(
        cr_pkg,
        {
            "src/index.mjs": (
                'import { createRequire } from "node:module";\n'
                + "".join(f"const loader{i} = createRequire(import.meta.url);\n" for i in range(16))
                + 'const subReq = createRequire(new URL("./sub/anchor.cjs", import.meta.url));\n'
                + 'const pctReq = createRequire(new URL("./sub%20dir/anchor.cjs", import.meta.url));\n'
                + 'const rawPathReq = createRequire(new URL("./lit%20dir/anchor.cjs", import.meta.url).pathname);\n'
                + 'const surrPathReq = createRequire(new URL("./blue\\ud800/anchor.cjs", import.meta.url).pathname);\n'
                + 'const brPathReq = createRequire(new URL("./[1]/anchor.cjs", import.meta.url).pathname);\n'
                + 'const dotPathReq = createRequire(new URL("./sub/%2e%2e/dotlive/anchor.cjs", import.meta.url).pathname);\n'
                + 'const emptySegReq = createRequire(new URL("./sub//%2e%2e/anchor.cjs", import.meta.url).pathname);\n'
                + 'const nestedEmptyReq = createRequire(new URL("../anchor.cjs", new URL("./sub//inner.cjs", import.meta.url)));\n'
                + "const fakePath = { join: () => import.meta.filename };\n"
                + 'const fakePathReq = createRequire(fakePath.join(import.meta.dirname, "sub", "anchor.cjs"));\n'
                + 'const lastReq = createRequire(import.meta.url);\n'
                + 'console.log(loader0, subReq("./target.cjs").subPing(), pctReq("./pct.cjs").pctPing(), rawPathReq("./lit.cjs").litPing(), surrPathReq("./surr.cjs").surrPing(), brPathReq("./br.cjs").brPing(), dotPathReq("./dot.cjs").dotPing(), emptySegReq("./eseg.cjs").esegPing(), nestedEmptyReq("./neseg.cjs").nesegPing(), fakePathReq("./fake_path_root.cjs").rootLive(), lastReq("./after16.cjs").liveAfter16());\n'
            ),
            "src/target.cjs": "exports.rootPing = function rootPing() { return 0; };\n",
            "src/sub/target.cjs": "exports.subPing = function subPing() { return 1; };\n",
            "src/sub/eseg.cjs": "exports.esegPing = function esegPing() { return 1; };\n",
            "src/eseg.cjs": "exports.esegDead = function esegDead() { return 0; };\n",
            "src/sub/neseg.cjs": "exports.nesegPing = function nesegPing() { return 1; };\n",
            "src/neseg.cjs": "exports.nesegDead = function nesegDead() { return 0; };\n",
            "src/sub dir/pct.cjs": "exports.pctPing = function pctPing() { return 1; };\n",
            "src/lit%20dir/lit.cjs": "exports.litPing = function litPing() { return 1; };\n",
            "src/lit dir/lit.cjs": "exports.litDead = function litDead() { return 0; };\n",
            "src/blue%EF%BF%BD/surr.cjs": "exports.surrPing = function surrPing() { return 1; };\n",
            "src/[1]/br.cjs": "exports.brPing = function brPing() { return 1; };\n",
            "src/dotlive/dot.cjs": "exports.dotPing = function dotPing() { return 1; };\n",
            "src/fake_path_root.cjs": "exports.rootLive = function rootLive() { return 1; };\n",
            "src/sub/fake_path_root.cjs": "exports.subDead = function subDead() { return 0; };\n",
            "src/after16.cjs": "exports.liveAfter16 = function liveAfter16() { return 2; };\n",
        },
        package={"name": "cr-prov", "private": True, "type": "module", "main": "./src/index.mjs"},
    )
    cr_res = _scan(cr_pkg)
    cr_unused = {
        str(Path(x["file"]).resolve().relative_to(cr_pkg.resolve()))
        for x in cr_res.get("unused_files", ())
    }
    assert "src/sub/target.cjs" not in cr_unused
    assert "src/target.cjs" in cr_unused
    assert "src/sub dir/pct.cjs" not in cr_unused
    assert "src/lit%20dir/lit.cjs" not in cr_unused
    assert "src/lit dir/lit.cjs" in cr_unused
    assert "src/blue%EF%BF%BD/surr.cjs" not in cr_unused
    assert "src/[1]/br.cjs" not in cr_unused
    assert "src/dotlive/dot.cjs" not in cr_unused
    assert "src/sub/eseg.cjs" not in cr_unused
    assert "src/eseg.cjs" in cr_unused
    assert "src/sub/neseg.cjs" not in cr_unused
    assert "src/neseg.cjs" in cr_unused
    assert "src/fake_path_root.cjs" not in cr_unused
    assert "src/sub/fake_path_root.cjs" in cr_unused
    assert "src/after16.cjs" not in cr_unused

    cr_mut = tmp_path / "cr_mutated"
    chained_cr = "require" + '("node:module")\n.createRequire(__filename)' * 200
    _project(
        cr_mut,
        {
            "src/index.cjs": (
                'const mod = require("node:module");\n'
                'const path = require("node:path");\n'
                'function local(_s) { return {}; }\n'
                'local("node:module").createRequire = () => () => ({});\n'
                'const earlyLoad = mod.createRequire(__filename);\n'
                "function runTrans() {\n"
                "  const tr = mod.createRequire(__filename);\n"
                '  return tr("./trans_live.cjs").transLive();\n'
                "}\n"
                "function startTrans() { return runTrans(); }\n"
                "function poisonPath() { path.join = () => __filename; }\n"
                "function runPath() {\n"
                '  const pr = mod.createRequire(path.join(__dirname, "wrong", "anchor.cjs"));\n'
                '  return pr("./same_caller_live.cjs").sameCallerLive();\n'
                "}\n"
                "function startOrder() { poisonPath(); return runPath(); }\n"
                "function mutLater() { mod.createRequire = () => () => ({ mutDead() { return 7; } }); }\n"
                "function* lazyMutGen() { mod.createRequire = () => () => ({ mutDead() { return 7; } }); yield 1; }\n"
                "async function asyncMut() { await Promise.resolve(); mod.createRequire = () => () => ({ mutDead() { return 7; } }); }\n"
                "lazyMutGen();\n"
                "asyncMut();\n"
                "const laterMut = mutLater;\n"
                "function* genStart() { yield mod.createRequire(__filename)('./gen_read_live.cjs').genReadLive(); }\n"
                f'const chainVal = {chained_cr}("./chain_live.cjs").chainLive();\n'
                'console.log(earlyLoad("./early_live.cjs").earlyLive(), startTrans(), startOrder(), genStart().next(), chainVal);\n'
                "laterMut();\n"
                'const load = mod.createRequire(__filename);\n'
                'console.log(load("./mut_dead.cjs").mutDead());\n'
            ),
            "src/early_live.cjs": "function earlyLive() { return 1; }\nexports.earlyLive = earlyLive;\n",
            "src/trans_live.cjs": "function transLive() { return 1; }\nexports.transLive = transLive;\n",
            "src/gen_read_live.cjs": "function genReadLive() { return 1; }\nexports.genReadLive = genReadLive;\n",
            "src/same_caller_live.cjs": "function sameCallerLive() { return 1; }\nexports.sameCallerLive = sameCallerLive;\n",
            "src/wrong/same_caller_live.cjs": "function wrongDirDead() { return 0; }\nexports.wrongDirDead = wrongDirDead;\n",
            "src/chain_live.cjs": "function chainLive() { return 1; }\nexports.chainLive = chainLive;\n",
            "src/mut_dead.cjs": "function mutDead() { return 1; }\nexports.mutDead = mutDead;\n",
        },
        package={"name": "cr-mut", "private": True, "main": "./src/index.cjs"},
    )
    cr_mut_res = _scan(cr_mut)
    cr_mut_unused = {
        str(Path(x["file"]).resolve().relative_to(cr_mut.resolve()))
        for x in cr_mut_res.get("unused_files", ())
    }
    assert "early_live.cjs" not in _unused_files(cr_mut_res)
    assert "earlyLive" not in _dead_anywhere(cr_mut_res, "early_live.cjs")
    assert "trans_live.cjs" not in _unused_files(cr_mut_res)
    assert "transLive" not in _dead_anywhere(cr_mut_res, "trans_live.cjs")
    assert "gen_read_live.cjs" not in _unused_files(cr_mut_res)
    assert "genReadLive" not in _dead_anywhere(cr_mut_res, "gen_read_live.cjs")
    assert "src/same_caller_live.cjs" not in cr_mut_unused
    assert "sameCallerLive" not in _dead_anywhere(cr_mut_res, "same_caller_live.cjs")
    assert "src/wrong/same_caller_live.cjs" in cr_mut_unused
    assert "chain_live.cjs" not in _unused_files(cr_mut_res)
    assert "chainLive" not in _dead_anywhere(cr_mut_res, "chain_live.cjs")
    assert "mut_dead.cjs" in _unused_files(cr_mut_res)
    assert "mutDead" in _dead_anywhere(cr_mut_res, "mut_dead.cjs")

    cr_async = tmp_path / "cr_async_main"
    _project(
        cr_async,
        {
            "src/index.cjs": (
                'const mod = require("node:module");\n'
                "async function asyncStart() {\n"
                "  await Promise.resolve();\n"
                '  return mod.createRequire(__filename)("./async_read_live.cjs").asyncReadLive();\n'
                "}\n"
                "async function mainAsync() {\n"
                "  const v = await asyncStart();\n"
                "  mod.createRequire = () => () => ({ afterDead() { return 0; } });\n"
                '  return [v, mod.createRequire(__filename)("./after_dead.cjs").afterDead()];\n'
                "}\n"
                "mainAsync();\n"
            ),
            "src/async_read_live.cjs": "function asyncReadLive() { return 1; }\nexports.asyncReadLive = asyncReadLive;\n",
            "src/after_dead.cjs": "function afterDead() { return 0; }\nexports.afterDead = afterDead;\n",
        },
        package={"name": "cr-async", "private": True, "main": "./src/index.cjs"},
    )
    cr_async_res = _scan(cr_async)
    assert "async_read_live.cjs" not in _unused_files(cr_async_res)
    assert "asyncReadLive" not in _dead_anywhere(cr_async_res, "async_read_live.cjs")
    assert "after_dead.cjs" in _unused_files(cr_async_res)
    assert "afterDead" in _dead_anywhere(cr_async_res, "after_dead.cjs")
