"""Core UAT tests for TS/JS AST semantics, exports, decorators, JSX, and re-exports."""

from __future__ import annotations

import json
from pathlib import Path

from skylos.analyzer import analyze
from skylos.visitors.languages.typescript.jsx_runtime import classic_jsx_bindings

PKG = {"name": "app", "private": True, "type": "module", "main": "src/main.ts"}


def _project(root: Path, files: dict[str, str], package: dict | None = None) -> None:
    for rel, src in {"package.json": json.dumps(package or PKG), **files}.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(src, encoding="utf-8")


def _scan(root: Path, *, enable_quality: bool = False) -> dict:
    res = json.loads(
        analyze(str(root), conf=0, grep_verify=True, grep_cache=False, enable_danger=False, enable_quality=enable_quality, enable_secrets=False, enable_dependency_hallucinations=False)
    )
    assert not res.get("analysis_errors"), res.get("analysis_errors")
    return res


def _in(res: dict, category: str, fname: str) -> set[str]:
    return {x["name"] for x in res.get(category, ()) if Path(x["file"]).name == fname}


def _dead_anywhere(res: dict, fname: str) -> set[str]:
    return {
        x["name"]
        for category in ("unused_functions", "unused_exports", "unused_variables", "unused_classes", "unused_imports")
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
    _project(
        tmp_path,
        {
            "src/legacy.ts": "class LegacyApi { run() { return 1; } }\nexport = LegacyApi;\n",
            "src/asset.ts": "export function neverCalled() { return 1; }\n",
            "src/worker.ts": "export function workerHelper() { return 1; }\nself.postMessage('ready');\n",
            "src/lazy.ts": "export function lazyFn() { return 1; }\n",
            "src/main.ts": (
                'import LegacyApi = require("./legacy");\n'
                'import UnusedReq = require("./legacy");\n'
                'const url = new URL("./asset.js", import.meta.url).href;\n'
                'const worker = new Worker(new URL("./worker.js", import.meta.url));\n'
                'const lazy = import(new URL("./lazy.js", import.meta.url).href);\n'
                "console.log(new LegacyApi().run(), url, worker, lazy);\n"
            ),
        },
    )
    res = _scan(tmp_path)
    assert "LegacyApi" not in _in(res, "unused_classes", "legacy.ts")
    assert "UnusedReq" in _in(res, "unused_imports", "main.ts")
    assert "neverCalled" in _dead_anywhere(res, "asset.ts")
    assert "workerHelper" in _dead_anywhere(res, "worker.ts")
    assert "worker.ts" not in _unused_files(res)


def test_generators_abstract_classes_recursion_decorators_and_overrides(tmp_path: Path):
    _project(
        tmp_path,
        {
            "src/core.ts": (
                "const registry: unknown[] = [];\n"
                "function deprecated(target: any) { registry.push(target); }\n"
                "function Get(path: string) { return (_t: any, _k: string) => { registry.push(path); }; }\n"
                "function* deadGen() { yield 1; }\n"
                "abstract class DeadBase { deadM() { return 1; } }\n"
                "@deprecated class Registered { }\n"
                "class BaseSvc { describe() { return 'base'; } }\n"
                "class Svc extends BaseSvc {\n"
                "  private rec(): number { return this.rec(); }\n"
                "  @Get('/x') routeHandler() { return 1; }\n"
                "  plainUnused() { return 2; }\n"
                "  override describe() { return 'svc'; }\n"
                "}\n"
                "export function make() { const base: BaseSvc = new Svc(); return [base.describe(), registry]; }\n"
                "export const deadExpr = function () { return 1; };\n"
            ),
            "src/main.ts": 'import { make } from "./core";\nconsole.log(make());\n',
        },
    )
    res = _scan(tmp_path)
    fns = _in(res, "unused_functions", "core.ts")
    assert {"deadGen", "Svc.rec", "Svc.plainUnused", "deadExpr"} <= fns
    assert "DeadBase" in _in(res, "unused_classes", "core.ts")
    assert "Registered" not in _in(res, "unused_classes", "core.ts")
    assert not {"Svc.routeHandler", "Svc.describe", "BaseSvc.describe"} & fns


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
            "malformed/tsconfig.json": '{"compilerOptions":{"jsx":[]}}',
        },
        package={**PKG, "main": "src/main.tsx"},
    )
    jsx = b"const x = <div />;"
    assert classic_jsx_bindings(str(tmp_path / "src/main.tsx"), jsx, has_fragment=False) == ("React",)
    assert classic_jsx_bindings(str(tmp_path / "preserve/a.tsx"), jsx, has_fragment=False) == ()
    assert classic_jsx_bindings(str(tmp_path / "malformed/a.tsx"), jsx, has_fragment=False) == ()
    res = _scan(tmp_path)
    assert "React" not in _in(res, "unused_imports", "main.tsx")
    assert "_Badge" not in _in(res, "unused_functions", "main.tsx")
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
            "src/ns.ts": "export namespace API {\n  export function go() { return 29; }\n  export function stay() { return 0; }\n}\n",
            "src/types.ts": "export interface Shape { x: number; }\n",
            "src/main.ts": (
                'import { usedA, twice } from "./barrel";\n'
                'import * as diamond from "./diamond";\n'
                'import { API } from "./ns";\n'
                'import type { Shape } from "./types";\n'
                "function onlyInDeadBranch() { return 9; }\n"
                "if (false) { const s: Shape = { x: 1 }; onlyInDeadBranch(); console.log(s); }\n"
                "const key = 'common';\n"
                "const { go } = API;\n"
                "console.log(usedA({ x: 1 }), twice(4), (diamond as any)[key](), go());\n"
            ),
        },
    )
    res = _scan(tmp_path, enable_quality=True)
    assert "deadA" in _in(res, "unused_functions", "a.ts")
    assert "deadB" in _in(res, "unused_functions", "b.ts")
    assert "DeadType" in _in(res, "unused_exports", "a.ts")
    assert not {"usedA", "twice", "UsedParam"} & _dead_anywhere(res, "a.ts")
    assert "common" not in _dead_anywhere(res, "shared.ts")
    assert "go" not in _dead_anywhere(res, "ns.ts")
    assert "Shape" not in _in(res, "unused_imports", "main.ts")
    assert "onlyInDeadBranch" in _in(res, "unused_functions", "main.ts")
    assert any(
        item.get("rule_id") == "SKY-UC002" and Path(item["file"]).name == "main.ts"
        for item in res.get("quality", ())
    )
