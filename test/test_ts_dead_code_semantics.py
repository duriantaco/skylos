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
        analyze(str(root), conf=0, grep_verify=False, enable_danger=False, enable_quality=enable_quality, enable_secrets=False, enable_dependency_hallucinations=False)
    )
    assert not res.get("analysis_errors"), res.get("analysis_errors")
    return res


def _in(res: dict, category: str, fname: str) -> set[str]:
    return {x["name"] for x in res.get(category, ()) if Path(x["file"]).name == fname}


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
    assert "deadSep" in _in(res, "unused_functions", "lib.ts")
    assert "internalOnly" in _in(res, "unused_exports", "lib.ts")
    assert "deadAlias" in _in(res, "unused_exports", "lib.ts")
    assert "liveSep" not in _in(res, "unused_functions", "lib.ts")
    assert "liveAlias" not in _in(res, "unused_exports", "lib.ts")
    assert "deadDef" in _in(res, "unused_functions", "def_dead.ts")
    assert "liveDef" not in _in(res, "unused_functions", "def_live.ts")


def test_ts_export_equals_import_require_and_new_url_loaders(tmp_path: Path):
    _project(
        tmp_path,
        {
            "src/legacy.ts": "class LegacyApi { run() { return 1; } }\nexport = LegacyApi;\n",
            "src/worker.ts": "export function runWorker() { return 1; }\n",
            "src/orphan.ts": "export function orphanFn() { return 1; }\n",
            "src/main.ts": (
                'import LegacyApi = require("./legacy");\n'
                'import UnusedReq = require("./legacy");\n'
                'const url = new URL("./worker.js", import.meta.url).href;\n'
                "console.log(new LegacyApi().run(), url);\n"
            ),
        },
    )
    res = _scan(tmp_path)
    assert "LegacyApi" not in _in(res, "unused_classes", "legacy.ts")
    assert "UnusedReq" in _in(res, "unused_imports", "main.ts")
    assert "runWorker" not in _in(res, "unused_functions", "worker.ts")
    assert "orphan.ts" in {Path(x["file"]).name for x in res.get("unused_files", ())}


def test_generators_abstract_classes_self_recursion_and_decorators(tmp_path: Path):
    _project(
        tmp_path,
        {
            "src/core.ts": (
                "function* deadGen() { yield 1; }\n"
                "abstract class DeadBase { deadM() { return 1; } }\n"
                "export class Svc {\n"
                "  private rec(): number { return this.rec(); }\n"
                "  @Get('/x') routeHandler() { return 1; }\n"
                "  override toString() { return 's'; }\n"
                "}\n"
                "export const deadExpr = function () { return 1; };\n"
            ),
            "src/main.ts": 'import { Svc } from "./core";\nconsole.log(new Svc());\n',
        },
    )
    res = _scan(tmp_path)
    fns = _in(res, "unused_functions", "core.ts")
    assert {"deadGen", "Svc.rec", "deadExpr"} <= fns
    assert "DeadBase" in _in(res, "unused_classes", "core.ts")
    assert "Svc.routeHandler" not in fns and "Svc.toString" not in fns


def test_jsx_runtime_underscore_components_and_ambient_dmts(tmp_path: Path):
    _project(
        tmp_path,
        {
            "tsconfig.json": '{"compilerOptions":{"jsx":"preserve"}}',
            "src/types.d.mts": "export interface AmbientOnly { id: string; }\n",
            "src/main.tsx": (
                'import React from "react";\n'
                "const _Badge = () => <span />;\n"
                "const $Dead = () => <span />;\n"
                "export const App = () => <_Badge />;\n"
                "console.log(App());\n"
            ),
        },
    )
    assert classic_jsx_bindings(str(tmp_path / "src/main.tsx"), b"const x = <div />;", has_fragment=False) == ("React",)
    res = _scan(tmp_path)
    assert "React" not in _in(res, "unused_imports", "main.tsx")
    assert "_Badge" not in _in(res, "unused_functions", "main.tsx")
    assert "$Dead" in _in(res, "unused_functions", "main.tsx")
    assert "types.d.mts" not in {Path(x["file"]).name for x in res.get("unused_files", ())}


def test_multi_star_barrel_signature_types_and_dead_branches(tmp_path: Path):
    _project(
        tmp_path,
        {
            "src/a.ts": "export interface UsedParam { x: number; }\nexport interface DeadType { y: number; }\nexport function usedA(p: UsedParam) { return p.x; }\nexport function deadA() { return 1; }\n",
            "src/b.ts": "export function deadB() { return 2; }\n",
            "src/barrel.ts": 'export * from "./a";\nexport * from "./b";\n',
            "src/main.ts": (
                'import { usedA } from "./barrel";\n'
                "function onlyInDeadBranch() { return 9; }\n"
                "if (false) { onlyInDeadBranch(); }\n"
                "console.log(usedA({ x: 1 }));\n"
            ),
        },
    )
    res = _scan(tmp_path, enable_quality=True)
    assert "deadA" in _in(res, "unused_functions", "a.ts")
    assert "deadB" in _in(res, "unused_functions", "b.ts")
    assert "UsedParam" not in _in(res, "unused_exports", "a.ts")
    assert "DeadType" in _in(res, "unused_exports", "a.ts")
    assert "onlyInDeadBranch" in _in(res, "unused_functions", "main.ts")
    assert any(item.get("rule_id") == "SKY-UC002" for item in res.get("quality", ()))
