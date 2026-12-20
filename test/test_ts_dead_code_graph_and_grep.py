"""Core UAT tests for TS/JS dead-code graph precision, penalties, and grep routing."""

from __future__ import annotations

import json
from pathlib import Path

from skylos.analyzer import analyze
from skylos.core.grep_cache import GrepCache
from skylos.core.grep_verify import (
    detect_language,
    grep_verify_findings,
    multi_strategy_search,
)
from skylos.deadcode.test_only_zombies import find_test_only_zombies


def _w(root: Path, rel: str, content: str | dict) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(content) if isinstance(content, dict) else content, encoding="utf-8"
    )
    return path


def _scan(root: Path, *, conf: int = 40, grep_verify: bool = True) -> dict:
    data = json.loads(
        analyze(
            str(root),
            conf=conf,
            grep_verify=grep_verify,
            grep_cache=False,
            enable_quality=False,
            enable_danger=False,
        )
    )
    assert not data.get("analysis_errors"), data.get("analysis_errors")
    return data


def _names(result: dict, category: str) -> dict[str, dict]:
    return {
        (item.get("full_name") or item["name"]): item
        for item in result.get(category, ())
        if not item.get("folded_into")
    }


def _grep(finding: dict, root: Path, *, cache: GrepCache | None = None):
    result = grep_verify_findings([finding], str(root), parallel=False, cache=cache)
    assert result.complete and result.candidate_count == 1
    assert finding["name"] in result.verified_keys
    return result.get(finding["name"])


def test_ts_private_method_identity_receivers_and_dead_branches(tmp_path: Path):
    _w(tmp_path, "package.json", {"name": "app", "private": True, "main": "./src/index.ts"})
    _w(
        tmp_path,
        "src/service.ts",
        (
            "export class Service {\n"
            "  private deadSecret() { return 1; }\n"
            "  private liveHelper() { return 2; }\n"
            "  private onlyInDeadBranch() { return 3; }\n"
            "  run() { if (false) { return this.onlyInDeadBranch(); } return this.liveHelper(); }\n"
            "}\n"
            "export class Calc { private square(x: number) { return x * x; } run() { return this.square(4); } }\n"
            "export class Helper { square() { return 0; } }\n"
            "export class Solo { private square(x: number) { return x * x; } run() { return new Helper().square(); } }\n"
            "export class Alias { private square(x: number) { return x * x; } run() { const C = Alias; return new C().square(4); } }\n"
            "export class SubBase { #val = 7; private pull() { return this.#val; } run(s: SubChild) { return s.pull(); } }\n"
            "export class SubChild extends SubBase {}\n"
            "export class Alt { hidden() { return 0; } }\n"
            "export class Unrel { private hidden() { return 1; } run() { const a = new Alt(); return a.hidden(); } }\n"
        ),
    )
    _w(tmp_path, "src/other.ts", "export function callProp(obj: any) { return obj.deadSecret(); }\n")
    _w(
        tmp_path,
        "src/index.ts",
        'import { Service, Calc, Helper, Solo, Alias, SubBase, SubChild, Unrel } from "./service";\n'
        'import { callProp } from "./other";\n'
        "console.log(new Service().run(), new Calc().run(), new Helper().square(), new Solo().run(), "
        "new Alias().run(), new SubBase().run(new SubChild()), new Unrel().run(), callProp({ deadSecret: () => 0 }));\n",
    )
    res = _scan(tmp_path, conf=0)
    fns = _names(res, "unused_functions")
    assert {"Service.deadSecret", "Service.onlyInDeadBranch", "Solo.square", "Unrel.hidden"} <= set(fns)
    assert not {"Service.liveHelper", "Calc.square", "Alias.square", "SubBase.pull"} & set(fns)
    assert "SubBase.#val" not in _names(res, "unused_variables")
    assert fns["Service.deadSecret"]["confidence"] == 100
    assert "public_method" not in (fns["Service.deadSecret"].get("confidence_factors") or ())


def test_module_scope_is_file_local_but_classic_scripts_share_globals(tmp_path: Path):
    _w(tmp_path, "package.json", {"name": "app", "private": True, "main": "./src/index.ts"})
    _w(
        tmp_path,
        "src/dead.ts",
        "function unexportedDead() { return 1; }\nexport function exportedDead() { return 2; }\nexport const live = 3;\n",
    )
    _w(
        tmp_path,
        "src/mod.mts",
        "const __sentinel__ = 1;\nexport const onlyScriptDead = 9;\n",
    )
    _w(
        tmp_path,
        "src/index.ts",
        'import { live } from "./dead";\nimport { onlyScriptDead } from "./mod.mjs";\n'
        "const api: any = {};\nconsole.log(live, onlyScriptDead, api.unexportedDead(), api.exportedDead());\n",
    )
    _w(
        tmp_path,
        "web/definitions.js",
        (
            "function initWidgets() { return 42; }\n"
            "function shadowWrap(require, module) { require('./x'); module.exports = 1; }\n"
            "function scriptLive() { return shadowWrap(function () {}, {}); }\n"
            "function neverCalled() { return 0; }\n"
            "function onlyScriptDead() { return 0; }\n"
        ),
    )
    _w(tmp_path, "web/startup.js", "initWidgets();\nscriptLive();\n")
    res = _scan(tmp_path, conf=0, grep_verify=True)
    fns = _names(res, "unused_functions")
    assert {"unexportedDead", "exportedDead"} <= set(fns)
    every_fn = {item["name"] for item in res.get("unused_functions", ())}
    assert "initWidgets" not in every_fn
    assert "scriptLive" not in every_fn
    assert {"neverCalled", "onlyScriptDead"} <= every_fn
    vars_dead = _names(res, "unused_variables")
    assert "__sentinel__" in vars_dead and vars_dead["__sentinel__"]["confidence"] == 100


def test_demoted_class_methods_and_computed_calls_on_escaping_instances(tmp_path: Path):
    _w(tmp_path, "package.json", {"name": "app", "private": True, "main": "./src/index.ts"})
    _w(
        tmp_path,
        "src/models.ts",
        (
            "export class LiveClass { apiMethod() { return 1; } }\n"
            "export class InternalClass { deadMethod() { return 2; } liveMethod() { return 3; } }\n"
            "export function useInternal() { return new InternalClass().liveMethod(); }\n"
            "export class Escaping { computeRate() { return 1; } }\n"
            "export function create() { return new Escaping(); }\n"
            "export class DynTarget { computeRate() { return 5; } }\n"
            "export function createDyn() { return new DynTarget(); }\n"
            "class NonEscaping { spare() { return 9; } live() { return 2; } }\n"
            "export function useNonEsc() { return new NonEscaping().live(); }\n"
        ),
    )
    _w(
        tmp_path,
        "src/index.ts",
        'import { LiveClass, useInternal, create, createDyn, useNonEsc } from "./models";\n'
        'function callDyn(k: "computeRate") { const fn = createDyn()[k]; return fn(); }\n'
        'console.log(new LiveClass(), useInternal(), create()["computeRate"](), callDyn("computeRate"), useNonEsc());\n',
    )
    fns = _names(_scan(tmp_path, grep_verify=False), "unused_functions")
    assert {"InternalClass.deadMethod", "NonEscaping.spare"} <= set(fns)
    assert not {"InternalClass.liveMethod", "LiveClass.apiMethod", "Escaping.computeRate", "DynTarget.computeRate"} & set(fns)


def _find_item(res: dict, category: str, full_name: str, suffix: str) -> dict | None:
    for item in res.get(category, ()):
        if (item.get("full_name") or item["name"]) == full_name and item["file"].endswith(suffix):
            return item
    return None


def test_private_fields_and_cross_language_isolation(tmp_path: Path):
    app = tmp_path / "app"
    _w(app, "package.json", {"name": "app", "private": True, "main": "./src/index.ts"})
    _w(
        app,
        "src/fields.ts",
        (
            "export class A { #id = 1; private tag = 'a'; }\n"
            "export class B { #id = 2; private tag = 'b'; }\n"
            "class BaseService { deadWork() { return 1; } liveWork() { return 2; } }\n"
            "export function runBase() { return new BaseService().liveWork(); }\n"
            "abstract class Engine { hover() { return 1; } run() { return 2; } }\n"
            "class Impl extends Engine {}\n"
            "export function make() { return new Impl().run(); }\n"
            "export function pyShared() { return 1; }\n"
        ),
    )
    _w(
        app,
        "src/index.ts",
        'import { A, B, runBase, make } from "./fields";\n'
        "const probe: any = {};\n"
        "console.log(new A(), new B(), runBase(), make(), probe.amount, probe.pkgField);\n",
    )
    res = _scan(app, conf=0, grep_verify=False)
    assert {"A.#id", "B.#id", "A.tag", "B.tag"} <= set(_names(res, "unused_variables"))
    assert {"BaseService.deadWork", "pyShared"} <= set(_names(res, "unused_functions"))
    ts_hover = _find_item(res, "unused_functions", "Engine.hover", ".ts")
    assert ts_hover is not None

    _w(
        app,
        "py/engine.py",
        "from abc import ABC, abstractmethod\n\n__all__ = ['pyShared']\n\n\n"
        "class Engine(ABC):\n    @abstractmethod\n    def hover(self):\n        raise NotImplementedError\n",
    )
    mixed_py = _scan(app, conf=0, grep_verify=False)
    assert _find_item(mixed_py, "unused_functions", "Engine.hover", ".ts")["confidence"] == ts_hover["confidence"]
    assert _find_item(mixed_py, "unused_functions", "pyShared", ".ts") is not None

    java_src = "public class Widget {\n  private static int amount = 1;\n  public static void main(String[] args) { System.out.println(42); }\n}\n"
    java_only = tmp_path / "java_only"
    _w(java_only, "Widget.java", java_src)
    j_res = _scan(java_only, conf=0, grep_verify=False)
    assert _find_item(j_res, "unused_variables", "Widget.amount", ".java")["confidence"] == 80

    _w(app, "java/Widget.java", java_src)
    mixed_java = _scan(app, conf=0, grep_verify=False)
    assert _find_item(mixed_java, "unused_variables", "Widget.amount", ".java")["confidence"] == 80


def test_grep_ts_js_extensions_tsx_cache_and_cts_zombies(tmp_path: Path):
    mts = _w(tmp_path, "src/a.mts", "export const x = 1;\n")
    cts = _w(tmp_path, "src/b.cts", "export const y = 2;\n")
    assert detect_language(str(mts)) == "typescript"
    assert detect_language(str(cts)) == "typescript"

    zroot = tmp_path / "zombie"
    zlib = _w(zroot, "src/lib.cts", "export function ctsOnly() { return 1; }\n")
    ztest = _w(zroot, "src/lib.test.cts", 'import { ctsOnly } from "./lib.cjs";\nconsole.log(ctsOnly());\n')
    findings, summary = find_test_only_zombies([zlib, ztest], zroot)
    assert summary["status"] == "complete" and any(f["name"] == "ctsOnly" for f in findings)
    _w(zroot, "package.json", {"name": "z", "private": True, "main": "./src/lib.mts"})
    findings_wrong_fmt, _ = find_test_only_zombies([zlib, ztest], zroot)
    assert any(f["name"] == "ctsOnly" for f in findings_wrong_fmt)
    _w(zroot, "package.json", {"name": "z", "private": True, "main": "./src/lib.cjs"})
    findings_entry, _ = find_test_only_zombies([zlib, ztest], zroot)
    assert not any(f["name"] == "ctsOnly" for f in findings_entry)

    js = _w(tmp_path, "src/mod.js", "function localDead() { return 1; }\nexport const ok = 1;\n")
    _w(tmp_path, "src/other.js", "export function localDead() { return 2; }\nconsole.log(localDead());\n")
    verdict = _grep({"name": "localDead", "simple_name": "localDead", "type": "function", "file": str(js), "line": 1}, tmp_path)
    assert verdict is None or not verdict.alive

    spare = _w(tmp_path, "src/spare.ts", "function spare() { return 4 }\n\n\n\nexport { spare };\n")
    verdict = _grep({"name": "spare", "simple_name": "spare", "type": "function", "file": str(spare), "line": 1}, tmp_path)
    assert verdict is None or not verdict.alive

    client = _w(tmp_path, "perf/client.ts", "import { hc } from '../src/client'\nconst client = hc('/')\n")
    verdict = _grep({"name": "client", "simple_name": "client", "type": "variable", "file": str(client), "line": 2}, tmp_path)
    assert verdict is None or not verdict.alive

    widget = _w(tmp_path, "src/w.tsx", "export function Widget() { return null; }\n")
    _w(tmp_path, "src/notes.tsx", 'export const doc = "<Widget />";\nexport const App = () => <div>{/* <Widget /> */}</div>;\n')
    assert multi_strategy_search(
        {"name": "Widget", "simple_name": "Widget", "type": "function", "file": str(widget), "line": 1},
        str(tmp_path),
    ) == {}

    croot = tmp_path / "cache_case"
    ca = _w(croot, "a.js", "function boot() { return 1; }\n")
    cb = _w(croot, "b.js", "boot();\n")
    cache = GrepCache()
    finding = {"name": "boot", "simple_name": "boot", "type": "function", "file": str(ca), "line": 1}
    first = _grep(finding, croot, cache=cache)
    assert first is not None and first.alive
    cb.unlink()
    second = _grep(finding, croot, cache=cache)
    assert second is None or not second.alive
