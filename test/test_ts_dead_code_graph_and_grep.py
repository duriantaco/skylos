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


def _all_names(result: dict, category: str) -> set[str]:
    return {
        (item.get("full_name") or item["name"])
        for item in result.get(category, ())
    }


def _all_dead(result: dict) -> set[str]:
    return {
        (item.get("full_name") or item["name"])
        for category in (
            "unused_functions",
            "unused_exports",
            "unused_variables",
            "unused_classes",
            "unused_imports",
        )
        for item in result.get(category, ())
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
            "export class Alt { hidden() { return 0; } val = 3; }\n"
            "export class Unrel { private hidden() { return 1; } run() { const a = new Alt(); return a.hidden(); } }\n"
            "export function otherScope() { const a = new Unrel(); return typeof a; }\n"
            "class PubControl { deadPub() { return 1; } livePub() { return 2; } }\n"
            "export function runPub() { return new PubControl().livePub(); }\n"
        ),
    )
    _w(
        tmp_path,
        "src/reassign.ts",
        (
            "class Alt2 { square() { return 2; } val = 3; }\n"
            "export class Reassign {\n"
            "  private square() { return 16; }\n"
            "  private val = 9;\n"
            "  private spare() { return 0; }\n"
            "  run() { let a: Alt2 | Reassign = new Alt2(); a = makeReassign(); return a['square']() + a['val']; }\n"
            "}\n"
            "function makeReassign() { return new Reassign(); }\n"
        ),
    )
    _w(
        tmp_path,
        "src/defbox.ts",
        "export default class DefBox { private pick() { return 6; } private val = 7; private spare() { return 9; } }\n",
    )
    _w(
        tmp_path,
        "src/wallet.ts",
        (
            "class Wallet {\n"
            "  private debit() { return 9; }\n"
            "  private amount = 3;\n"
            "  private idle() { return 0; }\n"
            "}\n"
            "export { Wallet as Purse };\n"
        ),
    )
    _w(
        tmp_path,
        "src/wallet_barrel.ts",
        'import { Purse as W } from "./wallet";\nexport default W;\n',
    )
    _w(
        tmp_path,
        "src/local_sub.ts",
        (
            "class LocalBase {\n"
            "  private charge() { return 4; }\n"
            "  private bonus = 5;\n"
            "  private unusedBase() { return 0; }\n"
            "}\n"
            "export class ExportedSub extends LocalBase {}\n"
        ),
    )
    _w(
        tmp_path,
        "src/anon_sub.ts",
        (
            "class AnonBase {\n"
            "  private tap() { return 6; }\n"
            "  private fee = 2;\n"
            "  private idleAnon() { return 0; }\n"
            "}\n"
            "export default class extends AnonBase {}\n"
        ),
    )
    _w(tmp_path, "src/same_a.ts", "export class Same { private ping() { return 1; } }\n")
    _w(tmp_path, "src/same_b.ts", "export class Same { private ping() { return 2; } }\n")
    _w(tmp_path, "src/other.ts", "export function callProp(obj: { deadSecret: () => number }) { return obj.deadSecret(); }\n")
    _w(
        tmp_path,
        "src/index.ts",
        'import { Service, Calc, Helper, Solo, Alias, SubBase, SubChild, Unrel, otherScope, runPub } from "./service";\n'
        'import { Reassign } from "./reassign";\n'
        'import AliasBox from "./defbox";\n'
        'import Bag from "./wallet_barrel";\n'
        'import { ExportedSub } from "./local_sub";\n'
        'import AnonSub from "./anon_sub";\n'
        'import { Same as SameA } from "./same_a";\n'
        'import { Same as SameB } from "./same_b";\n'
        'import { callProp } from "./other";\n'
        "const db = new AliasBox();\n"
        "const bag = new Bag();\n"
        "const esub = new ExportedSub();\n"
        "const asub = new AnonSub();\n"
        "const sa = new SameA();\n"
        "const sb = new SameB();\n"
        "console.log(new Service().run(), new Calc().run(), new Helper().square(), new Solo().run(), "
        "new Alias().run(), new SubBase().run(new SubChild()), new Unrel().run(), otherScope(), "
        "new Reassign().run(), db['pick']() + db['val'], bag['debit']() + bag['amount'], "
        "esub['charge']() + esub['bonus'], asub['tap']() + asub['fee'], sa['ping'](), sb, runPub(), callProp({ deadSecret: () => 0 }));\n",
    )
    res = _scan(tmp_path, conf=0)
    fns = _names(res, "unused_functions")
    assert {
        "Service.deadSecret",
        "Service.onlyInDeadBranch",
        "Solo.square",
        "Unrel.hidden",
        "Reassign.spare",
        "DefBox.spare",
        "Wallet.idle",
        "LocalBase.unusedBase",
        "AnonBase.idleAnon",
        "PubControl.deadPub",
    } <= set(fns)
    assert not {
        "Service.liveHelper",
        "Calc.square",
        "Alias.square",
        "SubBase.pull",
        "Reassign.square",
        "DefBox.pick",
        "Wallet.debit",
        "LocalBase.charge",
        "AnonBase.tap",
    } & _all_dead(res)
    assert not {"SubBase.#val", "Reassign.val", "DefBox.val", "Wallet.amount", "LocalBase.bonus", "AnonBase.fee"} & _all_dead(res)
    assert _find_item(res, "unused_functions", "Same.ping", "same_a.ts") is None
    same_b_dead = _find_item(res, "unused_functions", "Same.ping", "same_b.ts")
    assert same_b_dead is not None and same_b_dead["confidence"] == 100
    assert fns["Service.deadSecret"]["confidence"] == 100
    assert "confidence_factors" not in fns["Service.deadSecret"]
    assert fns["PubControl.deadPub"]["confidence"] == 80
    assert "public_method" in fns["PubControl.deadPub"]["confidence_factors"]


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
        "const api = { unexportedDead: () => 0, exportedDead: () => 0 };\n"
        "console.log(live, onlyScriptDead, api.unexportedDead(), api.exportedDead());\n",
    )
    _w(
        tmp_path,
        "web/index.html",
        '<!doctype html><script data-type="module" src="definitions.js"></script><script src="startup.js"></script>\n',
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
            "function shadowedByParam() { return 0; }\n"
        ),
    )
    _w(
        tmp_path,
        "web/startup.js",
        "function callLocal(shadowedByParam) { return shadowedByParam(); }\n"
        "initWidgets();\nscriptLive();\ncallLocal(function () { return 1; });\n",
    )
    res = _scan(tmp_path, conf=0, grep_verify=True)
    fns = _names(res, "unused_functions")
    assert {"unexportedDead", "exportedDead"} <= set(fns)
    every_fn = {item["name"] for item in res.get("unused_functions", ())}
    assert not {"initWidgets", "scriptLive"} & every_fn
    assert {"neverCalled", "onlyScriptDead", "shadowedByParam"} <= every_fn
    vars_dead = _names(res, "unused_variables")
    assert "__sentinel__" in vars_dead and vars_dead["__sentinel__"]["confidence"] == 100

    jsx_free = tmp_path / "jsx_free_tsx"
    _w(jsx_free, "tsconfig.json", {"compilerOptions": {"jsx": "react-jsx"}})
    _w(jsx_free, "a.tsx", "function boot() { return 42; }\nfunction spare() { return 0; }\n")
    _w(jsx_free, "b.tsx", "boot();\n")
    jf_res = _scan(jsx_free, conf=0, grep_verify=True)
    jf_fns = {item["name"] for item in jf_res.get("unused_functions", ())}
    assert "boot" not in jf_fns and "spare" in jf_fns


def test_demoted_class_methods_and_computed_calls_on_escaping_instances(tmp_path: Path):
    base = tmp_path / "base"
    _w(base, "package.json", {"name": "app", "private": True, "main": "./src/index.ts"})
    _w(
        base,
        "src/models.ts",
        (
            "export class LiveClass { apiMethod() { return 1; } }\n"
            "export class InternalClass { deadMethod() { return 2; } liveMethod() { return 3; } }\n"
            "export function useInternal() { return new InternalClass().liveMethod(); }\n"
            "export class Escaping { computeLiteral() { return 1; } spareEsc() { return 0; } }\n"
            "export function create() { return new Escaping(); }\n"
            "export class UnicodeEngine { étude() { return 1; } a𐐀() { return 2; } }\n"
            "export function createUni() { return new UnicodeEngine(); }\n"
            "class NonEscaping { spare() { return 9; } live() { return 2; } }\n"
            "const tab = [1]; const idx = 0;\n"
            "export function useNonEsc() { console.log(tab[idx]); return new NonEscaping().live(); }\n"
        ),
    )
    _w(
        base,
        "src/index.ts",
        'import { LiveClass, useInternal, create, createUni, useNonEsc } from "./models";\n'
        'console.log(new LiveClass(), useInternal(), create()["computeLiteral"](), '
        'createUni()["\\u00e9tude"](), createUni()["a\\uD801\\uDC00"](), useNonEsc());\n',
    )
    base_res = _scan(base, grep_verify=False)
    base_fns = _names(base_res, "unused_functions")
    assert {"InternalClass.deadMethod", "Escaping.spareEsc", "NonEscaping.spare"} <= set(base_fns)
    assert not {
        "InternalClass.liveMethod",
        "LiveClass.apiMethod",
        "Escaping.computeLiteral",
        "UnicodeEngine.étude",
        "UnicodeEngine.a𐐀",
    } & _all_dead(base_res)

    for label, consumer in (
        ("direct_assign", 'function use(k: "inc") { const o = make(); const f = o[k]; return f(); }\nconsole.log(use("inc"), runOther());\n'),
        ("alias_chain", 'function use(k: "inc") { const o = make(); const f = o[k]; const g = f; return g(); }\nconsole.log(use("inc"), runOther());\n'),
        ("map_cb", 'function use(k: "inc") { const o = make(); return [1].map(o[k]); }\nconsole.log(use("inc"), runOther());\n'),
        ("ternary_cb", 'function use(k: "inc") { const o = make(); return [1].map(true ? o[k] : () => 0); }\nconsole.log(use("inc"), runOther());\n'),
        ("array_box", 'function use(k: "inc") { const o = make(); return [o[k]].map(f => f()); }\nconsole.log(use("inc"), runOther());\n'),
        ("obj_box", 'function use(k: "inc") { const o = make(); const table = { f: o[k] }; return table.f(); }\nconsole.log(use("inc"), runOther());\n'),
        ("obj_box_esc", 'function use(k: "inc") { const o = make(); const table = { \\u0066: o[k] }; return table.\\u0066(); }\nconsole.log(use("inc"), runOther());\n'),
        ("bracket_call", 'function use(k: "inc") { const o = make(); return o[k]["call"](o); }\nconsole.log(use("inc"), runOther());\n'),
        ("param_default", 'function use(k: "inc") { const o = make(); function invoke(f = o[k]) { return f(); } return invoke(); }\nconsole.log(use("inc"), runOther());\n'),
        ("nullish_default", 'function use(k: "inc") { const o = make(); const cb = null; function invoke(f = o[k]) { return f(); } return invoke(cb ?? undefined); }\nconsole.log(use("inc"), runOther());\n'),
    ):
        proj = tmp_path / f"dyn_{label}"
        _w(proj, "package.json", {"name": f"dyn-{label}", "private": True, "main": "./src/index.ts"})
        _w(
            proj,
            "src/meter.ts",
            "export class Meter { inc() { return 7; } }\nexport function make() { return new Meter(); }\n",
        )
        _w(
            proj,
            "src/other.ts",
            "class Unrelated { deadOther() { return 0; } ok() { return 1; } }\nexport function runOther() { return new Unrelated().ok(); }\n",
        )
        _w(
            proj,
            "src/index.ts",
            'import { make } from "./meter";\nimport { runOther } from "./other";\n' + consumer,
        )
        res = _scan(proj, conf=0, grep_verify=True)
        assert "Meter.inc" not in _all_dead(res), label
        assert "Unrelated.deadOther" in _names(res, "unused_functions"), label

    for neg_label, neg_consumer in (
        ("wrong_prop", 'function use(k: "inc") { const o = make(); const table = { f: o[k], g: () => 1 }; return table.g(); }\nconsole.log(use("inc"));\n'),
        ("zero_arg_map", 'function use(k: "inc") { const o = make(); return [o[k]].map(() => 1); }\nconsole.log(use("inc"));\n'),
        ("unused_param_map", 'function use(k: "inc") { const o = make(); return [o[k]].map(f => 1); }\nconsole.log(use("inc"));\n'),
        ("uncalled_default", 'function use(k: "inc") { const o = make(); function invoke(f = o[k]) { return f(); } return 0; }\nconsole.log(use("inc"));\n'),
        ("supplied_default", 'function use(k: "inc") { const o = make(); function invoke(f = o[k]) { return f(); } return invoke(() => 1); }\nconsole.log(use("inc"));\n'),
        ("null_default", 'function use(k: "inc") { const o = make(); function invoke(f = o[k]) { return f(); } return invoke(null); }\nconsole.log(use("inc"));\n'),
    ):
        nproj = tmp_path / f"dyn_neg_{neg_label}"
        _w(nproj, "package.json", {"name": f"dyn-neg-{neg_label}", "private": True, "main": "./src/index.ts"})
        _w(nproj, "src/meter.ts", "export class Meter { inc() { return 7; } }\nexport function make() { return new Meter(); }\n")
        _w(nproj, "src/index.ts", 'import { make } from "./meter";\n' + neg_consumer)
        nres = _scan(nproj, conf=0, grep_verify=True)
        assert "Meter.inc" in _names(nres, "unused_functions"), neg_label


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
        "const probe = { amount: 0, pkgField: 0 };\n"
        "console.log(new A(), new B(), runBase(), make(), probe.amount, probe.pkgField);\n",
    )
    res = _scan(app, conf=0, grep_verify=False)
    assert {"A.#id", "B.#id", "A.tag", "B.tag"} <= set(_names(res, "unused_variables"))
    assert {"BaseService.deadWork", "pyShared"} <= set(_names(res, "unused_functions"))
    ts_hover = _find_item(res, "unused_functions", "Engine.hover", ".ts")
    assert ts_hover is not None

    _w(app, "py/impl.py", "def pyShared():\n    return 1\n")
    _w(
        app,
        "py/engine.py",
        "from abc import ABC, abstractmethod\nfrom impl import pyShared\n\n__all__ = ['pyShared']\n\n\n"
        "class Engine(ABC):\n    @abstractmethod\n    def hover(self):\n        raise NotImplementedError\n",
    )
    mixed_py = _scan(app, conf=0, grep_verify=False)
    assert _find_item(mixed_py, "unused_functions", "Engine.hover", ".ts")["confidence"] == ts_hover["confidence"]
    assert _find_item(mixed_py, "unused_functions", "pyShared", ".ts") is not None
    assert _find_item(mixed_py, "unused_functions", "pyShared", ".py") is None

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
    zcjs = _w(zroot, "src/lib.cjs", "module.exports = { real: 1 };\n")
    findings_sibling, _ = find_test_only_zombies([zlib, zcjs, ztest], zroot)
    assert any(f["name"] == "ctsOnly" for f in findings_sibling)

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

    widget = _w(
        tmp_path,
        "src/w.tsx",
        (
            "export function Widget() { return null; }\n"
            "export function LiveWidget() { return null; }\n"
            'export const doc = "<Widget />";\n'
        ),
    )
    notes = _w(
        tmp_path,
        "src/notes.tsx",
        'import { LiveWidget } from "./w";\nexport const doc2 = "<Widget />";\nexport const Page = () => <div>{/* <Widget /> */}<LiveWidget /></div>;\n',
    )
    shadow_notes = _w(
        tmp_path,
        "src/shadow_notes.tsx",
        'import { LiveWidget } from "./w";\nexport const ShadowPage = (LiveWidget: any) => <LiveWidget />;\n',
    )
    assert multi_strategy_search(
        {"name": "Widget", "simple_name": "Widget", "type": "function", "file": str(widget), "line": 1},
        str(tmp_path),
    ) == {}
    live_hits = multi_strategy_search(
        {"name": "LiveWidget", "simple_name": "LiveWidget", "type": "function", "file": str(widget), "line": 2},
        str(tmp_path),
    )
    assert "ts_jsx_usage" in live_hits and "ts_imports" in live_hits
    jsx_files = {Path(line.split(":", 1)[0]).resolve() for line in live_hits["ts_jsx_usage"]}
    imp_files = {Path(line.split(":", 1)[0]).resolve() for line in live_hits["ts_imports"]}
    assert notes.resolve() in jsx_files and shadow_notes.resolve() not in jsx_files
    assert notes.resolve() in imp_files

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

    ext_parent = tmp_path / "ext_inherited_cache"
    ext_base = _w(ext_parent, "shared.json", '{"compilerOptions":{"moduleDetection":"legacy"}}')
    iroot = ext_parent / "app"
    _w(iroot, "tsconfig.json", {"extends": "../shared.json"})
    ia = _w(iroot, "a.ts", "function boot() { return 1; }\n")
    _w(iroot, "b.ts", "boot();\n")
    icache = GrepCache()
    ifinding = {"name": "boot", "simple_name": "boot", "type": "function", "file": str(ia), "line": 1}
    v1 = _grep(ifinding, iroot, cache=icache)
    assert v1 is not None and v1.alive
    ext_base.write_text('{"compilerOptions":{"moduleDetection": "force"}}', encoding="utf-8")
    v2 = _grep(ifinding, iroot, cache=icache)
    assert v2 is None or not v2.alive

    deep_cfg = tmp_path / "deep_extends"
    parents = []
    for idx in range(17):
        _w(deep_cfg, f"p{idx}.json", {"compilerOptions": {"moduleDetection": "force"}})
        parents.append(f"./p{idx}.json")
    _w(deep_cfg, "p17.json", {"compilerOptions": {"moduleDetection": "legacy"}})
    parents.append("./p17.json")
    _w(deep_cfg, "tsconfig.json", {"extends": parents})
    _w(deep_cfg, "a.ts", "function boot() { return 1; }\nfunction spare() { return 0; }\n")
    _w(deep_cfg, "b.ts", "boot();\n")
    deep_res = _scan(deep_cfg, conf=0, grep_verify=True)
    assert "boot" not in _all_names(deep_res, "unused_functions")
    assert "spare" in _all_names(deep_res, "unused_functions")

    utf16_py = tmp_path / "utf16_aux"
    _w(utf16_py, "a.py", "def unused_py():\n    return 42\n")
    (utf16_py / "tsconfig.other.json").write_bytes("{}".encode("utf-16"))
    _w(utf16_py, "tsconfig.big.json", '{"x":' + "1" * 4301 + "}")
    utf16_res = _scan(utf16_py, conf=0, grep_verify=True)
    assert "a.unused_py" in _names(utf16_res, "unused_functions")

    utf16_ts = tmp_path / "utf16_ts_pkg"
    _w(utf16_ts, "a.ts", "function unusedTs() { return 42; }\n")
    (utf16_ts / "package.json").write_bytes("{}".encode("utf-16"))
    utf16_ts_res = _scan(utf16_ts, conf=0, grep_verify=True)
    assert "unusedTs" in _all_names(utf16_ts_res, "unused_functions")

    from skylos.visitors.languages.typescript.module_scope import is_ts_js_module_file

    sib_root = tmp_path / "sib_html_20"
    _w(sib_root, "package.json", {"name": "sib-html", "type": "module"})
    for idx in range(20):
        _w(sib_root, f"s{idx}/a.js", f"function fn{idx}() {{ return {idx}; }}\n")
    assert is_ts_js_module_file(sib_root / "s0/a.js") is True
    _w(sib_root, "s2/index.html", '<script src="../s1/a.js"></script>\n')
    assert is_ts_js_module_file(sib_root / "s1/a.js") is False
