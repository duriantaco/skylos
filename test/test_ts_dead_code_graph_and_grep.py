"""Core UAT tests for TS/JS dead-code graph precision, penalties, and grep routing."""

from __future__ import annotations

import json
from pathlib import Path

from skylos.analyzer import analyze
from skylos.core.grep_verify import detect_language, grep_verify_findings
from skylos.deadcode.test_only_zombies import _LANG_BY_SUFFIX


def _w(root: Path, rel: str, content: str | dict) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(content) if isinstance(content, dict) else content, encoding="utf-8")
    return path


def _scan(root: Path, *, conf: int = 40, grep_verify: bool = True) -> dict:
    data = json.loads(
        analyze(str(root), conf=conf, grep_verify=grep_verify, grep_cache=False, enable_quality=False, enable_danger=False)
    )
    assert not data.get("analysis_errors"), data.get("analysis_errors")
    return data


def _names(result: dict, category: str) -> dict[str, dict]:
    return {
        (item.get("full_name") or item["name"]): item
        for item in result.get(category, ())
        if not item.get("folded_into")
    }


def _grep(finding: dict, root: Path):
    result = grep_verify_findings([finding], str(root), parallel=False, cache=None)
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
        ),
    )
    _w(tmp_path, "src/other.ts", "export function callProp(obj: any) { return obj.deadSecret(); }\n")
    _w(
        tmp_path,
        "src/index.ts",
        'import { Service, Calc, Helper } from "./service";\nimport { callProp } from "./other";\n'
        "console.log(new Service().run(), new Calc().run(), new Helper().square(), callProp({ deadSecret: () => 0 }));\n",
    )
    fns = _names(_scan(tmp_path), "unused_functions")
    assert "Service.deadSecret" in fns
    assert "Service.onlyInDeadBranch" in fns
    assert "Service.liveHelper" not in fns
    assert "Calc.square" not in fns
    assert fns["Service.deadSecret"]["confidence"] == 100


def test_module_scope_is_file_local_but_classic_scripts_share_globals(tmp_path: Path):
    _w(tmp_path, "package.json", {"name": "app", "private": True, "main": "./src/index.ts"})
    _w(tmp_path, "src/dead.ts", "function unexportedDead() { return 1; }\nexport function exportedDead() { return 2; }\nexport const live = 3;\n")
    _w(tmp_path, "src/index.ts", 'import { live } from "./dead";\nconst api: any = {};\nconsole.log(live, api.unexportedDead(), api.exportedDead());\n')
    _w(tmp_path, "web/definitions.js", "function initWidgets() { return 42; }\nfunction neverCalled() { return 0; }\n")
    _w(tmp_path, "web/startup.js", "initWidgets();\n")
    res = _scan(tmp_path, grep_verify=False)
    assert {"unexportedDead", "exportedDead"} <= set(_names(res, "unused_functions"))
    every_fn = {item["name"] for item in res.get("unused_functions", ())}
    assert "initWidgets" not in every_fn
    assert "neverCalled" in every_fn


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
        ),
    )
    _w(
        tmp_path,
        "src/index.ts",
        'import { LiveClass, useInternal, create } from "./models";\nconsole.log(new LiveClass(), useInternal(), create()["computeRate"]());\n',
    )
    fns = _names(_scan(tmp_path, grep_verify=False), "unused_functions")
    assert "InternalClass.deadMethod" in fns
    assert "InternalClass.liveMethod" not in fns
    assert "LiveClass.apiMethod" not in fns
    assert "Escaping.computeRate" not in fns


def _ts_hover_confidence(res: dict) -> int | None:
    for item in res.get("unused_functions", ()):
        if item.get("full_name") == "Engine.hover" and item["file"].endswith(".ts"):
            return item["confidence"]
    return None


def test_private_fields_and_python_abc_do_not_leak_into_typescript(tmp_path: Path):
    _w(tmp_path, "package.json", {"name": "app", "private": True, "main": "./src/index.ts"})
    _w(
        tmp_path,
        "src/fields.ts",
        (
            "export class A { #id = 1; private tag = 'a'; }\n"
            "export class B { #id = 2; private tag = 'b'; }\n"
            "class BaseService { deadWork() { return 1; } liveWork() { return 2; } }\n"
            "export function runBase() { return new BaseService().liveWork(); }\n"
            "abstract class Engine { hover() { return 1; } run() { return 2; } }\n"
            "class Impl extends Engine {}\n"
            "export function make() { return new Impl().run(); }\n"
        ),
    )
    _w(tmp_path, "src/index.ts", 'import { A, B, runBase, make } from "./fields";\nconsole.log(new A(), new B(), runBase(), make());\n')
    res = _scan(tmp_path, conf=0, grep_verify=False)
    assert {"A.#id", "B.#id", "A.tag", "B.tag"} <= set(_names(res, "unused_variables"))
    assert "BaseService.deadWork" in _names(res, "unused_functions")
    ts_only = _ts_hover_confidence(res)
    assert ts_only is not None

    _w(
        tmp_path,
        "py/engine.py",
        "from abc import ABC, abstractmethod\n\n\nclass Engine(ABC):\n    @abstractmethod\n    def hover(self):\n        raise NotImplementedError\n",
    )
    assert _ts_hover_confidence(_scan(tmp_path, conf=0, grep_verify=False)) == ts_only


def test_grep_ts_js_extensions_separated_exports_and_import_specifiers(tmp_path: Path):
    mts = _w(tmp_path, "src/a.mts", "export const x = 1;\n")
    cts = _w(tmp_path, "src/b.cts", "export const y = 2;\n")
    assert detect_language(str(mts)) == "typescript"
    assert detect_language(str(cts)) == "typescript"
    assert ".cts" in _LANG_BY_SUFFIX

    js = _w(tmp_path, "src/mod.js", "function localDead() { return 1; }\nexport const ok = 1;\n")
    _w(tmp_path, "src/other.js", "export function localDead() { return 2; }\nconsole.log(localDead());\n")
    verdict = _grep({"name": "localDead", "simple_name": "localDead", "type": "function", "file": str(js), "line": 1}, tmp_path)
    assert verdict is None or not verdict.alive

    spare = _w(tmp_path, "src/spare.ts", "function spare() { return 4 }\n\n\n\nexport { spare };\n")
    verdict = _grep({"name": "spare", "simple_name": "spare", "type": "function", "file": str(spare), "line": 1}, tmp_path)
    assert verdict is None or not verdict.alive

    client = _w(
        tmp_path,
        "perf/client.ts",
        "import { hc } from '../src/client'\nconst client = hc('/')\n",
    )
    verdict = _grep({"name": "client", "simple_name": "client", "type": "variable", "file": str(client), "line": 2}, tmp_path)
    assert verdict is None or not verdict.alive
