"""Core UAT tests for TS/JS dead-code graph precision, penalties, and grep routing."""

from __future__ import annotations

import json
from pathlib import Path

from skylos.analysis.penalties import apply_penalties
from skylos.analyzer import Skylos, analyze
from skylos.core.grep_verify import (
    detect_language,
    grep_verify_findings,
    multi_strategy_search,
)
from skylos.deadcode.test_only_zombies import _LANG_BY_SUFFIX
from skylos.visitors.base import Definition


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


def test_ts_private_method_isolation_and_confidence(tmp_path: Path):
    _w(tmp_path, "package.json", {"name": "app", "private": True, "main": "./src/index.ts"})
    _w(
        tmp_path,
        "src/service.ts",
        (
            "export class Service {\n"
            "  private deadSecret() { return 1; }\n"
            "  private liveHelper() { return 2; }\n"
            "  run() { return this.liveHelper(); }\n"
            "}\n"
        ),
    )
    _w(tmp_path, "src/other.ts", "export function callProp(obj: any) { return obj.deadSecret(); }\n")
    _w(
        tmp_path,
        "src/index.ts",
        'import { Service } from "./service";\nimport { callProp } from "./other";\nconsole.log(new Service().run(), callProp({ deadSecret: () => 0 }));\n',
    )
    fns = _names(_scan(tmp_path), "unused_functions")
    assert "Service.deadSecret" in fns
    assert "Service.liveHelper" not in fns
    assert fns["Service.deadSecret"]["confidence"] == 100
    assert "public_method" not in (fns["Service.deadSecret"].get("confidence_factors") or ())


def test_ts_cross_file_bare_ref_never_rescues_unimported_symbol(tmp_path: Path):
    _w(tmp_path, "package.json", {"name": "app", "private": True, "main": "./src/index.ts"})
    _w(tmp_path, "src/dead.ts", "function unexportedDead() { return 1; }\nexport function exportedDead() { return 2; }\nexport const live = 3;\n")
    _w(tmp_path, "src/index.ts", 'import { live } from "./dead";\nconst api: any = {};\nconsole.log(live, api.unexportedDead(), api.exportedDead());\n')
    fns = _names(_scan(tmp_path, grep_verify=False), "unused_functions")
    assert {"unexportedDead", "exportedDead"} <= set(fns)


def test_demoted_exported_class_revokes_synthetic_method_refs(tmp_path: Path):
    _w(tmp_path, "package.json", {"name": "app", "private": True, "main": "./src/index.ts"})
    _w(
        tmp_path,
        "src/models.ts",
        (
            "export class LiveClass { apiMethod() { return 1; } }\n"
            "export class InternalClass { deadMethod() { return 2; } liveMethod() { return 3; } }\n"
            "export function useInternal() { return new InternalClass().liveMethod(); }\n"
        ),
    )
    _w(tmp_path, "src/index.ts", 'import { LiveClass, useInternal } from "./models";\nconsole.log(new LiveClass(), useInternal());\n')
    res = _scan(tmp_path, grep_verify=False)
    assert "InternalClass.deadMethod" in _names(res, "unused_functions")
    assert "InternalClass.liveMethod" not in _names(res, "unused_functions")
    assert "LiveClass.apiMethod" not in _names(res, "unused_functions")


def test_colliding_ts_private_fields_and_python_penalties_scoped(tmp_path: Path):
    _w(tmp_path, "package.json", {"name": "app", "private": True, "main": "./src/index.ts"})
    _w(
        tmp_path,
        "src/fields.ts",
        (
            "export class A { #id = 1; private tag = 'a'; }\n"
            "export class B { #id = 2; private tag = 'b'; }\n"
            "class BaseService { deadWork() { return 1; } liveWork() { return 2; } }\n"
            "export function runBase() { return new BaseService().liveWork(); }\n"
        ),
    )
    _w(tmp_path, "src/index.ts", 'import { A, B, runBase } from "./fields";\nconsole.log(new A(), new B(), runBase());\n')
    res = _scan(tmp_path, grep_verify=False)
    uvars = _names(res, "unused_variables")
    assert {"A.#id", "B.#id", "A.tag", "B.tag"} <= set(uvars)
    assert "BaseService.deadWork" in _names(res, "unused_functions")

    class _V:
        test_decorated_lines: set[int] = set()
        inline_ignores: dict[int, set[str]] = {}

    class _F:
        detected_frameworks: set[str] = set()
        class_bases: dict[str, set[str]] = {}
        framework_decorated_lines: set[int] = set()

    d = Definition("__sentinel__", "variable", str(tmp_path / "m.mts"), 1)
    apply_penalties(Skylos(), d, _V(), _F())
    assert d.confidence == 100


def test_grep_verify_ts_js_extensions_and_binding_scope(tmp_path: Path):
    mts = _w(tmp_path, "src/a.mts", "export const x = 1;\n")
    cts = _w(tmp_path, "src/b.cts", "export const y = 2;\n")
    js = _w(tmp_path, "src/mod.js", "function localDead() { return 1; }\nexport const ok = 1;\n")
    _w(tmp_path, "src/other.js", "export function localDead() { return 2; }\nconsole.log(localDead());\n")
    assert detect_language(str(mts)) == "typescript"
    assert detect_language(str(cts)) == "typescript"
    assert ".cts" in _LANG_BY_SUFFIX

    finding = {"name": "localDead", "simple_name": "localDead", "type": "function", "file": str(js), "line": 1}
    verdicts = grep_verify_findings([finding], str(tmp_path), parallel=False, cache=None)
    assert all(v.verdict != "LIKELY_USED" for v in verdicts.values())
    assert multi_strategy_search(
        {"name": "Widget", "simple_name": "Widget", "type": "function", "file": str(_w(tmp_path, "src/w.tsx", "export function Widget() { return null; }\n")), "line": 1},
        str(tmp_path),
    ) == {}
