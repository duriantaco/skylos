"""ES module namespace imports used in JavaScript type annotations."""

import json
from pathlib import Path

import pytest

from skylos.analyzer import analyze
from skylos.core.safe_cache_io import write_text_no_symlink


def _scan(root, consumer, extension="js", other=False):
    main = f"main.{extension}"
    provider = (
        "export interface Wanted { k: number }\n"
        "export type Spare = number;\n"
        "export const val = 3;\n"
    )
    files = {
        "package.json": json.dumps({"private": True, "type": "module", "main": main}),
        main: 'import * as ns from "./lib.js";\n' + consumer,
        "lib.ts": provider,
    }
    if other:
        files["other.ts"] = provider
    for name, source in files.items():
        assert write_text_no_symlink(root / name, source, encoding="utf-8")
    result = json.loads(
        analyze(
            str(root),
            conf=0,
            grep_verify=False,
            enable_danger=False,
            enable_quality=False,
            enable_secrets=False,
            enable_dependency_hallucinations=False,
        )
    )
    assert not result.get("analysis_errors")
    return result


def _unused(result):
    return {
        (Path(item["file"]).name, item["name"])
        for item in result.get("unused_exports", [])
        if item["rule_id"] == "SKY-E004"
    }


@pytest.mark.parametrize("extension", ["js", "jsx", "mjs"])
@pytest.mark.parametrize(
    "declaration",
    [
        "/** @type {ns.Wanted} */\nexport let current;",
        "/** @type {Array<ns.Wanted>} */\nexport let current;",
        "/**\n * @param {ns.Wanted} item\n */\nexport function show(item) { return item; }",
    ],
)
def test_jsdoc_namespace_selects_the_named_type(tmp_path, extension, declaration):
    result = _scan(tmp_path, declaration + "\nconsole.log(ns.val);\n", extension)
    assert _unused(result) == {("lib.ts", "Spare")}


def test_jsdoc_only_reference_keeps_the_import(tmp_path):
    result = _scan(tmp_path, "/** @type {ns.Wanted[]} */\nexport let entries;\n")
    assert _unused(result) == {("lib.ts", "Spare")}
    assert not result.get("unused_imports")


def test_jsdoc_credits_only_the_bound_module(tmp_path):
    result = _scan(
        tmp_path,
        'import * as other from "./other.js";\n'
        "/** @type {other.Wanted} */\nexport let entry;\n"
        "console.log(ns.val, other.val);\n",
        other=True,
    )
    assert _unused(result) == {
        ("lib.ts", "Wanted"),
        ("lib.ts", "Spare"),
        ("other.ts", "Spare"),
    }


@pytest.mark.parametrize(
    "comment",
    [
        "/** ns.Wanted */",
        "/** @example @type {ns.Wanted} */",
        "/** Example ` @type {ns.Wanted}` */",
        '/** Example " @type {ns.Wanted}" */',
        "/**\n * ```js\n * @type {ns.Wanted}\n * ```\n */",
        "console.log(ns.val); /** @type {ns.Wanted} */",
        "/** {@link @type {ns.Wanted}} */",
        '/** @type {"ns.Wanted"} */',
        "/** @type {`ns.Wanted`} */",
        "/** @type {other.ns.Wanted} */",
        "/** @type {other . ns.Wanted} */",
        "/** @type {subns.Wanted} */",
        "/** @type {ns.WantedExtra} */",
        "/** @template ns\n * @param {ns.Wanted} x */",
        "/** @type {ns.Wanted} */\n// detached",
    ],
)
def test_prose_literals_and_other_bindings_are_not_uses(tmp_path, comment):
    result = _scan(tmp_path, f"{comment}\nexport let current;\nconsole.log(ns.val);\n")
    assert _unused(result) == {("lib.ts", "Wanted"), ("lib.ts", "Spare")}


def test_jsdoc_in_shadowing_scope_is_not_a_namespace_read(tmp_path):
    result = _scan(
        tmp_path,
        "export function show(ns) {\n"
        "  /** @type {ns.Wanted} */\n"
        "  let current; return current;\n"
        "}\nconsole.log(ns.val);\n",
    )
    assert _unused(result) == {("lib.ts", "Wanted"), ("lib.ts", "Spare")}
