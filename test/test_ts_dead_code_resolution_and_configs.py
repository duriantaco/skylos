import json
from pathlib import Path

from skylos.analyzer import analyze
from skylos.core.js_api_surface_utils import has_js_source_suffix
from skylos.visitors.languages.typescript.analysis import (
    _build_ts_import_graph,
    _discover_esbuild_config_entries,
    _discover_ts_reachability_entry_files,
    _discover_tsup_config_entries,
    _discover_vitest_config_entries,
    _esbuild_config_entries_with_status,
    _workspace_package_roots,
    resolve_ts_module,
)
from skylos.visitors.languages.typescript.build_configs import load_jest_configs
from skylos.visitors.languages.typescript.core import Definition
from skylos.visitors.languages.typescript.nextjs import (
    is_nextjs_convention_export,
    is_nextjs_metadata_file,
    is_nextjs_route_segment_file,
)
from skylos.visitors.languages.typescript.package_types_exports import (
    types_only_pattern_files,
)
from skylos.visitors.languages.typescript.plugin_facts import enabled_plugins
from skylos.visitors.languages.typescript.resolve import (
    MonorepoResolver,
    _resolve_path_target,
)
from skylos.visitors.languages.typescript.script_inputs import (
    ScriptInputs,
    package_script_inputs,
)
from skylos.visitors.languages.typescript.tool_configs import is_tool_config_file
from skylos.visitors.languages.typescript.workspace import discover_workspace_inventory


def _w(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _def(name: str, file: Path, line: int, *, exported: bool) -> Definition:
    d = Definition(name, "function", str(file), line)
    d.is_exported = exported
    return d


def test_consume_all_exports_and_aliased_import_graph(tmp_path):
    mod = _w(tmp_path / "mod.ts", "export function pub() {}\nfunction priv() {}\n")
    named = _w(tmp_path / "named.ts", "export function live() {}\nexport function dead() {}\n")
    entry = _w(tmp_path / "entry.ts", "")
    defs = {
        f"{mod}:pub": _def("pub", mod, 1, exported=True),
        f"{mod}:priv": _def("priv", mod, 2, exported=False),
        f"{named}:live": _def("live", named, 1, exported=True),
        f"{named}:dead": _def("dead", named, 2, exported=True),
    }
    raw = {
        str(entry): [
            {"source": "./mod", "names": [], "consume_all_exports": True},
            {"source": "./named", "names": ["live as renamed"]},
        ]
    }
    _build_ts_import_graph(raw, defs, MonorepoResolver(str(tmp_path)))
    assert defs[f"{mod}:pub"].references > 0 and defs[f"{mod}:priv"].references == 0
    assert defs[f"{named}:live"].references > 0 and defs[f"{named}:dead"].references == 0


def test_tsconfig_paths_replace_on_extends_and_longest_prefix_wins(tmp_path):
    _w(tmp_path / "base1.json", '{"compilerOptions":{"paths":{"@*":["${configDir}/src/*"]}}}')
    _w(tmp_path / "base2.json", '{"compilerOptions":{"paths":{"@ui/*":["${configDir}/ui/*"],"@app/*":["${configDir}/fallback/*"]}}}')
    _w(tmp_path / "tsconfig.json", '{"extends":["./base1.json","./base2.json"]}')
    app, btn = _w(tmp_path / "src/app.ts", ""), _w(tmp_path / "ui/btn.ts", "")
    _w(tmp_path / "src/util.ts", "")
    _w(tmp_path / "config.ts", "")
    resolver = MonorepoResolver(str(tmp_path))
    assert resolver.resolve("@util", str(app)) is None
    assert resolver.resolve("@ui/btn", str(app)) == str(btn.resolve())
    assert resolver.resolve("config", str(app)) is None

    sub = tmp_path / "sub"
    _w(sub / "tsconfig.json", '{"compilerOptions":{"paths":{"@lib/ui/*":["./missing/*"],"@lib/*":["./lib/*"]}}}')
    _w(sub / "lib/ui/btn.ts", "")
    other = _w(sub / "lib/other.ts", "")
    sub_app = _w(sub / "app.ts", "")
    assert resolver.resolve("@lib/ui/btn", str(sub_app)) is None
    assert resolver.resolve("@lib/other", str(sub_app)) == str(other.resolve())

    child_base = tmp_path / "child_base"
    _w(child_base / "parent.json", '{"compilerOptions":{"paths":{"@util":["./x.ts"]}}}')
    _w(child_base / "tsconfig.json", '{"extends":"./parent.json","compilerOptions":{"baseUrl":"./sub"}}')
    _w(child_base / "x.ts", "")
    expected_sub = _w(child_base / "sub/x.ts", "")
    c_app = _w(child_base / "app.ts", "")
    assert MonorepoResolver(str(child_base)).resolve("@util", str(c_app)) == str(expected_sub.resolve())

    ws_ext = tmp_path / "ws_ext"
    _w(ws_ext / "package.json", '{"name":"mono","private":true,"workspaces":["packages/*","configs/*"]}')
    _w(
        ws_ext / "configs/cfg_a/package.json",
        '{"name":"cfg-a","private":true,"exports":{"./*":{"default":"./*.json"}}}',
    )
    _w(
        ws_ext / "configs/cfg_a/base.json",
        '{"compilerOptions":{"baseUrl":".","paths":{"@only-from-ws/*":["../../packages/ui/src/*"]}}}',
    )
    _w(
        ws_ext / "configs/cfg_b/package.json",
        '{"name":"cfg-b","private":true,"exports":{"./*":{"default":"./*.json"}}}',
    )
    _w(
        ws_ext / "configs/cfg_b/base.json",
        '{"compilerOptions":{"baseUrl":".","paths":{"@only-from-ws/*":["../../packages/alt/src/*"]}}}',
    )
    _w(ws_ext / "packages/ui/package.json", '{"name":"@acme/ui","private":true}')
    _w(ws_ext / "packages/ui/tsconfig.json", '{"extends":"cfg-a/base"}')
    ws_utils = _w(ws_ext / "packages/ui/src/utils.ts", "export const ok = 1;\n")
    ws_alt = _w(ws_ext / "packages/alt/src/utils.ts", "export const alt = 2;\n")
    ws_comp = _w(ws_ext / "packages/ui/src/comp.ts", 'import { ok } from "@only-from-ws/utils";\n')
    assert MonorepoResolver(str(ws_ext)).resolve("@only-from-ws/utils", str(ws_comp)) == str(ws_utils.resolve())
    _w(
        ws_ext / "configs/cfg_a/package.json",
        '{"name":"cfg-b","private":true,"exports":{"./*":{"default":"./*.json"}}}',
    )
    _w(
        ws_ext / "configs/cfg_b/package.json",
        '{"name":"cfg-a","private":true,"exports":{"./*":{"default":"./*.json"}}}',
    )
    assert MonorepoResolver(str(ws_ext)).resolve("@only-from-ws/utils", str(ws_comp)) == str(ws_alt.resolve())
    _w(ws_ext / "packages/ui/tsconfig.json", "{}")
    assert MonorepoResolver(str(ws_ext)).resolve("@only-from-ws/utils", str(ws_comp)) is None

    ws_neg = tmp_path / "ws_neg"
    _w(ws_neg / "package.json", '{"name":"mono-neg","private":true,"workspaces":["packages/*"]}')
    _w(ws_neg / "packages/a/package.json", '{"name":"old","private":true}')
    _w(
        ws_neg / "packages/a/base.json",
        '{"compilerOptions":{"baseUrl":".","paths":{"@neg-alias/*":["../../src/*"]}}}',
    )
    _w(ws_neg / "tsconfig.json", '{"extends":"new/base.json"}')
    neg_target = _w(ws_neg / "src/target.ts", "export const x = 1;\n")
    neg_app = _w(ws_neg / "src/app.ts", 'import { x } from "@neg-alias/target";\n')
    assert MonorepoResolver(str(ws_neg)).resolve("@neg-alias/target", str(neg_app)) is None
    _w(ws_neg / "packages/a/package.json", '{"name":"new","private":true}')
    assert MonorepoResolver(str(ws_neg)).resolve("@neg-alias/target", str(neg_app)) == str(neg_target.resolve())

    nm_ext = tmp_path / "nm_ext"
    _w(
        nm_ext / "node_modules/cfg/package.json",
        '{"name":"cfg","exports":{"./*":{"node":[null,"./missing/*.json","./profiles/*.json"],"default":"./fallback/*.json"}}}',
    )
    _w(
        nm_ext / "node_modules/cfg/profiles/base.json",
        '{"compilerOptions":{"baseUrl":".","paths":{"@nm-alias/*":["../../../src/*"]}}}',
    )
    _w(nm_ext / "tsconfig.json", '{"extends":"cfg/base"}')
    nm_target = _w(nm_ext / "src/target.ts", "export const t = 1;\n")
    nm_app = _w(nm_ext / "src/app.ts", 'import { t } from "@nm-alias/target";\n')
    assert MonorepoResolver(str(nm_ext)).resolve("@nm-alias/target", str(nm_app)) == str(nm_target.resolve())

    nm_req = tmp_path / "nm_req"
    _w(
        nm_req / "node_modules/rcfg/package.json",
        '{"name":"rcfg","exports":{"./*":{"types":null,"require":"./req/*.json","default":"./def/*.json"}}}',
    )
    _w(
        nm_req / "node_modules/rcfg/req/base.json",
        '{"compilerOptions":{"baseUrl":".","paths":{"@req-alias/*":["../../../src/*"]}}}',
    )
    _w(nm_req / "tsconfig.json", '{"extends":"rcfg/base"}')
    nm_req_target = _w(nm_req / "src/target.ts", "export const r = 1;\n")
    nm_req_app = _w(nm_req / "src/app.ts", 'import { r } from "@req-alias/target";\n')
    assert MonorepoResolver(str(nm_req)).resolve("@req-alias/target", str(nm_req_app)) == str(nm_req_target.resolve())


def test_root_dirs_root_relative_query_suffix_and_nested_package_dir(tmp_path):
    _w(tmp_path / "tsconfig.json", '{"compilerOptions":{"rootDirs":["src","generated"]}}')
    app, gen = _w(tmp_path / "src/app.ts", ""), _w(tmp_path / "generated/types.ts", "")
    asset, nested = _w(tmp_path / "src/worker.ts", ""), _w(tmp_path / "src/widget/custom.ts", "")
    _w(tmp_path / "src/widget/package.json", '{"main":"./custom.ts"}')
    resolver = MonorepoResolver(str(tmp_path))
    assert resolve_ts_module("./types", str(app), resolver) == str(gen.resolve())
    assert resolve_ts_module("/src/worker?worker", str(app), resolver) == str(asset.resolve())
    assert resolve_ts_module("./widget", str(app), resolver) == str(nested.resolve())
    assert resolve_ts_module("/etc/passwd", str(app), resolver) is None


def test_output_mapping_requires_tsconfig_proof_and_keeps_handwritten_files(tmp_path):
    _w(
        tmp_path / "package.json",
        json.dumps(
            {
                "name": "app",
                "scripts": {"verify": "node emitted/scripts/verify.js", "cli": "node lib/cli.js"},
                "exports": {"./feat/*": "./emitted/feat/*.js", "./internal/*": None},
            }
        ),
    )
    _w(tmp_path / "tsconfig.json", '{"compilerOptions":{"rootDir":"source","outDir":"emitted"},"include":["source/**/*"]}')
    verify = _w(tmp_path / "source/scripts/verify.ts", "export const ok = 1;\n")
    feat = _w(tmp_path / "source/feat/a.ts", "export const a = 1;\n")
    _w(tmp_path / "source/internal/secret.ts", "export const s = 1;\n")
    handwritten = _w(tmp_path / "lib/cli.js", "console.log('real');\n")
    prod_cli = _w(tmp_path / "lib/prod/cli.js", "console.log('prod');\n")
    unrelated = _w(tmp_path / "src/cli.ts", "export const unrelated = 1;\n")
    caller = _w(tmp_path / "source/index.ts", "")
    inputs = ScriptInputs()
    package_script_inputs(str(tmp_path), inputs)
    assert str(verify.resolve()) in inputs.entries
    assert str(handwritten.resolve()) in inputs.entries
    assert str(unrelated.resolve()) not in inputs.entries
    assert _resolve_path_target(str(tmp_path), "./lib/prod/cli.js") == str(prod_cli)
    resolver = MonorepoResolver(str(tmp_path))
    assert resolver.resolve("app/feat/a", str(caller)) == str(feat.resolve())
    assert resolver.resolve("app/internal/secret", str(caller)) is None

    for mode, extra in (
        ("decl_only", {"declaration": True, "emitDeclarationOnly": True}),
        ("no_emit", {"noEmit": True}),
    ):
        for out_dir in ("lib", "dist", "out"):
            sub = tmp_path / f"{mode}_{out_dir}"
            _w(sub / "tsconfig.json", json.dumps({"compilerOptions": {"rootDir": "src", "outDir": out_dir, **extra}}))
            js_file = _w(sub / out_dir / "cli.js", "console.log('handwritten');\n")
            ts_file = _w(sub / "src/cli.ts", "export const cli = 1;\n")
            assert _resolve_path_target(str(sub), f"{out_dir}/cli.js") == str(js_file)
            if mode == "decl_only":
                assert _resolve_path_target(str(sub), f"{out_dir}/cli.d.ts") == str(ts_file)

    for out_dir in ("dist", "out"):
        no_ts = tmp_path / f"no_tsconfig_{out_dir}"
        _w(no_ts / "package.json", json.dumps({"name": f"no-ts-{out_dir}", "bin": f"./{out_dir}/cli.js"}))
        real_js = _w(no_ts / out_dir / "cli.js", "console.log('real');\n")
        _w(no_ts / "src/cli.ts", "export const spec = 1;\n")
        assert _resolve_path_target(str(no_ts), f"./{out_dir}/cli.js") == str(real_js)


def test_package_imports_scope_conditions_and_over_64_exports(tmp_path):
    exports = {f"./m{i}": f"./src/m{i}.ts" for i in range(70)}
    exports.update(
        {
            ".": "./src/node.ts",
            "./arr": ["./src/absent.ts", "./src/node.ts"],
            "./nested_def": {"default": {"browser": "./src/esm.ts"}, "node": "./src/node.ts"},
            "./addons": {"node-addons": "./src/node.ts", "node": "./src/esm.ts"},
            "./bad_rel": "src/node.ts",
            "./bad_trav": "./src/../src/node.ts",
        }
    )
    imports = {
        "#util": "./src/util.ts",
        "#cond": {"node": "./src/node.ts", "import": "./src/esm.ts"},
        "#dual": {"import": "./src/esm.ts", "require": "./src/cjs.ts"},
        "#inactive": {"development": "./src/esm.ts"},
        "#missing": {"node": "./src/absent.ts", "default": "./src/node.ts"},
        "#sync": {"module-sync": "./src/node.ts", "import": "./src/esm.ts"},
    }
    _w(
        tmp_path / "package.json",
        json.dumps(
            {
                "name": "lib",
                "imports": imports,
                "browser": {"./src/node.ts": "./src/browser.ts"},
                "exports": exports,
            }
        ),
    )
    _w(tmp_path / "src/cjs/package.json", '{"type":"commonjs"}')
    nested_caller, caller = _w(tmp_path / "src/cjs/caller.ts", ""), _w(tmp_path / "src/caller.ts", "")
    util, node_f = _w(tmp_path / "src/util.ts", "export const u = 1;\n"), _w(tmp_path / "src/node.ts", "")
    esm_f, cjs_f = _w(tmp_path / "src/esm.ts", "export function esmOnly() { return 1; }\n"), _w(tmp_path / "src/cjs.ts", "")
    _w(tmp_path / "src/stray.ts", "export const stray = 1;\n")
    _w(tmp_path / "src/browser.ts", "export function browserFn() { return 1; }\n")
    for i in range(70):
        _w(tmp_path / f"src/m{i}.ts", f"export const v{i} = {i};\n")
    _w(tmp_path / "src/orphan.ts", "export const dead = 1;\n")
    resolver = MonorepoResolver(str(tmp_path))
    assert resolver.resolve("#util", str(caller)) == str(util.resolve())
    assert resolver.resolve("#util", str(nested_caller)) is None
    assert resolver.resolve("#cond", str(caller)) == str(node_f.resolve())
    assert resolver.resolve("#dual", str(caller), import_kind="import") == str(esm_f.resolve())
    assert resolver.resolve("#dual", str(caller), import_kind="require") == str(cjs_f.resolve())
    assert resolver.resolve("#inactive", str(caller)) is None
    assert resolver.resolve("#missing", str(caller)) is None
    assert resolver.resolve("#sync", str(caller)) == str(node_f.resolve())
    assert resolver.resolve("lib/arr", str(caller)) is None
    assert resolver.resolve("lib/nested_def", str(caller)) == str(node_f.resolve())
    assert resolver.resolve("lib/addons", str(caller)) == str(node_f.resolve())
    assert resolver.resolve("lib/bad_rel", str(caller)) is None
    assert resolver.resolve("lib/bad_trav", str(caller)) is None
    assert resolver.resolve("lib/stray", str(caller)) is None
    res = json.loads(analyze(str(tmp_path), conf=0, exclude_folders=[]))
    assert "browserFn" not in {x["name"] for x in res["unused_functions"]}
    assert "v69" not in {x["name"] for key in ("unused_variables", "unused_exports") for x in res.get(key, [])}
    unused_files = {Path(x["file"]).name for x in res.get("unused_files", [])}
    assert "m69.ts" not in unused_files
    assert "orphan.ts" in unused_files

    rk = tmp_path / "reexport_kind"
    _w(rk / "package.json", json.dumps({"name": "rk", "private": True, "main": "./src/main.ts", "imports": {"#esm": {"import": "./src/esm.ts"}}}))
    _w(rk / "src/esm.ts", "export function esmTarget() { return 1; }\n")
    _w(rk / "src/helper.ts", "export const helper = 1;\n")
    _w(rk / "src/barrel.ts", 'export { helper } from "./helper";\n')
    _w(rk / "src/main.ts", 'import { helper } from "./barrel";\nconst m = require("#esm");\nconsole.log(helper, m.esmTarget());\n')
    rk_res = json.loads(analyze(str(rk), conf=0, grep_verify=False, exclude_folders=[]))
    assert "esm.ts" in {Path(x["file"]).name for x in rk_res.get("unused_files", [])}
    assert "esmTarget" in {x["name"] for x in rk_res.get("unused_functions", [])}

    types_pkg = tmp_path / "types_only_pkg"
    _w(
        types_pkg / "tsconfig.json",
        '{"compilerOptions":{"rootDir":"src","outDir":"dist","declaration":true},"include":["src/utils/**/*","src/*.api.ts"]}',
    )
    ok_t = _w(
        types_pkg / "src/utils/ok.ts",
        'import type { Trans } from "../trans/\\u0064ep";\n'
        "export type Ok = Trans;\n"
        'export function fakeReq(require: (s: string) => number) { return require("../other/excluded"); }\n'
        '/// <reference path="../plain.ts" />\n',
    )
    trans_t = _w(types_pkg / "src/trans/dep.ts", "export type Trans = string;\nexport type Extra = number;\n")
    secret_t = _w(types_pkg / "src/utils/secret.ts", "export type Secret = string;\n")
    api_t = _w(types_pkg / "src/foo.api.ts", "export type Api = number;\n")
    excluded_t = _w(types_pkg / "src/other/excluded.ts", "export type Excluded = number;\n")
    plain_t = _w(types_pkg / "src/plain.ts", "export type Plain = number;\n")
    analysed = {str(p.resolve()) for p in (ok_t, trans_t, secret_t, api_t, excluded_t, plain_t)}
    matched = types_only_pattern_files(
        str(types_pkg),
        {
            "./utils/*": {"types": "./dist/utils/*.d.ts"},
            "./utils/secret": None,
            "./trans/*": {"types": "./dist/trans/*.d.ts"},
            "./api/*": {"types": "./dist/*.api.d.ts"},
            "./other/*": {"types": "./dist/other/*.d.ts"},
        },
        analysed,
        str(types_pkg),
    )
    assert {str(ok_t.resolve()), str(trans_t.resolve()), str(api_t.resolve())} <= matched
    assert not {str(secret_t.resolve()), str(excluded_t.resolve()), str(plain_t.resolve())} & matched


def test_workspace_discovery_lerna_rush_and_tsconfig_references(tmp_path):
    _w(tmp_path / "lerna.json", '{"packages":["lerna/*"]}')
    _w(tmp_path / "rush.json", '{"projects":[{"projectFolder":"rush/b"}]}')
    _w(tmp_path / "tsconfig.json", '{"references":[{"path":"refs/c"}]}')
    a, b, c = _w(tmp_path / "lerna/a/src/index.ts", ""), _w(tmp_path / "rush/b/src/index.ts", ""), _w(tmp_path / "refs/c/src/index.ts", "")
    _w(tmp_path / "lerna/a/package.json", '{"name":"@w/a","main":"src/index.ts"}')
    _w(tmp_path / "rush/b/package.json", '{"name":"@w/b","main":"src/index.ts"}')
    _w(tmp_path / "refs/c/package.json", '{"name":"@w/c","main":"src/index.ts"}')
    roots = {p.resolve() for p in _workspace_package_roots(discover_workspace_inventory(tmp_path))}
    assert {a.parents[1].resolve(), b.parents[1].resolve(), c.parents[1].resolve()} <= roots
    resolver = MonorepoResolver(str(tmp_path))
    assert resolver.resolve("@w/a", str(b)) == str(a.resolve()) and resolver.resolve("@w/b", str(a)) == str(b.resolve()) and resolver.resolve("@w/c", str(a)) == str(c.resolve())


def test_config_entry_discovery_tsup_vitest_jest_and_esbuild_roots(tmp_path):
    pkg = tmp_path / "cfg_pkg"
    _w(
        pkg / "package.json",
        json.dumps(
            {
                "name": "cfg",
                "scripts": {
                    "build": "node build.cjs",
                    "esm": "node build_esm.mjs",
                    "mixed": "node build_mixed.cjs",
                },
            }
        ),
    )
    e1, e2, e3 = _w(pkg / "src/entries/a.ts", ""), _w(pkg / "src/entries/skip.ts", ""), _w(pkg / "src/esbuild_in.ts", "")
    called_e = _w(pkg / "src/called.ts", "")
    cond_e = _w(pkg / "src/cond.ts", "")
    alias_e = _w(pkg / "src/alias.ts", "")
    local_alias_e = _w(pkg / "src/local_alias.ts", "")
    bracket_e = _w(pkg / "src/bracket.ts", "")
    deferred_e = _w(pkg / "src/deferred.ts", "")
    esm_e = _w(pkg / "src/esm_def.ts", "")
    mixed_eb_e = _w(pkg / "src/mixed_eb.ts", "")
    iter_gen_e = _w(pkg / "src/iter_gen.ts", "")
    elide_gen_e = _w(pkg / "src/elide_gen.ts", "")
    alias_gen_e = _w(pkg / "src/alias_gen.ts", "")
    ret_gen_e = _w(pkg / "src/ret_gen.ts", "")
    rec_gen_e = _w(pkg / "src/rec_gen.ts", "")
    mut_arr_gen_e = _w(pkg / "src/mut_arr_gen.ts", "")
    esc_mut_gen_e = _w(pkg / "src/esc_mut_gen.ts", "")
    esc_fn_e = _w(pkg / "src/esc_fn.ts", "")
    param_def_e = _w(pkg / "src/param_def.ts", "")
    destr_def_e = _w(pkg / "src/destr_def.ts", "")
    absent_def_e = _w(pkg / "src/absent_def.ts", "")
    nested_e = _w(pkg / "src/nested.ts", "")
    wp_e = _w(pkg / "src/wp.ts", "")
    ghost = _w(pkg / "src/ghost.ts", "")
    ghost_gen = _w(pkg / "src/ghost_gen.ts", "")
    ghost_second_yield = _w(pkg / "src/ghost_second_yield.ts", "")
    ghost_delegated = _w(pkg / "src/ghost_delegated.ts", "")
    ghost_str_yield = _w(pkg / "src/ghost_str_yield.ts", "")
    ghost_destr = _w(pkg / "src/ghost_destr.ts", "")
    ghost_ret = _w(pkg / "src/ghost_ret.ts", "")
    ghost_shadow = _w(pkg / "src/ghost_shadow.ts", "")
    ghost_wp = _w(pkg / "src/ghost_wp.ts", "")
    teardown, setup = _w(pkg / "test/teardown.ts", ""), _w(pkg / "test/setup.ts", "")
    tsup_cfg = _w(pkg / "tsdown.config.ts", 'export default [{entry:["src/entries/*.ts","!src/entries/skip.ts"]}];')
    vitest_cfg = _w(pkg / "vitest.config.ts", 'export default () => ({test:{globalTeardown:"test/teardown.ts",projects:[{test:{setupFiles:["test/setup.ts"]}}]}});')
    loop_cfg = _w(pkg / "loop/vitest.config.ts", "const project = { test: { projects: [() => project] } };\nexport default project;\n")
    build_cjs = _w(
        pkg / "build.cjs",
        'const esbuild = require("esbuild");\n'
        'function neverCalled() { return esbuild.build({entryPoints:["src/ghost.ts"]}); }\n'
        'function* uniterated() { esbuild.build({entryPoints:["src/ghost_gen.ts"]}); }\n'
        'uniterated();\n'
        'function* iterated() { yield esbuild.build({entryPoints:["src/iter_gen.ts"]}); }\n'
        'iterated().next();\n'
        'function* elided() { yield esbuild.build({entryPoints:["src/elide_gen.ts"]}); }\n'
        'const [,] = elided();\n'
        'function* aliasedGen() { yield esbuild.build({entryPoints:["src/alias_gen.ts"]}); }\n'
        'const goGen = aliasedGen;\n'
        'goGen().next();\n'
        'function* retGen() { yield esbuild.build({entryPoints:["src/ret_gen.ts"]}); }\n'
        'function wrapRetGen() { return retGen(); }\n'
        'wrapRetGen().next();\n'
        'function* recGen() { yield esbuild.build({entryPoints:["src/rec_gen.ts"]}); }\n'
        'function passId(x) { return x; }\n'
        'function recGo(flag) { if (flag) return passId(recGo(false)); return recGen(); }\n'
        'recGo(true).next();\n'
        'function* twoYields() { yield 1; yield esbuild.build({entryPoints:["src/ghost_second_yield.ts"]}); }\n'
        'twoYields().next();\n'
        'function* delA() { yield 1; }\n'
        'function* delB() { yield* delA(); yield esbuild.build({entryPoints:["src/ghost_delegated.ts"]}); }\n'
        'delB().next();\n'
        'function* delStr() { yield* "ab"; yield esbuild.build({entryPoints:["src/ghost_str_yield.ts"]}); }\n'
        'delStr().next();\n'
        'const mutIds = [1, 2];\n'
        'mutIds.pop();\n'
        'function* mutArrGen() { yield* mutIds; esbuild.build({entryPoints:["src/mut_arr_gen.ts"]}); }\n'
        'const mig = mutArrGen(); mig.next(); mig.next();\n'
        'const escIds = [1, 2];\n'
        '\\u0065scIds.pop();\n'
        'function* escMutGen() { yield* escIds; esbuild.build({entryPoints:["src/esc_mut_gen.ts"]}); }\n'
        'const emg = escMutGen(); emg.next(); emg.next();\n'
        'function \\u0072unEsc() { return esbuild.build({entryPoints:["src/esc_fn.ts"]}); }\n'
        '\\u0072unEsc();\n'
        'function withDef(job = esbuild.build({entryPoints:["src/param_def.ts"]})) { return job; }\n'
        'withDef();\n'
        'function withDestr({ job = esbuild.build({entryPoints:["src/destr_def.ts"]}) }) { return job; }\n'
        'withDestr({});\n'
        'const absentVal = undefined;\n'
        'function withAbsent({ job = esbuild.build({entryPoints:["src/absent_def.ts"]}) }) { return job; }\n'
        'withAbsent({ job: absentVal });\n'
        'function withDestrSupplied({ job = esbuild.build({entryPoints:["src/ghost_destr.ts"]}) }) { return job; }\n'
        'withDestrSupplied({ job: 1 });\n'
        'function outerRun() { function innerStart() { return esbuild.build({entryPoints:["src/nested.ts"]}); } return innerStart(); }\n'
        'outerRun();\n'
        'function shadowReq(require) { const fake = require("esbuild"); return fake.build({entryPoints:["src/ghost_shadow.ts"]}); }\n'
        'shadowReq(() => ({ build() {} }));\n'
        'function afterReturn() { return; esbuild.build({entryPoints:["src/ghost_ret.ts"]}); }\n'
        'afterReturn();\n'
        'function start() { esbuild.build({entryPoints:["src/called.ts"]}); }\n'
        'start();\n'
        'function localRun() { const b = esbuild.build; b({entryPoints:["src/local_alias.ts"]}); }\n'
        'localRun();\n'
        'function deferredRun() { esbuild.build(deferredOpts); }\n'
        'const deferredOpts = {entryPoints:["src/deferred.ts"]};\n'
        'deferredRun();\n'
        'esbuild["build"]({entryPoints:["src/bracket.ts"]});\n'
        'if (true) { esbuild.build({entryPoints:["src/cond.ts"]}); }\n'
        'const runBuild = esbuild.build; runBuild({entryPoints:["src/alias.ts"]});\n'
        + "".join(f"const b{i} = esbuild.build;\n" for i in range(10))
        + '(async () => { await b9({entryPoints:["src/esbuild_in.ts"]}); })();\n',
    )
    _w(pkg / "build_esm.mjs", 'import esbuild from "esbuild";\nesbuild.build({entryPoints:["src/esm_def.ts"]});\n')
    _w(
        pkg / "build_mixed.cjs",
        'const esbuild = require("esbuild");\nconst webpack = require("webpack");\n'
        'esbuild.build({entryPoints:["src/mixed_eb.ts"]});\n'
        'webpack({entry:"./src/wp.ts"});\n'
        'if (false) { webpack({entry:"./src/ghost_wp.ts"}); }\n',
    )
    _w(pkg / "jest.config.js", 'module.exports = async () => ({setupFilesAfterEnv:["<rootDir>/test/setup.ts"]});')
    aliases_src = ",".join(f'"@a{i}":"./src/entries/a.ts"' for i in range(600))
    _w(pkg / "vite.config.ts", f"export default () => ({{resolve:{{alias:{{{aliases_src}}}}}}});\n")
    sources = (
        e1, e2, e3, called_e, cond_e, alias_e, local_alias_e, bracket_e, deferred_e,
        esm_e, mixed_eb_e, iter_gen_e, elide_gen_e, alias_gen_e, ret_gen_e, rec_gen_e, mut_arr_gen_e, esc_mut_gen_e, esc_fn_e, param_def_e, destr_def_e, absent_def_e, nested_e, wp_e,
        ghost, ghost_gen, ghost_second_yield, ghost_delegated, ghost_str_yield, ghost_destr, ghost_ret, ghost_shadow, ghost_wp, teardown, setup,
    )
    ts_files = {str(p.resolve()) for p in sources}
    assert _discover_tsup_config_entries(str(tsup_cfg), ts_files, str(pkg)) == {str(e1.resolve())}
    assert _discover_vitest_config_entries(str(vitest_cfg), ts_files, str(pkg)) == {str(teardown.resolve()), str(setup.resolve())}
    assert _discover_vitest_config_entries(str(loop_cfg), ts_files, str(pkg / "loop")) == set()
    assert _discover_esbuild_config_entries(str(build_cjs), ts_files, str(pkg)) == {
        str(p.resolve()) for p in (e3, called_e, cond_e, alias_e, local_alias_e, bracket_e, deferred_e, iter_gen_e, elide_gen_e, alias_gen_e, ret_gen_e, rec_gen_e, mut_arr_gen_e, esc_mut_gen_e, esc_fn_e, param_def_e, destr_def_e, absent_def_e, nested_e)
    }
    roots = _discover_ts_reachability_entry_files([str(p) for p in sources], project_root=str(pkg))
    assert {str(p.resolve()) for p in (e3, called_e, cond_e, alias_e, local_alias_e, bracket_e, deferred_e, esm_e, mixed_eb_e, iter_gen_e, elide_gen_e, alias_gen_e, ret_gen_e, rec_gen_e, mut_arr_gen_e, esc_mut_gen_e, esc_fn_e, param_def_e, destr_def_e, absent_def_e, nested_e, wp_e)} <= roots
    assert not {str(p.resolve()) for p in (ghost, ghost_gen, ghost_second_yield, ghost_delegated, ghost_str_yield, ghost_destr, ghost_ret, ghost_shadow, ghost_wp)} & roots
    assert str(setup.resolve()) in load_jest_configs(str(pkg))[0].entry_files
    assert MonorepoResolver(str(pkg)).resolve("@a599", str(e2)) == str(e1.resolve())

    vite_sp = tmp_path / "vite_spread_4095"
    _w(vite_sp / "package.json", '{"name":"vite-sp","private":true,"main":"./src/index.ts"}')
    _w(vite_sp / "src/live.ts", "export function liveVal() { return 1; }\n")
    _w(vite_sp / "src/spare.ts", "export function spareVal() { return 0; }\n")
    _w(vite_sp / "src/orphan.ts", "export function orphanVal() { return 0; }\n")
    _w(vite_sp / "src/index.ts", 'import { liveVal } from "@a";\nconsole.log(liveVal());\n')
    pad_4095 = ",\n".join(f'"@p{i}":"./src/missing.ts"' for i in range(4095))
    _w(
        vite_sp / "vite.config.ts",
        'const extra = {"@z":"./src/missing.ts","@a":"./src/live.ts"};\n'
        f'export default {{resolve:{{alias:{{{pad_4095},"@a":"./src/spare.ts",...extra}}}}}};\n',
    )
    vs_res = json.loads(analyze(str(vite_sp), conf=0, grep_verify=False, exclude_folders=[]))
    assert not vs_res.get("analysis_errors"), vs_res.get("analysis_errors")
    vs_unused = {Path(x["file"]).name for x in vs_res.get("unused_files", [])}
    vs_fns = {x["name"] for x in vs_res.get("unused_functions", [])}
    assert "live.ts" not in vs_unused and "orphan.ts" in vs_unused
    assert "liveVal" not in vs_fns and {"spareVal", "orphanVal"} <= vs_fns

    vite_tern = tmp_path / "vite_ternary_computed"
    _w(vite_tern / "package.json", '{"name":"vite-tc","private":true,"main":"./src/index.ts"}')
    _w(vite_tern / "src/live.ts", "export function liveT() { return 1; }\n")
    _w(vite_tern / "src/spare.ts", "export function spareT() { return 0; }\n")
    _w(vite_tern / "src/other.ts", "export function otherT() { return 0; }\n")
    _w(vite_tern / "src/index.ts", 'import { liveT } from "@t";\nconsole.log(liveT());\n')
    _w(
        vite_tern / "vite.config.ts",
        'const otherKey = "@other";\n'
        'export default {resolve:{alias:{...(true ? {"@t":"./src/live.ts"} : {"@t":"./src/spare.ts"}), [otherKey]: "./src/other.ts"}}};\n',
    )
    vt_res = json.loads(analyze(str(vite_tern), conf=0, grep_verify=False, exclude_folders=[]))
    assert not vt_res.get("analysis_errors"), vt_res.get("analysis_errors")
    vt_fns = {x["name"] for x in vt_res.get("unused_functions", [])}
    assert "liveT" not in vt_fns and {"spareT", "otherT"} <= vt_fns

    vite_sh = tmp_path / "vite_shadow_key"
    _w(vite_sh / "package.json", '{"name":"vite-sh","private":true,"main":"./src/index.ts"}')
    _w(vite_sh / "src/live.ts", "export function liveS() { return 1; }\n")
    _w(vite_sh / "src/spare.ts", "export function spareS() { return 0; }\n")
    _w(vite_sh / "src/index.ts", 'import { liveS } from "@s";\nconsole.log(liveS());\n')
    _w(
        vite_sh / "vite.config.ts",
        'const k = "@s";\n'
        'export default (k: string) => ({resolve:{alias:{"@s":"./src/live.ts",[k]:"./src/spare.ts"}}});\n',
    )
    sh_res = json.loads(analyze(str(vite_sh), conf=0, grep_verify=False, exclude_folders=[]))
    assert not sh_res.get("analysis_errors"), sh_res.get("analysis_errors")
    assert "liveS" not in {x["name"] for x in sh_res.get("unused_functions", [])}

    vite_var = tmp_path / "vite_local_var"
    _w(vite_var / "package.json", '{"name":"vite-var","private":true,"main":"./src/index.ts"}')
    _w(vite_var / "src/live.ts", "export function liveV() { return 1; }\n")
    _w(vite_var / "src/dead.ts", "export function deadV() { return 0; }\n")
    _w(vite_var / "src/index.ts", 'import { liveV } from "@v";\nconsole.log(liveV());\n')
    _w(
        vite_var / "vite.config.ts",
        'export default () => { var dest = "./src/live.ts"; return {resolve:{alias:{"@v":dest}}}; };\n',
    )
    vv_res = json.loads(analyze(str(vite_var), conf=0, grep_verify=False, exclude_folders=[]))
    assert not vv_res.get("analysis_errors"), vv_res.get("analysis_errors")
    vv_fns = {x["name"] for x in vv_res.get("unused_functions", [])}
    assert "liveV" not in vv_fns and "deadV" in vv_fns

    static_dest = tmp_path / "static_dest"
    _w(static_dest / "package.json", '{"name":"sdest","private":true,"scripts":{"build":"node build.cjs"}}')
    s_live = _w(static_dest / "src/live.js", "export function liveDest() { return 1; }\n")
    s_ghost = _w(static_dest / "src/ghost.js", "export function ghostDest() { return 0; }\n")
    s_build = _w(static_dest / "build.cjs", 'const esbuild = require("esbuild");\nconst opts = {entryPoints:["src/live.js"]};\nesbuild.build(opts);\n')
    s_entries, s_complete = _esbuild_config_entries_with_status(
        str(s_build), {str(s_live.resolve()), str(s_ghost.resolve())}, str(static_dest)
    )
    assert s_entries == {str(s_live.resolve())} and s_complete is True
    s_res = json.loads(analyze(str(static_dest), conf=0, grep_verify=False, exclude_folders=[]))
    assert not s_res.get("analysis_errors")
    s_unused = {Path(x["file"]).name for x in s_res.get("unused_files", [])}
    assert "live.js" not in s_unused and "ghost.js" in s_unused

    mut_mono = tmp_path / "mut_mono"
    _w(mut_mono / "package.json", '{"name":"mono","private":true,"workspaces":["packages/*"]}')
    mut_pkg = mut_mono / "packages/mut"
    clean_pkg = mut_mono / "packages/clean"
    _w(mut_pkg / "package.json", '{"name":"mut","private":true,"scripts":{"build":"node build.cjs"}}')
    m_live = _w(mut_pkg / "src/live.js", "function deadLocal() { return 0; }\nexport function live() { return 1; }\n")
    m_ghost = _w(mut_pkg / "src/ghost.js", "export function ghost() { return 0; }\n")
    m_build = _w(
        mut_pkg / "build.cjs",
        'const esbuild = require("esbuild");\n'
        'const opts = {entryPoints:["src/ghost.js"]};\nopts.entryPoints = ["src/live.js"];\nesbuild.build(opts);\n',
    )
    _w(clean_pkg / "package.json", '{"name":"clean","private":true,"main":"./src/index.js"}')
    _w(clean_pkg / "src/index.js", "console.log(1);\n")
    _w(clean_pkg / "src/orphan.js", "export function orphanFn() { return 0; }\n")
    m_entries, m_complete = _esbuild_config_entries_with_status(
        str(m_build), {str(m_live.resolve()), str(m_ghost.resolve())}, str(mut_pkg)
    )
    assert m_entries == set() and m_complete is False
    m_res = json.loads(analyze(str(mut_mono), conf=0, grep_verify=False, exclude_folders=[]))
    assert not m_res.get("analysis_errors"), m_res.get("analysis_errors")
    m_unused = {Path(x["file"]).name for x in m_res.get("unused_files", [])}
    assert "live.js" not in m_unused and "orphan.js" in m_unused
    m_live_fns = {x["name"] for x in m_res.get("unused_functions", []) if Path(x["file"]).name == "live.js"}
    assert "deadLocal" in m_live_fns and "live" not in m_live_fns


def test_nextjs_custom_page_extensions_and_proxy_convention(tmp_path):
    next_app = tmp_path / "next_app"
    _w(next_app / "package.json", '{"dependencies":{"next":"16.0.0"}}')
    _w(
        next_app / "next.config.js",
        '// pageExtensions: ["ignored.tsx"]\n'
        'const note = \'pageExtensions: ["ignored.tsx"]\';\n'
        'const stale = { pageExtensions: ["ignored.tsx"] };\n'
        'module.exports = { pageExtensions: ["page.tsx", "api.ts"] };\n',
    )
    custom_page, plain_page = _w(next_app / "app/page.page.tsx", ""), _w(next_app / "app/page.tsx", "")
    custom_route = _w(next_app / "app/items/route.api.ts", "")
    bad_route = _w(next_app / "network/route.api.ts", "")
    custom_proxy, plain_proxy = _w(next_app / "proxy.api.ts", ""), _w(next_app / "proxy.ts", "")
    nested_proxy = _w(next_app / "network/proxy.api.ts", "")
    assert is_nextjs_route_segment_file(custom_page) and is_nextjs_metadata_file(custom_page) and not is_nextjs_route_segment_file(plain_page)
    assert is_nextjs_convention_export("GET", custom_route)
    assert not is_nextjs_convention_export("GET", bad_route)
    assert is_nextjs_convention_export("proxy", custom_proxy) and is_nextjs_convention_export("default", custom_proxy)
    assert not is_nextjs_convention_export("proxy", plain_proxy)
    assert not is_nextjs_convention_export("proxy", nested_proxy)

    for label, cfg_src in (
        ("mutated", 'const cfg = { pageExtensions: ["foo.ts"] };\ncfg.pageExtensions = ["api.ts"];\nmodule.exports = cfg;\n'),
        ("shorthand", 'const pageExtensions = ["api.ts"];\nmodule.exports = { pageExtensions };\n'),
        ("reassigned", 'module.exports = { pageExtensions: ["foo.ts"] };\nmodule.exports = { pageExtensions: ["api.ts"] };\n'),
        ("spread_copy", 'const base = { pageExtensions: ["api.ts"] };\nmodule.exports = { ...base };\nbase.pageExtensions = ["foo.ts"];\n'),
        ("shared_ref", 'const cfg = {};\nmodule.exports = cfg;\nmodule.exports.pageExtensions = ["foo.ts"];\ncfg.pageExtensions = ["api.ts"];\n'),
        ("lexical_closure", 'const ext = ["api.ts"];\nfunction get() { return { pageExtensions: ext }; }\nfunction make(ext) { return get(); }\nmodule.exports = make(["foo.ts"]);\n'),
        ("array_elem", 'const cfg = { pageExtensions: ["foo.ts"] };\nmodule.exports = cfg;\ncfg.pageExtensions[0] = "api.ts";\n'),
        ("array_meta", 'const cfg = { pageExtensions: ["api.ts"] };\nmodule.exports = cfg;\ncfg.pageExtensions["\u00b2"] = "foo.ts";\ncfg.pageExtensions["\u0660"] = "foo.ts";\ncfg.pageExtensions["' + "1" * 4301 + '"] = "foo.ts";\n'),
        ("rec_branch", 'function get(flag) { if (flag) get(false).pageExtensions = ["foo.ts"]; return { pageExtensions: ["api.ts"] }; }\nmodule.exports = get(false);\n'),
    ):
        app = tmp_path / f"next_{label}"
        _w(app / "package.json", '{"dependencies":{"next":"16.0.0"}}')
        _w(app / "next.config.js", cfg_src)
        api_route = _w(app / "app/route.api.ts", "export function GET() { return 1; }\n")
        foo_route = _w(app / "app/route.foo.ts", "export function GET() { return 2; }\n")
        assert is_nextjs_convention_export("GET", api_route), label
        assert not is_nextjs_convention_export("GET", foo_route), label
        if label == "shorthand":
            s_res = json.loads(analyze(str(app), conf=0, grep_verify=False, exclude_folders=[]))
            assert not s_res.get("analysis_errors")
            s_vars = {x["name"] for x in s_res.get("unused_variables", [])}
            assert "pageExtensions" not in s_vars

    plain_pkg = tmp_path / "not-next"
    _w(plain_pkg / "package.json", '{"name":"plain"}')
    assert not is_nextjs_convention_export("proxy", _w(plain_pkg / "proxy.ts", ""))

    no_manifest = tmp_path / "no-manifest"
    stray_proxy = _w(no_manifest / "network/proxy.ts", "export function proxy() {}\n")
    stray_route = _w(no_manifest / "network/route.ts", "export function GET() {}\n")
    assert not is_nextjs_convention_export("proxy", stray_proxy)
    assert not is_nextjs_convention_export("proxy", stray_proxy, project_root=str(no_manifest))
    assert not is_nextjs_convention_export("GET", stray_route, project_root=str(no_manifest))
    nm_entries = _discover_ts_reachability_entry_files([str(stray_proxy), str(stray_route)], project_root=str(no_manifest))
    assert str(stray_proxy.resolve()) not in nm_entries and str(stray_route.resolve()) not in nm_entries


def test_tool_configs_declaration_suffixes_and_framework_discovery(tmp_path):
    assert (
        is_tool_config_file("tsdown.config.mts")
        and is_tool_config_file("drizzle.config.ts")
        and is_tool_config_file("prisma.config.mts")
        and is_tool_config_file("vitest.workspace.ts")
        and not is_tool_config_file("src/site.config.ts")
    )
    assert has_js_source_suffix(Path("types/a.d.mts")) and has_js_source_suffix(Path("types/b.d.cts"))

    astro = tmp_path / "astro"
    _w(astro / "package.json", '{"dependencies":{"astro":"5.0.0"}}')
    action, dead = _w(astro / "src/actions.ts", "export const server = {};\n"), _w(astro / "src/unused.ts", "export const nope = 1;\n")
    entries = _discover_ts_reachability_entry_files([str(action), str(dead)], project_root=str(astro))
    assert str(action.resolve()) in entries and str(dead.resolve()) not in entries

    for label, content in (
        ("no_export", "export const helper = 1;\n"),
        ("default_only", "export default function server() { return 1; }\n"),
        ("type_only", "export type server = { ok: boolean };\n"),
        ("type_alias_clause", "type Actions = { foo: string };\nexport { Actions as server };\n"),
        ("imported_interface", 'import { Actions } from "./lib";\nexport { Actions as server };\n'),
    ):
        neg = tmp_path / f"astro_{label}"
        _w(neg / "package.json", '{"dependencies":{"astro":"5.0.0"}}')
        if label == "imported_interface":
            _w(neg / "src/lib.ts", "export interface Actions { foo: string; }\n")
        f = _w(neg / "src/actions.ts", content)
        assert str(f.resolve()) not in _discover_ts_reachability_entry_files([str(f)], project_root=str(neg))

    plain = tmp_path / "plain"
    _w(plain / "package.json", '{"name":"plain"}')
    stray = _w(plain / "src/actions.ts", "export const server = {};\n")
    assert str(stray.resolve()) not in _discover_ts_reachability_entry_files([str(stray)], project_root=str(plain))

    orm = tmp_path / "orm"
    _w(orm / "package.json", '{"dependencies":{"drizzle-orm":"0.40.0","prisma":"6.0.0","playwright":"1.50.0"}}')
    _w(orm / "drizzle.config.ts", 'export default { schema: "./src/db/schema.ts" };\n')
    _w(orm / "prisma.config.ts", 'export default { migrations: { seed: "prisma/seed.ts" } };\n')
    _w(orm / "playwright.config.ts", 'export default { testDir: "./e2e", testMatch: /.*\\.pw\\.ts/ };\n')
    schema = _w(orm / "src/db/schema.ts", "export const users = {};\n")
    seed = _w(orm / "prisma/seed.ts", "export function runSeed() {}\n")
    e2e = _w(orm / "e2e/home.pw.ts", "export const ok = 1;\n")
    dmts = _w(orm / "types/env.d.mts", "export interface Env { NODE_ENV: string; }\n")
    dcts = _w(orm / "types/cjs.d.cts", "export interface Cjs { ok: boolean; }\n")
    orphan = _w(orm / "src/orphan.ts", "export const x = 1;\n")
    assert "playwright" in enabled_plugins(str(orm))
    orm_entries = _discover_ts_reachability_entry_files(
        [str(p) for p in (schema, seed, e2e, dmts, dcts, orphan)], project_root=str(orm)
    )
    assert {str(p.resolve()) for p in (schema, seed, e2e, dmts, dcts)} <= orm_entries
    assert str(orphan.resolve()) not in orm_entries

    no_pw = tmp_path / "no_pw"
    _w(no_pw / "package.json", '{"name":"plain"}')
    pw_orphan = _w(no_pw / "e2e/home.pw.ts", "export const ok = 1;\n")
    assert str(pw_orphan.resolve()) not in _discover_ts_reachability_entry_files([str(pw_orphan)], project_root=str(no_pw))
