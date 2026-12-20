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

    decl_only = tmp_path / "decl_only"
    _w(
        decl_only / "tsconfig.json",
        '{"compilerOptions":{"rootDir":"src","outDir":"lib","declaration":true,"emitDeclarationOnly":true}}',
    )
    decl_js = _w(decl_only / "lib/cli.js", "console.log('handwritten');\n")
    decl_src = _w(decl_only / "src/cli.ts", "export const cli = 1;\n")
    assert _resolve_path_target(str(decl_only), "lib/cli.js") == str(decl_js)
    assert _resolve_path_target(str(decl_only), "lib/cli.d.ts") == str(decl_src)


def test_package_imports_scope_conditions_and_over_64_exports(tmp_path):
    exports = {f"./m{i}": f"./src/m{i}.ts" for i in range(70)}
    exports["."] = "./src/node.ts"
    imports = {
        "#util": "./src/util.ts",
        "#cond": {"node": "./src/node.ts", "import": "./src/esm.ts"},
        "#dual": {"import": "./src/esm.ts", "require": "./src/cjs.ts"},
        "#inactive": {"development": "./src/esm.ts"},
        "#missing": {"node": "./src/absent.ts", "default": "./src/node.ts"},
        "#sync": {"module-sync": "./src/node.ts", "import": "./src/esm.ts"},
        "#esm_only": {"import": "./src/esm.ts"},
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
    _w(
        tmp_path / "package.json",
        json.dumps(
            {
                "name": "cfg",
                "scripts": {
                    "build": "node build.cjs",
                    "esm": "node build_esm.mjs",
                    "mixed": "node build_mixed.cjs",
                    "mut": "node build_mut.cjs",
                },
            }
        ),
    )
    e1, e2, e3 = _w(tmp_path / "src/entries/a.ts", ""), _w(tmp_path / "src/entries/skip.ts", ""), _w(tmp_path / "src/esbuild_in.ts", "")
    called_e = _w(tmp_path / "src/called.ts", "")
    cond_e = _w(tmp_path / "src/cond.ts", "")
    alias_e = _w(tmp_path / "src/alias.ts", "")
    esm_e = _w(tmp_path / "src/esm_def.ts", "")
    wp_e = _w(tmp_path / "src/wp.ts", "")
    ghost = _w(tmp_path / "src/ghost.ts", "")
    stale = _w(tmp_path / "src/stale.ts", "")
    teardown, setup = _w(tmp_path / "test/teardown.ts", ""), _w(tmp_path / "test/setup.ts", "")
    tsup_cfg = _w(tmp_path / "tsdown.config.ts", 'export default defineConfig([{entry:["src/entries/*.ts","!src/entries/skip.ts"]}]);')
    vitest_cfg = _w(tmp_path / "vitest.config.ts", 'export default defineConfig(() => ({test:{globalTeardown:"test/teardown.ts",projects:[{test:{setupFiles:["test/setup.ts"]}}]}}));')
    loop_cfg = _w(tmp_path / "loop/vitest.config.ts", "const project = { test: { projects: [() => project] } };\nexport default project;\n")
    build_cjs = _w(
        tmp_path / "build.cjs",
        'const esbuild = require("esbuild");\n'
        'function neverCalled() { return esbuild.build({entryPoints:["src/ghost.ts"]}); }\n'
        'function start() { esbuild.build({entryPoints:["src/called.ts"]}); }\n'
        'start();\n'
        'if (true) { esbuild.build({entryPoints:["src/cond.ts"]}); }\n'
        'const runBuild = esbuild.build; runBuild({entryPoints:["src/alias.ts"]});\n'
        '(async () => { await esbuild.build({entryPoints:["src/esbuild_in.ts"]}); })();\n',
    )
    _w(tmp_path / "build_esm.mjs", 'import esbuild from "esbuild";\nesbuild.build({entryPoints:["src/esm_def.ts"]});\n')
    _w(
        tmp_path / "build_mixed.cjs",
        'const esbuild = require("esbuild");\nconst webpack = require("webpack");\n'
        'esbuild.build({entryPoints:["src/esbuild_in.ts"]});\nwebpack({entry:"./src/wp.ts"});\n',
    )
    _w(
        tmp_path / "build_mut.cjs",
        'const esbuild = require("esbuild");\n'
        'const opts = {entryPoints:["src/stale.ts"]};\nopts.entryPoints = ["src/called.ts"];\nesbuild.build(opts);\n',
    )
    _w(tmp_path / "jest.config.js", 'module.exports = async () => ({setupFilesAfterEnv:["<rootDir>/test/setup.ts"]});')
    _w(tmp_path / "vite.config.ts", 'export default defineConfig(() => ({resolve:{alias:{"@a":"./src/entries/a.ts"}}}));')
    sources = (e1, e2, e3, called_e, cond_e, alias_e, esm_e, wp_e, ghost, stale, teardown, setup)
    ts_files = {str(p.resolve()) for p in sources}
    assert _discover_tsup_config_entries(str(tsup_cfg), ts_files, str(tmp_path)) == {str(e1.resolve())}
    assert _discover_vitest_config_entries(str(vitest_cfg), ts_files, str(tmp_path)) == {str(teardown.resolve()), str(setup.resolve())}
    assert _discover_vitest_config_entries(str(loop_cfg), ts_files, str(tmp_path / "loop")) == set()
    assert _discover_esbuild_config_entries(str(build_cjs), ts_files, str(tmp_path)) == {
        str(e3.resolve()),
        str(called_e.resolve()),
        str(cond_e.resolve()),
        str(alias_e.resolve()),
    }
    roots = _discover_ts_reachability_entry_files([str(p) for p in sources], project_root=str(tmp_path))
    assert {str(p.resolve()) for p in (e3, called_e, cond_e, alias_e, esm_e, wp_e)} <= roots
    assert str(ghost.resolve()) not in roots
    assert str(stale.resolve()) not in roots
    assert str(setup.resolve()) in load_jest_configs(str(tmp_path))[0].entry_files
    assert MonorepoResolver(str(tmp_path)).resolve("@a", str(e2)) == str(e1.resolve())


def test_nextjs_custom_page_extensions_and_proxy_convention(tmp_path):
    _w(tmp_path / "package.json", '{"dependencies":{"next":"16.0.0"}}')
    _w(tmp_path / "next.config.js", 'module.exports = { pageExtensions: ["page.tsx", "api.ts"] };')
    custom_page, plain_page = _w(tmp_path / "app/page.page.tsx", ""), _w(tmp_path / "app/page.tsx", "")
    custom_route = _w(tmp_path / "app/items/route.api.ts", "")
    bad_route = _w(tmp_path / "network/route.api.ts", "")
    custom_proxy, plain_proxy = _w(tmp_path / "proxy.api.ts", ""), _w(tmp_path / "proxy.ts", "")
    nested_proxy = _w(tmp_path / "network/proxy.api.ts", "")
    assert is_nextjs_route_segment_file(custom_page) and is_nextjs_metadata_file(custom_page) and not is_nextjs_route_segment_file(plain_page)
    assert is_nextjs_convention_export("GET", custom_route)
    assert not is_nextjs_convention_export("GET", bad_route)
    assert is_nextjs_convention_export("proxy", custom_proxy) and is_nextjs_convention_export("default", custom_proxy)
    assert not is_nextjs_convention_export("proxy", plain_proxy)
    assert not is_nextjs_convention_export("proxy", nested_proxy)

    plain_pkg = tmp_path / "not-next"
    _w(plain_pkg / "package.json", '{"name":"plain"}')
    assert not is_nextjs_convention_export("proxy", _w(plain_pkg / "proxy.ts", ""))

    no_manifest = tmp_path / "no-manifest"
    stray_proxy = _w(no_manifest / "network/proxy.ts", "export function proxy() {}\n")
    stray_route = _w(no_manifest / "network/route.ts", "export function GET() {}\n")
    assert not is_nextjs_convention_export("proxy", stray_proxy, project_root=str(no_manifest))
    assert not is_nextjs_convention_export("GET", stray_route, project_root=str(no_manifest))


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

    astro_no_export = tmp_path / "astro_no_export"
    _w(astro_no_export / "package.json", '{"dependencies":{"astro":"5.0.0"}}')
    no_srv = _w(astro_no_export / "src/actions.ts", "export const helper = 1;\n")
    assert str(no_srv.resolve()) not in _discover_ts_reachability_entry_files([str(no_srv)], project_root=str(astro_no_export))

    plain = tmp_path / "plain"
    _w(plain / "package.json", '{"name":"plain"}')
    stray = _w(plain / "src/actions.ts", "export const server = {};\n")
    assert str(stray.resolve()) not in _discover_ts_reachability_entry_files([str(stray)], project_root=str(plain))

    orm = tmp_path / "orm"
    _w(orm / "package.json", '{"dependencies":{"drizzle-orm":"0.40.0","prisma":"6.0.0","playwright":"1.50.0"}}')
    _w(orm / "drizzle.config.ts", 'export default { schema: "./src/db/schema.ts" };\n')
    _w(orm / "prisma.config.ts", 'export default { migrations: { seed: "prisma/seed.ts" } };\n')
    _w(orm / "playwright.config.ts", 'export default { testDir: "./e2e" };\n')
    schema = _w(orm / "src/db/schema.ts", "export const users = {};\n")
    seed = _w(orm / "prisma/seed.ts", "export function runSeed() {}\n")
    e2e = _w(orm / "e2e/home.spec.ts", "export const ok = 1;\n")
    dmts = _w(orm / "types/env.d.mts", "export interface Env { NODE_ENV: string; }\n")
    dcts = _w(orm / "types/cjs.d.cts", "export interface Cjs { ok: boolean; }\n")
    orphan = _w(orm / "src/orphan.ts", "export const x = 1;\n")
    assert "playwright" in enabled_plugins(str(orm))
    orm_entries = _discover_ts_reachability_entry_files(
        [str(p) for p in (schema, seed, e2e, dmts, dcts, orphan)], project_root=str(orm)
    )
    assert {str(p.resolve()) for p in (schema, seed, e2e, dmts, dcts)} <= orm_entries
    assert str(orphan.resolve()) not in orm_entries
