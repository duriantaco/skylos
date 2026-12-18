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
from skylos.visitors.languages.typescript.plugin_facts import enabled_plugins, plugin_named
from skylos.visitors.languages.typescript.resolve import MonorepoResolver
from skylos.visitors.languages.typescript.script_inputs import ScriptInputs, package_script_inputs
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
    raw = {str(entry): [{"source": "./mod", "names": [], "consume_all_exports": True}, {"source": "./named", "names": ["live as renamed"]}]}
    _build_ts_import_graph(raw, defs, MonorepoResolver(str(tmp_path)))
    assert defs[f"{mod}:pub"].references > 0 and defs[f"{mod}:priv"].references == 0
    assert defs[f"{named}:live"].references > 0 and defs[f"{named}:dead"].references == 0


def test_tsconfig_array_extends_config_dir_wildcards_and_no_implicit_base_url(tmp_path):
    _w(tmp_path / "base1.json", '{"compilerOptions":{"paths":{"@*":["${configDir}/src/*"]}}}')
    _w(tmp_path / "base2.json", '{"compilerOptions":{"paths":{"@ui/*":["${configDir}/ui/*"]}}}')
    _w(tmp_path / "tsconfig.json", '{"extends":["./base1.json","./base2.json"]}')
    app, util, btn = _w(tmp_path / "src/app.ts", ""), _w(tmp_path / "src/util.ts", ""), _w(tmp_path / "ui/btn.ts", "")
    _w(tmp_path / "config.ts", "")
    resolver = MonorepoResolver(str(tmp_path))
    assert resolver.resolve("@util", str(app)) == str(util.resolve())
    assert resolver.resolve("@ui/btn", str(app)) == str(btn.resolve())
    assert resolver.resolve("config", str(app)) is None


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


def test_compiled_output_reverse_mapping_scripts_and_exports(tmp_path):
    _w(tmp_path / "package.json", json.dumps({"name": "app", "scripts": {"verify": "node dist/scripts/verify.js"}, "exports": {"./feat/*": {"import": "./build/feat/*.js", "source": "./src/feat/*.ts"}, "./internal/*": None}}))
    _w(tmp_path / "tsconfig.json", '{"compilerOptions":{"rootDir":"src","outDir":"dist"}}')
    cli, feat = _w(tmp_path / "src/scripts/verify.ts", "export const ok = 1;\n"), _w(tmp_path / "src/feat/a.ts", "export const a = 1;\n")
    _w(tmp_path / "src/internal/secret.ts", "export const s = 1;\n")
    caller = _w(tmp_path / "src/index.ts", "")
    inputs = ScriptInputs()
    package_script_inputs(str(tmp_path), inputs)
    assert str(cli.resolve()) in inputs.entries
    resolver = MonorepoResolver(str(tmp_path))
    assert resolver.resolve("app/feat/a", str(caller)) == str(feat.resolve())
    assert resolver.resolve("app/internal/secret", str(caller)) is None


def test_package_imports_marker_walk_browser_map_and_over_64_exports(tmp_path):
    exports = {f"./m{i}": f"./src/m{i}.ts" for i in range(70)}
    _w(tmp_path / "package.json", json.dumps({"name": "lib", "imports": {"#util": {"browser": "./src/util.ts"}}, "browser": {"./src/node.ts": "./src/browser.ts"}, "exports": exports}))
    _w(tmp_path / "src/cjs/package.json", '{"type":"commonjs"}')
    caller, util = _w(tmp_path / "src/cjs/caller.ts", ""), _w(tmp_path / "src/util.ts", "export const u = 1;\n")
    _w(tmp_path / "src/browser.ts", "export function browserFn() { return 1; }\n")
    for i in range(70):
        _w(tmp_path / f"src/m{i}.ts", f"export const v{i} = {i};\n")
    _w(tmp_path / "src/orphan.ts", "export const dead = 1;\n")
    assert MonorepoResolver(str(tmp_path)).resolve("#util", str(caller)) == str(util.resolve())
    res = json.loads(analyze(str(tmp_path), conf=0, exclude_folders=[]))
    assert "browserFn" not in {x["name"] for x in res["unused_functions"]}
    assert "v69" not in {x["name"] for x in res["unused_variables"]}
    assert "orphan.ts" in {Path(x["file"]).name for x in res.get("unused_files", [])}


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


def test_function_and_array_configs_tsup_vitest_jest_and_esbuild_cjs(tmp_path):
    _w(tmp_path / "package.json", '{"name":"cfg","scripts":{"build":"node build.cjs"}}')
    e1, e2, e3 = _w(tmp_path / "src/entries/a.ts", ""), _w(tmp_path / "src/entries/skip.ts", ""), _w(tmp_path / "src/esbuild_in.ts", "")
    teardown, setup = _w(tmp_path / "test/teardown.ts", ""), _w(tmp_path / "test/setup.ts", "")
    tsup_cfg = _w(tmp_path / "tsdown.config.ts", 'export default defineConfig([{entry:["src/entries/*.ts","!src/entries/skip.ts"]}]);')
    vitest_cfg = _w(tmp_path / "vitest.config.ts", 'export default defineConfig(() => ({test:{globalTeardown:"test/teardown.ts",projects:[{test:{setupFiles:["test/setup.ts"]}}]}}));')
    esbuild_cfg = _w(tmp_path / "build.cjs", 'const esbuild = require("esbuild"); (async () => { await esbuild.build({entryPoints:["src/esbuild_in.ts"]}); })();')
    _w(tmp_path / "jest.config.js", 'module.exports = async () => ({setupFilesAfterEnv:["<rootDir>/test/setup.ts"]});')
    _w(tmp_path / "vite.config.ts", 'export default defineConfig(() => ({resolve:{alias:{"@a":"./src/entries/a.ts"}}}));')
    ts_files = {str(p.resolve()) for p in (e1, e2, e3, teardown, setup)}
    assert _discover_tsup_config_entries(str(tsup_cfg), ts_files, str(tmp_path)) == {str(e1.resolve())}
    assert _discover_vitest_config_entries(str(vitest_cfg), ts_files, str(tmp_path)) == {str(teardown.resolve()), str(setup.resolve())}
    assert _discover_esbuild_config_entries(str(esbuild_cfg), ts_files, str(tmp_path)) == {str(e3.resolve())}
    assert str(setup.resolve()) in load_jest_configs(str(tmp_path))[0].entry_files
    assert MonorepoResolver(str(tmp_path)).resolve("@a", str(e2)) == str(e1.resolve())


def test_nextjs_custom_page_extensions_and_proxy_convention(tmp_path):
    _w(tmp_path / "package.json", '{"dependencies":{"next":"16.0.0"}}')
    _w(tmp_path / "next.config.js", 'module.exports = { pageExtensions: ["page.tsx", "api.ts"] };')
    custom_page, plain_page = _w(tmp_path / "app/page.page.tsx", ""), _w(tmp_path / "app/page.tsx", "")
    custom_route, proxy = _w(tmp_path / "app/items/route.api.ts", ""), _w(tmp_path / "proxy.ts", "")
    assert is_nextjs_route_segment_file(custom_page) and is_nextjs_metadata_file(custom_page) and not is_nextjs_route_segment_file(plain_page)
    assert is_nextjs_convention_export("GET", custom_route) and is_nextjs_convention_export("proxy", proxy) and is_nextjs_convention_export("default", proxy)


def test_tool_configs_declaration_suffixes_and_plugin_facts(tmp_path):
    assert is_tool_config_file("tsdown.config.mts") and is_tool_config_file("drizzle.config.ts") and is_tool_config_file("prisma.config.mts") and is_tool_config_file("vitest.workspace.ts") and not is_tool_config_file("src/site.config.ts")
    assert has_js_source_suffix(Path("types/a.d.mts")) and has_js_source_suffix(Path("types/b.d.cts"))
    assert any(k["key"] == "schema" for k in plugin_named("drizzle").entry_keys) and any(k["key"] == "migrations.seed" for k in plugin_named("prisma").entry_keys)
    _w(tmp_path / "package.json", '{"dependencies":{"astro":"5.0.0","playwright":"1.50.0"}}')
    assert "playwright" in enabled_plugins(str(tmp_path))
    action, dead = _w(tmp_path / "src/actions.ts", "export const server = {};\n"), _w(tmp_path / "src/unused.ts", "export const nope = 1;\n")
    entries = _discover_ts_reachability_entry_files([str(action), str(dead)], project_root=str(tmp_path))
    assert str(action.resolve()) in entries and str(dead.resolve()) not in entries
