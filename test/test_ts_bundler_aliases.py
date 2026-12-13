"""Import aliases that the nearest ``tsconfig.json`` does not spell itself."""

from __future__ import annotations

import json
import os

import pytest

from skylos.deadcode.component_imports import expand_component_imports
from skylos.visitors.languages.typescript.resolve import MonorepoResolver

PATH_IMPORT = 'import path from "path";\n'
URL_IMPORT = 'import { fileURLToPath, URL } from "node:url";\n'


def _project(root, files):
    for name, content in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if not isinstance(content, str):
            content = json.dumps(content)
        target.write_text(content, encoding="utf-8")


def _resolve(root, source="@/u", importer="src/main.js"):
    answers = {
        MonorepoResolver(str(root), snapshot=snapshot).resolve(
            source, str(root / importer)
        )
        for snapshot in (True, False)
    }
    (answer,) = answers
    if answer is None:
        return None
    return os.path.relpath(os.path.realpath(answer), os.path.realpath(root)).replace(
        os.sep, "/"
    )


SOURCES = {"src/main.js": "", "src/u.js": "export const live = 1;\n"}


@pytest.mark.parametrize(
    "name, config",
    [
        ("vite.config.js", PATH_IMPORT + 'export default { resolve: { alias: { "@": path.resolve(__dirname, "./src") } } };'),
        ("vite.config.mjs", 'import { resolve } from "node:path";\nexport default { resolve: { alias: { "@": resolve(import.meta.dirname, "src") } } };'),
        ("vite.config.ts", URL_IMPORT + 'export default { resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } } };'),
        ("vite.config.ts", 'export default { resolve: { alias: { "@": new URL("./src", import.meta.url).pathname } } };'),
        ("vite.config.ts", PATH_IMPORT + 'export default { resolve: { alias: [{ find: "@", replacement: path.resolve(__dirname, "src") }] } };'),
        ("vite.config.js", 'export default { resolve: { alias: { "@": "/src" } } };'),
        ("vite.config.js", 'export default { resolve: { alias: { "@/": "/src/" } } };'),
        ("vite.config.js", 'export default ({ mode }) => ({ resolve: { alias: { "@": `${__dirname}/src` } } });'),
        ("vite.config.js", PATH_IMPORT + 'const src = path.join(__dirname, "src");\nconst alias = { "@": src };\nexport default { resolve: { alias } };'),
        ("vite.config.js", PATH_IMPORT + 'const shared = { "@": path.join(__dirname, "src") };\nexport default { resolve: { alias: { ...shared } } };'),
        ("webpack.config.js", 'const path = require("path");\nmodule.exports = { resolve: { alias: { "@": path.resolve(__dirname, "src/") } } };'),
        ("webpack.config.js", 'const { resolve } = require("path");\nmodule.exports = { resolve: { alias: { "@": resolve("src") } } };'),
        ("webpack.base.js", 'module.exports = { resolve: { alias: { "@": require("path").resolve(__dirname, "src") } } };'),
        ("vue.config.js", 'const path = require("path");\nconst dir = (d) => path.join(__dirname, d);\nmodule.exports = { chainWebpack(config) { config.resolve.alias.set("@c", dir("src/c")).set("@", dir("src")); } };'),
        ("rsbuild.config.ts", 'export default { source: { alias: { "@": "./src" } } };'),
    ],
)
def test_a_readable_bundler_alias_resolves(tmp_path, name, config):
    _project(tmp_path, {**SOURCES, name: config})
    assert _resolve(tmp_path) == "src/u.js"


@pytest.mark.parametrize(
    "config",
    [
        # The value comes from somewhere the config text does not show.
        'import { src } from "./paths";\nexport default { resolve: { alias: { "@": src } } };',
        'export default { resolve: { alias: { "@": process.env.SRC } } };',
        # The name holds two different paths.
        PATH_IMPORT + 'let dir = path.join(__dirname, "src");\nif (process.env.CI) dir = "/elsewhere";\nexport default { resolve: { alias: { "@": dir } } };',
        # ``resolve`` here is not the one of the path module.
        'import { resolve } from "./tools";\nexport default { resolve: { alias: { "@": resolve(__dirname, "src") } } };',
        # A package name, not a folder.
        'export default { resolve: { alias: { "@": "some-package" } } };',
        # No file there.
        PATH_IMPORT + 'export default { resolve: { alias: { "@": path.join(__dirname, "other") } } };',
        # webpack's ``$`` means this exact specifier only.
        PATH_IMPORT + 'export default { resolve: { alias: { "@$": path.join(__dirname, "src") } } };',
        # Not an alias option.
        PATH_IMPORT + 'export default { define: { "@": path.join(__dirname, "src") } };',
    ],
)
def test_an_alias_that_is_not_known_leaves_the_import_unresolved(tmp_path, config):
    _project(tmp_path, {**SOURCES, "vite.config.js": config})
    assert _resolve(tmp_path) is None


def test_an_alias_never_leaves_the_project_or_enters_node_modules(tmp_path):
    config = PATH_IMPORT + (
        'export default { resolve: { alias: { "@": path.resolve(__dirname, "../outside"),'
        ' "lib": path.resolve(__dirname, "node_modules/lib") } } };'
    )
    _project(tmp_path, {
        "outside/u.js": "",
        "app/src/main.js": "",
        "app/node_modules/lib/u.js": "",
        "app/vite.config.js": config,
    })
    assert _resolve(tmp_path / "app") is None
    assert _resolve(tmp_path / "app", "lib/u") is None
    # The same folder is project code when the whole repository is scanned.
    assert _resolve(tmp_path, importer="app/src/main.js") == "outside/u.js"


def test_the_nearest_tsconfig_still_decides_first(tmp_path):
    _project(tmp_path, {
        "src/main.ts": "",
        "src/u.ts": "",
        "other/u.ts": "",
        "tsconfig.json": {"compilerOptions": {"paths": {"@/*": ["./src/*"]}}},
        "jsconfig.json": {"compilerOptions": {"paths": {"@/*": ["./other/*"]}}},
        "vite.config.js": 'export default { resolve: { alias: { "@": "/other" } } };',
    })
    assert _resolve(tmp_path, importer="src/main.ts") == "src/u.ts"


def test_the_application_bundler_is_asked_before_the_test_runner(tmp_path):
    alias = 'export default { resolve: { alias: { "@": "/%s" } } };'
    _project(tmp_path, {
        **SOURCES,
        "stubs/u.js": "",
        "stubs/only_stub.js": "",
        "vitest.config.js": alias % "stubs",
        "webpack.config.js": alias % "src",
    })
    assert _resolve(tmp_path) == "src/u.js"
    assert _resolve(tmp_path, "@/only_stub") == "stubs/only_stub.js"


def test_jsconfig_paths_resolve(tmp_path):
    _project(tmp_path, {
        **SOURCES,
        "jsconfig.json": {"compilerOptions": {"paths": {"@/*": ["./src/*"]}}},
    })
    assert _resolve(tmp_path) == "src/u.js"


@pytest.mark.parametrize("reference", ["./tsconfig.app.json", "./app", "./tsconfig.app"])
def test_a_solution_tsconfig_uses_the_paths_of_its_references(tmp_path, reference):
    folder = "app/tsconfig.json" if reference == "./app" else "tsconfig.app.json"
    target = "../src/*" if reference == "./app" else "./src/*"
    _project(tmp_path, {
        "src/main.ts": "",
        "src/u.ts": "",
        "tsconfig.json": {"files": [], "references": [{"path": reference}]},
        folder: {"compilerOptions": {"paths": {"@/*": [target]}}},
    })
    assert _resolve(tmp_path, importer="src/main.ts") == "src/u.ts"


def test_references_that_disagree_follow_the_config_that_compiles_the_file(tmp_path):
    def config(folder, include):
        return {"compilerOptions": {"paths": {"@/*": [f"./{folder}/*"]}}, "include": include}

    _project(tmp_path, {
        "web/main.ts": "", "web/u.ts": "", "api/main.ts": "", "api/u.ts": "", "bin/main.ts": "",
        "tsconfig.json": {"files": [], "references": [{"path": "./tsconfig.web.json"}, {"path": "./tsconfig.api.json"}]},
        "tsconfig.web.json": config("web", ["web"]),
        "tsconfig.api.json": config("api", ["api/**/*.ts"]),
    })
    assert _resolve(tmp_path, importer="web/main.ts") == "web/u.ts"
    assert _resolve(tmp_path, importer="api/main.ts") == "api/u.ts"
    assert _resolve(tmp_path, importer="bin/main.ts") is None


@pytest.mark.parametrize(
    "package, importer, source, expected",
    [
        ("laravel-vite-plugin", "resources/js/app.js", "@/u", "resources/js/u.js"),
        ("@vue/cli-service", "src/main.js", "@/u", "src/u.js"),
        ("nuxt", "pages/a.js", "~/u", "u.js"),
        ("umi", "src/main.js", "@/u", "src/u.js"),
        ("left-pad", "src/main.js", "@/u", None),
    ],
)
def test_a_framework_default_alias_needs_its_package(tmp_path, package, importer, source, expected):
    _project(tmp_path, {
        "package.json": {"devDependencies": {package: "*"}},
        importer: "", "resources/js/u.js": "", "src/u.js": "", "u.js": "",
    })
    assert _resolve(tmp_path, source, importer) == expected


def test_nuxt_uses_the_app_folder_when_it_exists(tmp_path):
    _project(tmp_path, {
        "package.json": {"dependencies": {"nuxt": "^4"}},
        "app/pages/a.js": "", "app/u.js": "", "u.js": "", "shared/s.js": "",
    })
    assert _resolve(tmp_path, "~/u", "app/pages/a.js") == "app/u.js"
    assert _resolve(tmp_path, "~~/shared/s", "app/pages/a.js") == "shared/s.js"


def _scan(root, **options):
    from skylos.analyzer import Skylos

    return json.loads(Skylos().analyze(
        str(root), grep_verify=False, grep_cache=False, enable_sca=False,
        enable_dependency_hallucinations=False, trace_file=False, **options,
    ))


VITE_PACKAGE = {"name": "app", "private": True, "scripts": {"dev": "vite"}, "devDependencies": {"vite": "^5"}}


def test_code_behind_an_alias_is_used_and_its_unused_sibling_is_not(tmp_path):
    _project(tmp_path, {
        "package.json": VITE_PACKAGE,
        "index.html": '<script type="module" src="/src/main.js"></script>',
        "vite.config.js": PATH_IMPORT + 'export default { resolve: { alias: { "@": path.resolve(__dirname, "./src") } } };',
        "src/main.js": 'import { live } from "@/u";\nlive();\n',
        "src/u.js": "export function live() { return 1; }\nexport function dead() { return 1; }\n",
    })
    report = _scan(tmp_path)
    assert [item["simple_name"] for item in report["unused_functions"]] == ["dead"]
    assert report["unused_files"] == []


def test_request_data_is_followed_through_a_referenced_alias(tmp_path):
    _project(tmp_path, {
        "package.json": {"name": "app", "main": "src/app.ts", "dependencies": {"express": "^4"}},
        "tsconfig.json": {"files": [], "references": [{"path": "./tsconfig.app.json"}]},
        "tsconfig.app.json": {"compilerOptions": {"paths": {"@/*": ["./src/*"]}}},
        "src/run.ts": 'import { exec } from "child_process";\nexport function run(host: string) { exec("ping " + host); }\nexport function fixed(host: string) { exec("ping localhost"); }\n',
        "src/app.ts": 'import express from "express";\nimport { run, fixed } from "@/run";\nconst app = express();\n'
        'app.get("/a", (req, res) => { run(req.query.h as string); res.send("ok"); });\n'
        'app.get("/b", (req, res) => { fixed(req.query.h as string); res.send("ok"); });\n',
    })
    report = _scan(tmp_path, enable_danger=True)
    assert [(item["rule_id"], item["line"]) for item in report["danger"]] == [("SKY-D212", 4)]


def _expand(root, specifier, importer="src/main.ts", resolver=True):
    entry = root / importer
    return expand_component_imports(
        root, [entry], {entry: [{"source": specifier, "names": ["Panel"], "line": 1}]},
        resolver=MonorepoResolver(str(root), snapshot=True) if resolver else None,
    )


def test_a_large_component_tree_is_followed_to_the_end(tmp_path):
    count = 300
    imports = "".join(f'import C{i} from "./C{i}.vue";\n' for i in range(count))
    _project(tmp_path, {
        "src/main.ts": "",
        "src/App.vue": f"<script setup>\n{imports}</script>",
        "src/helpers.ts": "",
        **{f"src/C{i}.vue": f'<script setup>import {{ f{i} }} from "./helpers";</script>' for i in range(count)},
    })
    extras, receipt = _expand(tmp_path, "./App.vue")
    assert receipt["complete"] is True
    assert len(extras[tmp_path / "src/main.ts"]) == count


def test_a_limit_is_reported_once(tmp_path, monkeypatch):
    from skylos.deadcode import component_imports

    monkeypatch.setattr(component_imports, "MAX_COMPONENTS", 1)
    imports = "".join(f'import C{i} from "./C{i}.vue";\n' for i in range(5))
    _project(tmp_path, {
        "src/main.ts": "", "src/App.vue": f"<script setup>\n{imports}</script>",
        **{f"src/C{i}.vue": "<template />" for i in range(5)},
    })
    _, receipt = _expand(tmp_path, "./App.vue")
    assert [issue["reason"] for issue in receipt["issues"]] == ["component_limit"]


def test_a_package_component_is_not_a_missing_project_file(tmp_path):
    _project(tmp_path, {
        "src/main.ts": "",
        "vite.config.js": 'export default { resolve: { alias: { "views": "/src/views" } } };',
    })
    assert _expand(tmp_path, "ui-kit/Button.vue")[1]["complete"] is True
    assert _expand(tmp_path, "@scope/ui/Button.vue")[1]["complete"] is True
    # A relative path or a project alias does name a project file.
    assert _expand(tmp_path, "./Button.vue")[1]["complete"] is False
    assert _expand(tmp_path, "@/Button.vue")[1]["complete"] is False
    assert _expand(tmp_path, "views/Button.vue")[1]["complete"] is False


def test_a_stale_generated_declaration_is_not_a_missing_component(tmp_path):
    _project(tmp_path, {"components.d.ts": ""})
    assert _expand(tmp_path, "./src/Gone.vue", "components.d.ts")[1]["complete"] is True


@pytest.mark.parametrize(
    "other_scope",
    [
        {"include": ["api"]},
        {"files": ["api/main.ts"]},
        {"include": ["**/*"], "exclude": ["web"]},
    ],
)
def test_a_reference_cannot_supply_an_alias_outside_its_scope(tmp_path, other_scope):
    _project(tmp_path, {
        "web/main.ts": "",
        "web/u.ts": "",
        "api/main.ts": "",
        "api/u.ts": "",
        "tsconfig.json": {"files": [], "references": [{"path": "./tsconfig.api.json"}]},
        "tsconfig.api.json": {
            **other_scope, "compilerOptions": {"paths": {"@/*": ["./api/*"]}},
        },
        "vite.config.ts": 'export default { resolve: { alias: { "@": "/web" } } };',
    })
    assert _resolve(tmp_path, importer="web/main.ts") == "web/u.ts"
    assert _resolve(tmp_path, importer="api/main.ts") == "api/u.ts"


def test_broken_config_does_not_prevent_bundler_resolution(tmp_path):
    _project(tmp_path, {
        **SOURCES, "jsconfig.json": {"compilerOptions": None},
        "vite.config.js": 'export default { resolve: { alias: { "@": "/src" } } };',
    })
    assert _resolve(tmp_path) == "src/u.js"


@pytest.mark.parametrize("config", ["jsconfig.json", "vite.config.js"])
def test_a_javascript_import_through_an_alias_can_name_typescript(tmp_path, config):
    value = (
        {"compilerOptions": {"paths": {"@/*": ["./src/*"]}}}
        if config == "jsconfig.json"
        else 'export default { resolve: { alias: { "@": "/src" } } };'
    )
    _project(tmp_path, {"src/main.js": "", "src/u.ts": "", config: value})
    assert _resolve(tmp_path, "@/u.js") == "src/u.ts"


@pytest.mark.parametrize("config", ["jsconfig.json", "vite.config.js"])
def test_an_alias_cannot_follow_a_link_outside_the_project(tmp_path, config):
    value = (
        {"compilerOptions": {"paths": {"@/*": ["./linked/*"]}}}
        if config == "jsconfig.json"
        else 'export default { resolve: { alias: { "@": "./linked" } } };'
    )
    app = tmp_path / "app"
    _project(tmp_path, {"app/src/main.js": "", "outside/u.js": "", f"app/{config}": value})
    try:
        (app / "linked").symlink_to(tmp_path / "outside", target_is_directory=True)
    except OSError:
        pytest.skip("Directory links unavailable")
    assert _resolve(app) is None


@pytest.mark.parametrize(
    "expression",
    [
        "name => import(`./panels/${name}.vue`)",
        "import.meta.glob('./panels/*.vue')",
        "import.meta.glob('@/panels/*.vue')",
        "import.meta.glob('/src/panels/*.vue')",
    ],
)
def test_computed_components_load_their_own_imports(tmp_path, expression):
    _project(tmp_path, {
        "package.json": VITE_PACKAGE,
        "index.html": '<script type="module" src="/src/main.js"></script>',
        "vite.config.js": 'export default { resolve: { alias: { "@": "/src" } } };',
        "src/main.js": f"const pages = {expression};\nconsole.log(pages);\n",
        "src/panels/Index.vue": '<script setup>import { live } from "../helpers"; live();</script>',
        "src/helpers.ts": "export function live() { return 1; }\nexport function dead() { return 2; }\n",
        "src/panels/spare.js": "export const spare = 2;\n",
    })
    report = _scan(tmp_path)
    assert not report.get("analysis_errors")
    assert [os.path.basename(item["file"]) for item in report["unused_files"]] == ["spare.js"]
    assert [item["simple_name"] for item in report["unused_functions"]] == ["dead"]


@pytest.mark.parametrize(
    "expression",
    [
        "import.meta.glob(['./panels/*.vue', '!./panels/Hidden.vue'])",
        "import.meta.glob(['@/panels/*.vue', '!@/panels/Hidden.vue'])",
        "import.meta.glob('./panels/Visible.vue')",
    ],
)
def test_glob_in_a_component_only_reaches_selected_siblings(tmp_path, expression):
    _project(tmp_path, {
        "src/main.ts": "",
        "vite.config.ts": 'export default { resolve: { alias: { "@": "/src/widgets" } } };',
        "src/widgets/App.vue": f"<script setup>const panels = {expression};</script>",
        "src/widgets/panels/Visible.vue": '<script setup>import { show } from "../../helpers";</script>',
        "src/widgets/panels/Hidden.vue": '<script setup>import { hide } from "../../helpers";</script>',
        "src/helpers.ts": "",
    })
    extras, receipt = _expand(tmp_path, "./widgets/App.vue")
    assert receipt["complete"]
    assert receipt["component_count"] == 2
    assert [item["names"] for item in extras[tmp_path / "src/main.ts"]] == [["show"]]


def test_raw_vue_glob_only_reads_text(tmp_path):
    _project(tmp_path, {
        "src/main.ts": "",
        "src/App.vue": """<script setup>
            const text = import.meta.glob('./panels/*.vue', { query: '?raw' });
            </script>""",
        "src/panels/View.vue": '<script setup>import { show } from "../helpers";</script>',
        "src/helpers.ts": "",
    })
    extras, receipt = _expand(tmp_path, "./App.vue")
    assert receipt["complete"]
    assert receipt["component_count"] == 1
    assert not extras


@pytest.mark.parametrize("base_url", [None, "."])
def test_referenced_paths_use_an_explicit_base_or_the_declaring_directory(tmp_path, base_url):
    options = {"strict": True}
    if base_url is not None:
        options["baseUrl"] = base_url
    _project(tmp_path, {
        **SOURCES, "configs/src/u.js": "",
        "tsconfig.json": {"files": [], "references": [{"path": "./tsconfig.app.json"}]},
        "tsconfig.app.json": {
            "extends": "./configs/shared.json",
            "compilerOptions": {"paths": {"@/*": ["./src/*"]}},
        },
        "configs/shared.json": {"compilerOptions": options},
    })
    assert _resolve(tmp_path) == ("src/u.js" if base_url is None else "configs/src/u.js")


def test_a_define_key_is_not_a_vite_alias(tmp_path):
    _project(tmp_path, {
        **SOURCES, "lib/u.js": "",
        "vite.config.js": 'export default { define: { alias: { "@": "/lib" } },'
        ' resolve: { alias: { "@": "/src" } } };',
    })
    assert _resolve(tmp_path) == "src/u.js"


def test_a_bundler_alias_sees_a_new_source_directory(tmp_path):
    _project(tmp_path, {
        "entry.js": "",
        "vite.config.js": 'export default { resolve: { alias: { "@": "/src" } } };',
    })
    assert _resolve(tmp_path, importer="entry.js") is None
    _project(tmp_path, {"src/u.js": ""})
    assert _resolve(tmp_path, importer="entry.js") == "src/u.js"


def test_snapshot_shares_alias_results_only_within_the_same_project(tmp_path, monkeypatch):
    _project(tmp_path, {
        "src/web.ts": "", "src/ui.ts": "", "src/api.ts": "",
        "web/u.ts": "", "api/u.ts": "",
        "tsconfig.json": {"files": [], "references": [{"path": "./web.json"}, {"path": "./api.json"}]},
        "web.json": {"files": ["src/web.ts", "src/ui.ts"], "compilerOptions": {"paths": {"@/*": ["web/*"]}}},
        "api.json": {"files": ["src/api.ts"], "compilerOptions": {"paths": {"@/*": ["api/*"]}}},
    })
    resolver = MonorepoResolver(str(tmp_path), snapshot=True)
    lookups = []
    resolve = resolver._resolve_via_other_configs

    def record(source, scope):
        lookups.append(source)
        return resolve(source, scope)

    monkeypatch.setattr(resolver, "_resolve_via_other_configs", record)
    for name, target in (("web", "web"), ("api", "api"), ("ui", "web")):
        assert resolver.resolve("@/u", str(tmp_path / f"src/{name}.ts")) == str(tmp_path / target / "u.ts")
    assert lookups == ["@/u", "@/u"]
