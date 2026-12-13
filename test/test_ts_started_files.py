"""JS/TS files that a script starts or loads by a path in its own code."""

import json

import pytest

from skylos.analyzer import analyze

SCRIPT = "console.log(1);\n"
MIGRATION = (
    "export async function up() { return helper(); }\nexport async function down() {}\n"
    "function helper() { return 1; }\nfunction never() { return 2; }\n"
)


def _package(main=None, *dependencies, **fields):
    found = {"name": "a", "devDependencies": dict.fromkeys(dependencies, "1"), **fields}
    return {"package.json": json.dumps({**found, "main": main} if main else found)}


def _scan(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path), conf=60))
    root = str(tmp_path.resolve()) + "/"
    return {item["file"].replace(root, "") for item in result.get("unused_files", [])}, {
        item["name"]
        for key in ("unused_functions", "unused_exports")
        for item in result.get(key, [])
    }


PROCESS = "const cp = require('child_process');\n"
STARTS = {
    "fork": PROCESS + "cp.fork('./src/w.js');\n",
    "fork-own-folder": PROCESS + "cp.fork(`${__dirname}/w.js`);\n",
    "fork-constant": PROCESS + "const file = './src/w.js';\ncp.fork(file);\n",
    "spawn-node": PROCESS + "cp.spawn('node', ['--inspect', './src/w.js']);\n",
    "spawn-runtime": PROCESS + "cp.spawn(process.execPath, [__dirname + '/w.js']);\n",
    "cluster": "const cluster = require('cluster');\ncluster.setupPrimary({ exec: './src/w.js' });\n",
    "own-folder-value": "require('fs').copyFileSync(__dirname + '/w.js', 'o');\n",
}


@pytest.mark.parametrize("name", STARTS)
def test_started_script_is_used(tmp_path, name):
    files = {**_package("src/a.js"), "src/a.js": STARTS[name]}
    assert _scan(tmp_path, {**files, "src/w.js": SCRIPT, "src/o.js": SCRIPT})[0] == {"src/o.js"}


NOT_STARTED = {
    "own-fork": "const { fork } = require('./git');\nfork('./w.js');\n",
    "other-program": PROCESS + "cp.spawn('cat', ['./src/w.js']);\n",
    "script-data": PROCESS + "cp.spawn('node', ['x.js', './src/w.js']);\n",
    "thrown-away": "const p = __dirname + '/w.js';\nconsole.log(1);\n",
    "comment": "// __dirname + '/w.js'\nconsole.log(`${__dirname}/y.js`);\n",
    "settings-of-nothing": "module.exports = { entities: ['src/*.js'] };\n",
}


@pytest.mark.parametrize("name", NOT_STARTED)
def test_file_that_nothing_starts_is_reported(tmp_path, name):
    files = {**_package("src/a.js"), "src/a.js": NOT_STARTED[name], "src/git.js": "exports.fork = 1;\n"}
    assert "src/w.js" in _scan(tmp_path, {**files, "src/w.js": SCRIPT})[0]


FOLDERS = {
    "knex": ({"knexfile.ts": "export default { migrations: { directory: './db/mig' } };\n"}, "knex"),
    "typeorm": (
        {
            "src/a.ts": "import { DataSource } from 'typeorm';\n"
            "export const d = new DataSource({ migrations: ['db/mig/*.ts'] });\n"
        },
        "typeorm",
    ),
    "typeorm-built": (
        {
            "src/a.ts": "import { DataSource } from 'typeorm';\n"
            "export const d = new DataSource({ migrations: ['dist/db/mig/*.js'] });\n"
        },
        "typeorm",
    ),
    "sequelize": (
        {
            ".sequelizerc": "const path = require('path');\n"
            "module.exports = { 'migrations-path': path.resolve('db', 'mig') };\n"
        },
        "sequelize-cli",
    ),
    "autoload": (
        {
            "src/a.ts": "import AutoLoad from '@fastify/autoload';\nimport path from 'path';\n"
            "export const app = (f) => f.register(AutoLoad, { dir: path.join(__dirname, '../db/mig') });\n"
        },
        "@fastify/autoload",
    ),
}


@pytest.mark.parametrize("name", [name for name in FOLDERS if name != "sequelize"])
def test_library_loads_a_folder_and_its_exports(tmp_path, name):
    settings, library = FOLDERS[name]
    files = {**_package("src/a.ts", library), **settings}
    found = _scan(tmp_path, {**files, "db/mig/1_a.ts": MIGRATION, "db/o.ts": SCRIPT})
    assert found == ({"db/o.ts"}, {"never"})


def test_sequelize_settings_name_the_migration_folder(tmp_path):
    files = {**_package(None, "sequelize-cli"), **FOLDERS["sequelize"][0]}
    script = "module.exports = { up() {}, down() {} };\n"
    assert _scan(tmp_path, {**files, "db/mig/1-a.js": script, "db/o.js": script})[0] == {"db/o.js"}


@pytest.mark.parametrize(
    ("task", "unused"),
    [
        ("g.src(['js/*.js']).pipe(g.dest('o'))", set()),
        ("g.src(['js/*.js', '!js/b.js']).pipe(g.dest('o'))", {"js/b.js"}),
        ("g.src(['js/*.js']).pipe(eslint())", {"js/a.js", "js/b.js"}),
    ],
)
@pytest.mark.parametrize("config", ["gulpfile.js", "gulpfile.cjs"])
def test_gulp_bundles_files_but_a_linter_only_reads_them(tmp_path, task, unused, config):
    gulp = f"const g = require('gulp');\nconst eslint = require('gulp-eslint');\nexports.a = () => {task};\n"
    files = {**_package(None, "gulp"), config: gulp, "js/a.js": SCRIPT, "js/b.js": SCRIPT}
    assert _scan(tmp_path, files)[0] == unused


def test_deployment_code_names_a_handler(tmp_path):
    code = (
        "import { Function, Code } from 'aws-cdk-lib/aws-lambda';\n"
        "new Function(this, 'x', { code: Code.fromAsset('fns'), handler: 'h.create' });\n"
    )
    handler = "export const create = async () => 1;\n"
    files = {**_package("infra/a.ts"), "infra/a.ts": code, "fns/h.ts": handler, "fns/o.ts": SCRIPT}
    assert _scan(tmp_path, files) == ({"fns/o.ts"}, set())


@pytest.mark.parametrize(
    "fields",
    [
        {"scripts": {"x": "node tools/x"}},
        {"scripts": {"x": "node tools"}},
        {"prisma": {"seed": "ts-node tools/index.js"}},
        {"nodemonConfig": {"exec": "node tools/index.js"}},
    ],
)
def test_package_command_without_a_file_extension(tmp_path, fields):
    name = "tools/x.js" if fields == {"scripts": {"x": "node tools/x"}} else "tools/index.js"
    files = {**_package(None, **fields), name: SCRIPT, "tools/o.js": SCRIPT}
    assert _scan(tmp_path, files)[0] == {"tools/o.js"}


def test_laravel_mix_entries(tmp_path):
    mix = "const mix = require('laravel-mix');\nmix.js('assets/js/x.js', 'public/js');\n"
    files = {**_package(None, "laravel-mix"), "webpack.mix.js": mix}
    assert _scan(tmp_path, {**files, "assets/js/x.js": SCRIPT, "assets/js/o.js": SCRIPT})[0] == {"assets/js/o.js"}


TSUP = {
    "list": ("{ entry: ['src/x.ts'] }", {"src/o.ts"}),
    "object": ("{ entry: { a: './src/x.ts' } }", {"src/o.ts"}),
    "glob": ("{ entry: ['src/x*.ts'] }", {"src/o.ts"}),
    "function": ("(o) => ({ entry: ['src/x.ts'], watch: o.watch })", {"src/o.ts"}),
    "several": ("[{ entry: ['src/x.ts'] }, { entry: ['src/o.ts'] }]", set()),
    "not-written-out": ("{ entry: Object.keys(files) }", set()),
    "spread": ("{ ...base }", set()),
}


@pytest.mark.parametrize("name", TSUP)
def test_tsup_config_names_only_its_entries(tmp_path, name):
    config, unused = TSUP[name]
    files = {
        **_package(None, "tsup"),
        "tsup.config.ts": f"import {{ defineConfig }} from 'tsup';\nexport default defineConfig({config});\n",
        "src/x.ts": "import { y } from './y';\nexport const x = y;\n",
        "src/y.ts": "export const y = 1;\n",
        "src/o.ts": SCRIPT,
    }
    assert _scan(tmp_path, files)[0] == unused


PLAYWRIGHT = {
    "no-folder": ("{ workers: 1 }", {"e2e/b.e2e.ts", "e2e/help.ts", "src/o.ts"}),
    "folder": ("{ testDir: './e2e' }", {"e2e/b.e2e.ts", "e2e/help.ts", "src/o.ts"}),
    "pattern": ("{ testDir: 'e2e', testMatch: '*.e2e.ts' }", {"e2e/help.ts", "src/o.ts"}),
    "expression": ("{ testDir: 'e2e', testMatch: /.*\\.e2e\\.ts/ }", {"e2e/help.ts", "src/o.ts"}),
    "not-written-out": ("{ testDir: 'e2e', testMatch: process.env.X }", {"src/o.ts"}),
    "project": (
        "{ projects: [{ testDir: 'e2e', testMatch: /b\\.e2e/ }, { name: 'x' }] }",
        {"e2e/help.ts", "src/o.ts"},
    ),
}


@pytest.mark.parametrize("name", PLAYWRIGHT)
def test_playwright_config_names_only_its_tests(tmp_path, name):
    config, unused = PLAYWRIGHT[name]
    files = {
        **_package("src/x.ts", "@playwright/test"),
        "playwright.config.ts": "import { defineConfig } from '@playwright/test';\n"
        f"export default defineConfig({config});\n",
        "src/x.ts": "export const x = 1;\n",
        **dict.fromkeys(("src/o.ts", "e2e/a.spec.ts", "e2e/b.e2e.ts", "e2e/help.ts"), SCRIPT),
    }
    assert _scan(tmp_path, files)[0] == unused


@pytest.mark.parametrize(
    "code",
    [
        "import load from 'require-dir';\nload('./tasks');\nconsole.log('./old');",
        "require('require-dir')('./tasks');\nconsole.log('./old');",
        "const load = require('consign');\nload().include('./tasks').into(app);\nlog('./old');",
        PROCESS + "cp.fork('./tasks/run.js');\ngit.fork('./old/run.js');",
        "import { fork as launch } from 'node:child_process';\nlaunch('./tasks/run.js');",
        PROCESS + "cp.fork(/* worker */ './tasks/run.js');",
        PROCESS + "const fork = cp.fork;\nfork('./tasks/run.js');",
        PROCESS + "const file = './old/run.js';\n"
        "function run() { const file = './tasks/run.js'; cp.fork(file); }\nrun();",
    ],
)
def test_only_the_loader_can_start_a_file(tmp_path, code):
    files = {
        **_package("a.js"),
        "a.js": code,
        "tasks/run.js": SCRIPT,
        "old/run.js": SCRIPT,
    }
    assert _scan(tmp_path, files)[0] == {"old/run.js"}
