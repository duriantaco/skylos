"""Scripts and functions that a deployment or a tool starts by a setting."""

import json

import pytest

from skylos.analyzer import analyze

SCRIPT = "console.log(1);\n"
HANDLER = "exports.create = async () => 1;\n"
MODULE = "export default { async fetch() { return 1; } };\n"
ORPHAN = {"lib/orphan.js": SCRIPT}
PACKAGE = {"package.json": '{"name": "a"}'}


def _scan(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path), conf=60))
    root = str(tmp_path.resolve()) + "/"
    return {
        "files": {item["file"].replace(root, "") for item in result.get("unused_files", [])},
        "names": {
            item["name"]
            for key in ("unused_functions", "unused_exports")
            for item in result.get(key, [])
        },
    }


SETTINGS = {
    "serverless": (
        {"serverless.yml": "functions:\n  a:\n    handler: src/orders.create\n"},
        {"src/orders.js": HANDLER},
    ),
    "sam": (
        {
            "template.yaml": "Resources:\n  F:\n    Properties:\n      CodeUri: src/\n"
            "      Handler: orders.create\n      Role: !GetAtt R.Arn\n"
        },
        {"src/orders.js": HANDLER},
    ),
    "terraform": (
        {
            "main.tf": 'data "archive_file" "a" {\n  source_dir = "${path.module}/src"\n}\n'
            'resource "aws_lambda_function" "a" {\n  handler = "orders.create"\n}\n'
        },
        {"src/orders.js": HANDLER},
    ),
    "wrangler-toml": ({"wrangler.toml": 'main = "src/w.ts"\n'}, {"src/w.ts": MODULE}),
    "wrangler-jsonc": (
        {"wrangler.jsonc": '{ // c\n "main": "src/w.ts", }'},
        {"src/w.ts": MODULE},
    ),
    "extension": (
        {
            "manifest.json": '{"manifest_version": 3, "background": {"service_worker": "b.js"},'
            ' "content_scripts": [{"js": ["c.js"]}]}'
        },
        {"b.js": SCRIPT, "c.js": SCRIPT},
    ),
    "action": (
        {"action.yml": "runs:\n  using: node20\n  main: act/i.js\n  post: act/p.js\n"},
        {"act/i.js": SCRIPT, "act/p.js": SCRIPT},
    ),
    "github-script": (
        {
            ".github/workflows/a.yml": "jobs:\n  a:\n    steps:\n      - with:\n"
            "          script: |\n            await require('./ci/h.js')({github})\n"
        },
        {"ci/h.js": SCRIPT},
    ),
    "compose": (
        {"docker-compose.yml": "services:\n  a:\n    command: node srv/s.js\n"},
        {"srv/s.js": SCRIPT},
    ),
    "compose-entrypoint": (
        {"compose.yml": "services:\n  a:\n    entrypoint: [node]\n    command: [srv/s.js]\n"},
        {"srv/s.js": SCRIPT},
    ),
    "compose-text-entrypoint": (
        {"compose.yml": "services:\n  a:\n    entrypoint: node\n    command: [srv/s.js]\n"},
        {"srv/s.js": SCRIPT},
    ),
    "kubernetes": (
        {"k.yaml": "a: 1\n---\nspec:\n  - command: [node]\n    args: [/app/srv/s.js]\n"},
        {"srv/s.js": SCRIPT},
    ),
    "systemd": (
        {"a.service": "[Service]\nExecStart=/usr/bin/node /opt/a/srv/s.js\n"},
        {"srv/s.js": SCRIPT},
    ),
    "deno": ({"deno.json": '{"tasks": {"s": "deno run -A srv/m.ts"}}'}, {"srv/m.ts": SCRIPT}),
    "bun": ({"bunfig.toml": 'preload = ["./conf/p.ts"]\n'}, {"conf/p.ts": SCRIPT}),
    "netlify": ({"netlify.toml": '[functions]\n  directory = "fn"\n'}, {"fn/h.js": HANDLER}),
    "azure": ({"Hello/function.json": '{"bindings": []}'}, {"Hello/index.js": HANDLER}),
    "resolver": (
        {"serverless.yml": "appSync:\n  resolvers:\n    a:\n      code: res/get.js\n"},
        {"res/get.js": "export function request() { return 1; }\n"},
    ),
}


@pytest.mark.parametrize("name", SETTINGS)
def test_settings_start_their_scripts_and_nothing_else(tmp_path, name):
    settings, scripts = SETTINGS[name]
    found = _scan(tmp_path, {**PACKAGE, **settings, **scripts, **ORPHAN})
    assert found == {"files": {"lib/orphan.js"}, "names": set()}


NOT_A_START = {
    "description": {"a.yml": "description: node srv/s.js\n"},
    "comment": {"docker-compose.yml": "# command: node srv/s.js\na: b\n"},
    "list-of-paths": {"owners.yml": "owners:\n  - srv/s.js\n"},
    "publish-folder": {"netlify.toml": '[build]\n  publish = "srv"\n'},
    "other-handler": {"serverless.yml": "functions:\n  a:\n    handler: src/o.create\n"},
    "commented-handler": {"main.tf": '# handler = "srv/s.create"\n'},
    "broken-yaml": {"a.yml": "a: [node srv/s.js\n  b: }\n"},
}


@pytest.mark.parametrize("name", NOT_A_START)
def test_text_that_starts_nothing_keeps_the_report(tmp_path, name):
    found = _scan(tmp_path, {**PACKAGE, **NOT_A_START[name], "srv/s.js": SCRIPT})
    assert found["files"] == {"srv/s.js"}


def test_only_the_named_function_of_a_typescript_handler_is_used(tmp_path):
    found = _scan(
        tmp_path,
        {
            **PACKAGE,
            "serverless.yml": "functions:\n  a:\n    handler: src/orders.create\n",
            "src/orders.ts": "export async function create() { return inner(); }\n"
            "export async function never() { return 2; }\nfunction inner() { return 3; }\n",
        },
    )
    assert found == {"files": set(), "names": {"never"}}


@pytest.mark.parametrize(
    "settings",
    [
        {"serverless.yml": "functions:\n  a:\n    handler: src/orders.create\n"},
        {"serverless.yml": "functions:\n  a:\n    handler: src.orders.create\n"},
        {"main.tf": 'resource "x" "a" {\n  source_file = "src/orders.py"\n  handler = "orders.create"\n}\n'},
    ],
)
def test_python_handler_and_its_helpers_are_used(tmp_path, settings):
    code = (
        "def create(event, context):\n    return helper()\n\n"
        "def helper():\n    return 1\n\ndef never(event, context):\n    return 2\n"
    )
    assert _scan(tmp_path, {**settings, "src/orders.py": code})["names"] == {"never"}
    other = tmp_path / "other"
    assert _scan(other, {"src/orders.py": code})["names"] == {"create", "helper", "never"}


def test_aliases_in_yaml_do_not_multiply_the_work(tmp_path):
    levels = ["a0: &a0 [x, x]"]
    levels += [f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 9)}]" for i in range(1, 12)]
    files = {**PACKAGE, "bomb.yml": "\n".join(levels) + "\nhandler: src/o.create\n"}
    found = _scan(tmp_path, {**files, "src/o.js": HANDLER, **ORPHAN})
    assert found["files"] == {"lib/orphan.js"}


def test_invalid_extension_settings_do_not_interrupt_other_manifest_entries(tmp_path):
    settings = {
        "manifest_version": 3,
        "content_scripts": True,
        "background": {"service_worker": "svc/worker.js"},
    }
    found = _scan(
        tmp_path,
        {**PACKAGE, "manifest.json": json.dumps(settings), "svc/worker.js": SCRIPT, **ORPHAN},
    )
    assert found == {"files": {"lib/orphan.js"}, "names": set()}
