import json
from textwrap import dedent

import pytest

from skylos.analyzer import analyze
from skylos.constants import DEFAULT_EXCLUDE_FOLDERS


def _write(root, name, source):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(source) if isinstance(source, dict) else dedent(source))


def _scan(root, **kwargs):
    result = json.loads(analyze(str(root), conf=40, **kwargs))
    assert not result.get("analysis_errors")
    return result


def _unused(result, category):
    return {item.get("full_name") or item["name"] for item in result.get(category, ())}


def test_soft_private_members_keep_runtime_reads_and_type_brands(tmp_path):
    _write(tmp_path, "package.json", {"name": "service", "main": "./index.ts"})
    _write(
        tmp_path,
        "classes.ts",
        r"""
        export class Direct {
            private port = 3;
            private captured = 4;
            private writeOnly = 5;
            declare private readonly brand: void;

            nested() {
                this.writeOnly = 6;
                const outer = this;
                return new (class Nested {
                    read() { return outer['captured']; }
                })().read();
            }
        }

        export class Serialized {
            private payload = 1;
            private notEnumerated() { return 2; }
        }

        export class Dynamic {
            private initialize() { return 1; }
            read(key: string) { return (this as any)[key](); }
        }

        export class Unrelated {
            private property = 1;
            read(other: { property: number }) { return other.property; }
        }
        """,
    )
    _write(
        tmp_path,
        "index.ts",
        r"""
        import { Direct, Serialized as Serializable, Dynamic, Unrelated } from "./classes";

        const direct = new Direct();
        const serializable = new Serializable();
        console.log(direct["\u0070ort"], direct.nested());
        console.log(JSON.stringify(serializable));
        console.log(new Dynamic().read("initialize"));
        console.log(new Unrelated().read({ property: 1 }));
        """,
    )
    result = _scan(tmp_path)
    assert _unused(result, "unused_variables") == {
        "Direct.writeOnly",
        "Unrelated.property",
    }
    functions = _unused(result, "unused_functions")
    assert "Dynamic.initialize" not in functions
    assert "Serialized.notEnumerated" in functions


def _workspace(root, **manifest_fields):
    _write(root, "package.json", {"name": "workspace", "private": True, "workspaces": ["packages/*"]})
    _write(
        root,
        "packages/lib/package.json",
        {
            "name": "@workspace/lib",
            "private": True,
            "exports": {".": "./index.mjs", "./browser": "./browser.mjs"},
            **manifest_fields,
        },
    )
    _write(
        root,
        "packages/lib/index.mjs",
        """
        export function used() { return 1; }
        export function second() { return 2; }
        """,
    )
    _write(root, "packages/lib/browser.mjs", "export function mountWidget() { return 3; }")
    _write(
        root,
        "packages/app/package.json",
        {"name": "app", "private": True, "main": "./index.mjs"},
    )
    _write(
        root,
        "packages/app/index.mjs",
        "import { used } from '@workspace/lib'; console.log(used());",
    )


@pytest.mark.parametrize("exclude_folders", [None, sorted(DEFAULT_EXCLUDE_FOLDERS)])
def test_private_workspace_narrows_only_the_consumed_entry(tmp_path, exclude_folders):
    _workspace(tmp_path)
    dead = _unused(
        _scan(
            tmp_path,
            exclude_folders=exclude_folders,
            skip_generated=exclude_folders is not None,
        ),
        "unused_functions",
    )
    assert "second" in dead
    assert "mountWidget" not in dead


@pytest.mark.parametrize(
    "manifest_fields",
    [
        {"bin": {"workspace": "./cli.mjs"}},
        {
            "scripts": {
                "start": '''node --input-type=module -e "import { second } from '@workspace/lib'; console.log(second())"'''
            }
        },
    ],
)
def test_workspace_runtime_commands_keep_package_api(tmp_path, manifest_fields):
    _workspace(tmp_path, **manifest_fields)
    _write(tmp_path, "packages/lib/cli.mjs", "console.log('cli');")
    assert "second" not in _unused(_scan(tmp_path), "unused_functions")


def test_workspace_excluded_consumer_keeps_package_api(tmp_path):
    _workspace(tmp_path)
    _write(
        tmp_path,
        "packages/second-app/package.json",
        {"name": "second", "private": True, "main": "./index.mjs"},
    )
    _write(
        tmp_path,
        "packages/second-app/index.mjs",
        "import { second } from '@workspace/lib'; console.log(second());",
    )
    assert "second" not in _unused(_scan(tmp_path), "unused_functions")
    incomplete = _scan(tmp_path, exclude_folders=["second-app"])
    assert "second" not in _unused(incomplete, "unused_functions")


def test_workspace_export_reachable_through_public_reexport(tmp_path):
    _workspace(tmp_path)
    _write(
        tmp_path, "packages/public/package.json", {"name": "public", "main": "./index.mjs"}
    )
    _write(
        tmp_path, "packages/public/index.mjs", "export { second } from '@workspace/lib';"
    )
    assert "second" not in _unused(_scan(tmp_path), "unused_functions")


def test_examples_export_filter_is_relative_to_project(tmp_path):
    root = tmp_path / "examples" / "product"
    _write(root, "package.json", {"name": "product", "main": "./index.ts"})
    _write(root, "index.ts", "import { run } from './src/features'; console.log(run());")
    _write(
        root,
        "src/features.ts",
        """
        export function localHelper() { return 1; }
        export function run() { return localHelper(); }
        """,
    )
    _write(
        root,
        "examples/demo.ts",
        "export function demo() { return 2; } console.log(demo());",
    )
    assert _unused(_scan(root), "unused_exports") == {"localHelper"}


def test_private_fields_holding_effect_results_are_not_reported(tmp_path):
    _write(tmp_path, "package.json", {"name": "app", "private": True})
    _write(
        tmp_path,
        "src/watcher.ts",
        """
        import { effect } from '@angular/core';
        import { fromEvent } from 'rxjs';

        export class Watcher {
            private loggingEffect = effect(() => console.log('tick'));
            #subscription = fromEvent(window, 'resize').subscribe(() => this.width());
            private worker = new Worker('job.js');
            #timer = 0;
            #connection = null;
            private unusedLabel = 'never read';
            private handler = () => this.width();
            #count = 0;
            #plain = 1;

            constructor() {
                this.#timer = setInterval(() => this.width(), 1000);
                this.#plain = 2;
            }

            async open(): Promise<void> {
                this.#connection = await connect();
            }

            width(): number {
                return 1;
            }
        }
        """,
    )
    _write(
        tmp_path,
        "src/main.ts",
        "import { Watcher } from './watcher';\nnew Watcher().open();\n",
    )
    unused = _unused(_scan(tmp_path), "unused_variables")
    assert {
        "Watcher.unusedLabel",
        "Watcher.handler",
        "Watcher.#count",
        "Watcher.#plain",
    } <= unused
    assert not unused & {
        "Watcher.loggingEffect",
        "Watcher.#subscription",
        "Watcher.worker",
        "Watcher.#timer",
        "Watcher.#connection",
    }


def test_private_fields_holding_plain_builtin_values_are_still_reported(tmp_path):
    _write(tmp_path, "package.json", {"name": "app", "private": True})
    _write(
        tmp_path,
        "src/store.ts",
        """
        export class Store {
            private cache = new Map<string, number>();
            private seen = new Set(["a", "b"]);
            #started = Date.now();
            private id = Symbol("store");
            private written = 0;
            private copied = new Map(initial);
            private loaded = new Map(load());

            constructor() {
                this.written = new Date();
            }

            get(): number {
                return 1;
            }
        }

        declare const initial: Map<string, number>;
        declare function load(): Array<[string, number]>;
        """,
    )
    _write(
        tmp_path,
        "src/shadowed.ts",
        """
        import { Map } from "./immutable";

        export class Shadowed {
            private registry = new Map();

            get(): number {
                return 1;
            }
        }
        """,
    )
    _write(
        tmp_path,
        "src/immutable.ts",
        "export class Map { constructor() { register(this); } }\n"
        "declare function register(x: unknown): void;\n",
    )
    _write(
        tmp_path,
        "src/main.ts",
        "import { Store } from './store';\n"
        "import { Shadowed } from './shadowed';\n"
        "new Store().get();\n"
        "new Shadowed().get();\n",
    )
    unused = _unused(_scan(tmp_path), "unused_variables")
    assert {
        "Store.cache",
        "Store.seen",
        "Store.#started",
        "Store.id",
        "Store.written",
    } <= unused
    assert not unused & {"Store.copied", "Store.loaded", "Shadowed.registry"}
