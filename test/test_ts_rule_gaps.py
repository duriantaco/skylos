from __future__ import annotations

import json
from textwrap import dedent

from skylos.analyzer import analyze
from skylos.rules.quality.npm_dependencies import (
    RULE_UNLISTED,
    RULE_UNUSED,
    scan_npm_dependencies,
)
from skylos.visitors.languages.typescript import scan_typescript_file
from skylos.visitors.languages.typescript.core import TypeScriptCore


def _scan_ts(tmp_path, code: str, filename: str = "src/app.ts"):
    path = tmp_path / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(code).lstrip())
    return scan_typescript_file(str(path))


def test_npm_unused_subpaths_and_dev_dep_in_production_edge_cases(tmp_path):
    pkg = tmp_path / "package.json"
    pkg.write_text(
        json.dumps(
            {
                "name": "service-app",
                "dependencies": {"express": "^4.0.0"},
                "devDependencies": {
                    "chalk": "^5.0.0",
                    "vitest": "^2.0.0",
                    "@types/node": "^22.0.0",
                },
                "imports": {
                    "#used": "./src/used.js",
                    "#utils/*.js": "./src/utils/*.js",
                    "#dead-subpath": "./src/dead.js",
                },
            },
            indent=2,
        )
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "used.js").write_text("export const ok = 1;\n")
    (src / "utils").mkdir()
    (src / "utils" / "fmt.js").write_text("export const fmt = (x) => x;\n")
    (src / "dead.js").write_text("export const dead = 1;\n")
    # TS extensionless `#utils/fmt` matches `#utils/*.js`; JSDoc `@type` in JS must NOT flag devDep!
    app = src / "server.ts"
    app.write_text(
        dedent(
            """
            import express from "express";
            import chalk from "chalk";
            import type { Suite } from "vitest";
            import { ok } from "#used";
            import { fmt } from "#utils/fmt";
            export const run = (s?: Suite) => [express, chalk, ok, fmt, s];
            """
        ).lstrip()
    )
    js_doc_file = src / "types_only.js"
    js_doc_file.write_text(
        dedent(
            """
            /** @type {import("vitest").TestAPI} */
            export const api = null;
            """
        ).lstrip()
    )
    test_file = tmp_path / "test" / "server.test.ts"
    test_file.parent.mkdir()
    test_file.write_text('import { describe } from "vitest";\ndescribe("x", () => {});\n')

    findings = scan_npm_dependencies(
        tmp_path,
        [app, js_doc_file, src / "used.js", src / "utils" / "fmt.js", src / "dead.js", test_file],
    )
    unused_subpaths = [
        f["name"]
        for f in findings
        if f["rule_id"] == RULE_UNUSED and f.get("metadata", {}).get("dependency_section") == "imports"
    ]
    assert unused_subpaths == ["#dead-subpath"]

    dev_in_prod = [
        f["name"]
        for f in findings
        if f["rule_id"] == RULE_UNLISTED and f.get("metadata", {}).get("dev_dependency_in_production")
    ]
    assert dev_in_prod == ["chalk"]


def test_npm_monorepo_root_bundler_does_not_flag_subpackage_dev_dep(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "mono-root",
                "private": True,
                "workspaces": ["packages/*"],
                "devDependencies": {"vite": "^5.0.0"},
                "scripts": {"build": "vite build packages/web"},
            }
        )
    )
    pkg_dir = tmp_path / "packages" / "web"
    (pkg_dir / "src").mkdir(parents=True)
    (pkg_dir / "package.json").write_text(
        json.dumps({"name": "@mono/web", "devDependencies": {"clsx": "^2.0.0"}})
    )
    app = pkg_dir / "src" / "main.ts"
    app.write_text('import clsx from "clsx";\nexport const c = clsx("a", "b");\n')
    findings = scan_npm_dependencies(tmp_path, [app])
    assert not any(f.get("metadata", {}).get("dev_dependency_in_production") for f in findings)


def test_npm_preloads_use_actual_import_aliases(tmp_path):
    imports = {
        "#quoted": "./setup.mjs",
        "#equals": "./setup.mjs",
        "#after-entry": "./setup.mjs",
        "#unrelated": "./setup.mjs",
    }
    (tmp_path / "package.json").write_text(json.dumps({
        "name": "service",
        "imports": imports,
        "scripts": {
            "start": 'node --import "#quoted" --import=#equals ./main.mjs --import "#after-entry"',
            "describe": 'echo "#unrelated"',
        },
    }))
    setup = tmp_path / "setup.mjs"
    setup.write_text("export const ready = true;")
    main = tmp_path / "main.mjs"
    main.write_text("export const main = true;")
    coverage = {}
    findings = scan_npm_dependencies(tmp_path, [setup, main], coverage=coverage)
    assert coverage["complete"]
    assert {
        f["name"] for f in findings
        if f["rule_id"] == RULE_UNUSED and f["metadata"].get("dependency_section") == "imports"
    } == {"#after-entry", "#unrelated"}


def test_npm_runtime_alias_dependencies_require_publishable_source(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "name": "service",
        "main": "./main.mjs",
        "files": ["main.mjs"],
        "devDependencies": {
            "sample-runtime": "1.0.0",
            "sample-preview": "1.0.0",
            "tailwindcss": "^4.0.0",
        },
        "imports": {
            "#helpers/current": {
                "types": "./helpers/current.d.ts",
                "default": "sample-runtime",
            },
            "#helpers/*": "./helpers/*.mjs",
        },
        "scripts": {"start": "node ./main.mjs"},
    }))
    main = tmp_path / "main.mjs"
    main.write_text('import runtime from "#helpers/current"; export const ready = runtime();')
    preview = tmp_path / "preview.mjs"
    preview.write_text('import preview from "sample-preview"; export const result = preview();')
    findings = scan_npm_dependencies(tmp_path, [main, preview])
    assert {
        f["name"] for f in findings
        if f["rule_id"] == RULE_UNLISTED and f["metadata"].get("dev_dependency_in_production")
    } == {"sample-runtime"}
    assert {
        f["name"] for f in findings
        if f["rule_id"] == RULE_UNUSED and f["metadata"].get("dependency_section") == "imports"
    } == {"#helpers/*"}


def test_ts_unused_es_private_members_setter_and_nested_shadowing(tmp_path):
    code = """
    export class Account {
        #usedField = 1;
        #unusedField = 2;
        #writeOnlyField = 3;
        #shadowedOuter = 4;
        #backing = 0;

        set #val(v: number) { this.#backing = v; }
        #usedHelper() { return this.#usedField + this.#backing; }
        #unusedHelper() { return 99; }

        public makeInner() {
            return class Inner {
                #shadowedOuter = 100;
                read() { return this.#shadowedOuter; }
            };
        }

        public run() {
            this.#writeOnlyField = 10;
            this.#val = 42;
            return this.#usedHelper();
        }
    }
    """
    src = tmp_path / "account.ts"
    src.write_text(dedent(code).lstrip())
    entry = tmp_path / "index.ts"
    entry.write_text('import { Account } from "./account";\nconst a = new Account();\na.run();\na.makeInner();\n')
    report = json.loads(analyze(str(tmp_path), conf=40))
    dead_vars = {item["full_name"] for item in report.get("unused_variables", [])}
    dead_fns = {item["full_name"] for item in report.get("unused_functions", [])}
    assert {"Account.#unusedField", "Account.#writeOnlyField", "Account.#shadowedOuter"} <= dead_vars
    assert "Account.#usedField" not in dead_vars
    assert "Account.#backing" not in dead_vars
    assert "Account.#unusedHelper" in dead_fns
    assert "Account.#usedHelper" not in dead_fns
    assert "Account.#val" not in dead_fns


def test_ts_private_members_use_lexical_identity_and_assignment_targets(tmp_path):
    code = r"""
    export declare class PublicContract { #private; }
    export abstract class Example {
        #counter = 1;
        #shadowed = 2;
        #destructured = 3;
        #computed = "key";
        #receiver = { value: 0 };
        #accumulator = 0;
        set #value(value: number) {}
        public run() {
            [this.#destructured] = [4];
            ({ [this.#computed]: this.#destructured } = {});
            [this.#receiver.value] = [5];
            [this.#value] = [6];
            this.#accumulator += 7;
            const outer = this;
            return class Inner {
                #shado\u0077ed = 9;
                read() { return outer.#\u0063ounter + this.#shadowed; }
            };
        }
    }
    """
    definitions = _scan_ts(tmp_path, code)[0]
    assert {d.name for d in definitions if "#" in d.name} == {
        "Example.#shadowed", "Example.#destructured",
    }
    declarations = _scan_ts(
        tmp_path, "export class PublicContract { #private; }", "src/public.d.ts"
    )[0]
    assert not any("#" in d.name for d in declarations)


def test_ts_private_members_visit_nested_declarations_once(monkeypatch):
    depth = 100
    source = "class Layer0 { #field0 = 0;" + "".join(
        f" load() {{ return class Layer{i} {{ #field{i} = {i}; "
        for i in range(1, depth)
    ) + "}" + "; } }" * (depth - 1)
    core = TypeScriptCore("layers.ts", source.encode())
    assert not core.root_node.has_error
    original = TypeScriptCore._declared_private_members
    visits = 0

    def count(self, node):
        nonlocal visits
        visits += 1
        return original(self, node)

    monkeypatch.setattr(TypeScriptCore, "_declared_private_members", count)
    core._scan_private_class_members()
    assert visits == len(core.defs) == depth


def test_ts_extra_quality_signals_common_and_edge_cases(tmp_path):
    code = """
    import fs from "node:fs";
    import { execSync } from "node:child_process";
    import { useEffect } from "react";

    async function fetchRemote() { return 1; }

    export async function badAsync() {
        const data = fs.readFileSync("/etc/hosts", "utf8");
        execSync("ls");
        try {
            return fetchRemote();
        } catch (err) {
            return 0;
        }
    }

    export async function edgeSafeAsync(fs: { readFileSync: (p: string) => string }, fetchRemote: () => number) {
        // Shadowed parameter `fs` and shadowed sync `fetchRemote` must NOT fire
        fs.readFileSync("x");
        try {
            return fetchRemote();
        } catch (err) {
            return 0;
        }
    }

    export async function goodTryAwait() {
        try {
            return await fetchRemote();
        } catch (err) {
            return 0;
        }
    }

    export function Component(a: number) {
        useEffect(async () => {
            await fetchRemote();
        }, []);
        useEffect(() => {
            void fetchRemote();
        }, []);
        const bad1 = a === NaN;
        const bad2 = a === Number.NaN;
        const bad3 = a === a;
        const okNanIdiom = a !== a;
        return [bad1, bad2, bad3, okNanIdiom];
    }
    """
    quality = _scan_ts(tmp_path, code, "src/service.ts")[6]
    rules = [f["rule_id"] for f in quality]
    assert rules.count("SKY-Q401") == 2
    assert rules.count("SKY-Q410") == 1
    assert rules.count("SKY-Q406") == 1
    assert rules.count("SKY-L003") == 3

    # CLI file with shebang must not flag SKY-Q401
    shebang_quality = _scan_ts(tmp_path, "#!/usr/bin/env node\n" + code, "src/run.ts")[6]
    assert not any(f["rule_id"] == "SKY-Q401" for f in shebang_quality)

    # Non-React file defining its own `useEffect` must not flag SKY-Q406
    custom_hook = """
    function useEffect(fn: () => Promise<void>) { void fn(); }
    useEffect(async () => {});
    """
    assert not any(f["rule_id"] == "SKY-Q406" for f in _scan_ts(tmp_path, custom_hook, "src/custom.ts")[6])

    # Test file must not flag SKY-L003 self-comparison / NaN assertions
    assert not any(f["rule_id"] == "SKY-L003" for f in _scan_ts(tmp_path, code, "src/service.test.ts")[6])


def test_ts_hono_sveltekit_ssti_and_crypto_edge_cases(tmp_path):
    hono_code = """
    import { Hono } from "hono";
    import { html, raw } from "hono/html";
    import ejs from "ejs";

    const app = new Hono();
    app.get("/bad", (c) => {
        const { name } = c.req.query();
        const nextUrl = c.req.query("next");
        if (nextUrl) return c.redirect(nextUrl);
        ejs.render(name);
        return c.html(`<h1>${name}</h1>`);
    });
    app.get("/safe-html", (c) => {
        const name = c.req.query("name");
        // Safe: Hono `html` tagged template auto-escapes
        return c.html(html`<h1>${name}</h1>`);
    });
    app.get("/unsafe-raw", (c) => {
        const name = c.req.query("name");
        // Unsafe: `raw()` bypasses Hono escaping
        return c.html(html`<h1>${raw(name)}</h1>`);
    });
    app.get("/safe-ejs", (c) => {
        const name = c.req.query("name");
        // Safe: user input passed as template data, NOT template source
        return c.text(ejs.render("<h1><%= name %></h1>", { name }));
    });
    """
    hono_danger = _scan_ts(tmp_path, hono_code, "src/hono_app.ts")[7]
    hono_rules = [f["rule_id"] for f in hono_danger]
    assert hono_rules.count("SKY-D228") == 2
    assert hono_rules.count("SKY-D230") == 1
    assert hono_rules.count("SKY-D349") == 1

    svelte_code = """
    import { json } from "@sveltejs/kit";
    import ejs from "ejs";

    export async function GET({ url: reqUrl }) {
        const tpl = reqUrl.searchParams.get("tpl");
        return json({ out: ejs.render(tpl) });
    }
    export async function POST(event) {
        const tpl = event.url.searchParams.get("tpl");
        return json({ out: ejs.render(tpl) });
    }
    """
    svelte_danger = _scan_ts(tmp_path, svelte_code, "src/routes/api/+server.ts")[7]
    assert [f["rule_id"] for f in svelte_danger].count("SKY-D349") == 2

    crypto_jwt_electron = """
    import crypto from "node:crypto";
    import jwt from "jsonwebtoken";
    import { BrowserWindow } from "electron";

    const unsafePrefs = { nodeIntegration: true };

    export function badConfig(key: Buffer, iv: Buffer, token: string, secret: string) {
        crypto.createCipher("aes192", "pw");
        crypto.createDecipher("aes192", "pw");
        crypto.createCipheriv("aes-128-ecb" as const, key, Buffer.alloc(0));
        crypto.createCipheriv("rc4", key, iv);
        crypto.createCipheriv("aes-256-gcm", key, iv);
        jwt.verify(token, secret, { algorithms: ["none"] as const, ignoreExpiration: true });
        jwt.verify(token, secret, { algorithms: ["HS256"] as const });
        new BrowserWindow({
            webPreferences: unsafePrefs,
        });
        new BrowserWindow({
            webPreferences: {
                contextIsolation: false,
                webSecurity: false,
            },
        });
        new BrowserWindow({
            webPreferences: {
                nodeIntegration: false,
                contextIsolation: true,
                webSecurity: true,
            },
        });
    }
    """
    sec_danger = _scan_ts(tmp_path, crypto_jwt_electron, "src/security.ts")[7]
    sec_rules = [f["rule_id"] for f in sec_danger]
    assert sec_rules.count("SKY-D384") == 1
    assert sec_rules.count("SKY-D386") == 3
    assert sec_rules.count("SKY-D246") == 2
    assert sec_rules.count("SKY-L011") == 3


def test_ts_cross_file_helper_sink_summaries_and_edge_cases(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "xfile-ts",
                "dependencies": {"express": "^4", "@prisma/client": "^5"},
            }
        )
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "service.ts").write_text(
        dedent(
            """
            import { PrismaClient } from "@prisma/client";
            import { exec } from "node:child_process";
            import fs from "node:fs";

            const prisma = new PrismaClient();

            export async function searchUsers(q: string) {
              return prisma.$queryRawUnsafe(`SELECT * FROM users WHERE name = '${q}'`);
            }

            export async function safeSearch(q: string) {
              return prisma.$queryRaw`SELECT * FROM users WHERE name = ${q}`;
            }

            export class UserRepo {
              async find(email: string) {
                return prisma.$queryRawUnsafe("SELECT * FROM users WHERE email = '" + email + "'");
              }
            }

            export function readDoc({ path }: { path: string }) {
              return fs.readFileSync(path, "utf8");
            }

            export function runCmd(cmd: string) {
              return exec(cmd);
            }
            """
        ).lstrip()
    )
    (src / "cycle_a.ts").write_text(
        'import { pingB } from "./cycle_b";\nexport function pingA(x: string): string { return pingB(x); }\n'
    )
    (src / "cycle_b.ts").write_text(
        'import { pingA } from "./cycle_a";\nexport function pingB(x: string): string { return pingA(x); }\n'
    )
    (src / "app.ts").write_text(
        dedent(
            """
            import express from "express";
            import { searchUsers, safeSearch, UserRepo, readDoc } from "./service";
            import * as svc from "./service";
            import { pingA } from "./cycle_a";

            const app = express();
            const repo = new UserRepo();

            app.get("/search", async (req, res) => {
              const q = req.query.q as string;
              await searchUsers(q);
              await searchUsers("constant-safe-user");
              await safeSearch(q);
              await repo.find(q);
              readDoc({ path: q });
              svc.runCmd(q);
              pingA(q);
              res.send("ok");
            });
            """
        ).lstrip()
    )

    rep = json.loads(analyze(str(tmp_path), conf=40, enable_quality=False, enable_danger=True))
    app_danger = [
        (d["rule_id"], d["message"])
        for d in rep.get("danger", [])
        if str(d.get("file", "")).endswith("app.ts")
    ]
    assert any(r == "SKY-D211" and "service.ts:searchUsers" in m for r, m in app_danger)
    assert any(r == "SKY-D211" and "service.ts:UserRepo.find" in m for r, m in app_danger)
    assert any(r == "SKY-D215" and "service.ts:readDoc" in m for r, m in app_danger)
    assert any(r == "SKY-D212" and "service.ts:runCmd" in m for r, m in app_danger)
    assert sum(1 for _, m in app_danger if "searchUsers" in m) == 1
    assert not any("safeSearch" in m for _, m in app_danger)


def test_ts_trpc_procedure_taint_common_and_edge_cases(tmp_path):
    code = """
    import { initTRPC } from "@trpc/server";
    import { exec } from "node:child_process";

    const t = initTRPC.create();

    export const appRouter = t.router({
      destructured: t.procedure.query(({ input }: any) => {
        exec("ping -c 1 " + input.host);
      }),
      optsForm: t.procedure.mutation((opts: any) => {
        exec("whois " + opts.input.domain);
      }),
      safeLiteral: t.procedure.query(() => {
        exec("uptime");
      }),
    });
    """
    danger = _scan_ts(tmp_path, code, "src/trpc.ts")[7]
    d212 = [d for d in danger if d["rule_id"] == "SKY-D212"]
    assert len(d212) == 2


def test_ts_prototype_pollution_common_and_edge_cases(tmp_path):
    code = """
    export function deepMerge(target: any, source: any) {
      for (const key in source) {
        if (typeof source[key] === "object" && source[key] !== null) {
          target[key] = deepMerge(target[key] || {}, source[key]);
        } else {
          target[key] = source[key];
        }
      }
      return target;
    }

    export function nestedAssign(target: any, src: any, sub: string) {
      for (const key in src) {
        target[key][sub] = src[key];
      }
    }

    export function safeDeepClone(obj: any): any {
      if (obj === null || typeof obj !== "object") return obj;
      const copy: any = {};
      for (const attr in obj) {
        if (Object.prototype.hasOwnProperty.call(obj, attr)) {
          copy[attr] = safeDeepClone(obj[attr]);
        }
      }
      return copy;
    }

    export function guardedMerge(target: any, source: any) {
      for (const key in source) {
        if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
        if (typeof source[key] === "object" && source[key] !== null) {
          target[key] = guardedMerge(target[key] || {}, source[key]);
        } else {
          target[key] = source[key];
        }
      }
      return target;
    }

    export function nullProtoMerge(source: any) {
      const target: any = Object.create(null);
      for (const key in source) {
        target[key] = nullProtoMerge(source[key]);
      }
      return target;
    }
    """
    danger = _scan_ts(tmp_path, code, "src/merge.ts")[7]
    d510 = [d for d in danger if d["rule_id"] == "SKY-D510"]
    assert len(d510) == 2


def test_ts_private_members_private_workspace_and_examples_fp(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "mono", "private": True, "workspaces": ["packages/*"]})
    )
    (tmp_path / "packages/shared/src").mkdir(parents=True)
    (tmp_path / "packages/shared/package.json").write_text(
        json.dumps({"name": "@mono/shared", "private": True, "main": "./src/index.ts"})
    )
    (tmp_path / "packages/shared/src/index.ts").write_text(
        "export function usedShared() { return 1; }\nexport function unusedPrivatePkgExport() { return 2; }\n"
    )
    (tmp_path / "packages/publib/src").mkdir(parents=True)
    (tmp_path / "packages/publib/package.json").write_text(
        json.dumps({"name": "@mono/publib", "main": "./src/index.ts"})
    )
    (tmp_path / "packages/publib/src/index.ts").write_text(
        "export function publicApiFn() { return 3; }\n"
    )
    (tmp_path / "packages/app/src").mkdir(parents=True)
    (tmp_path / "packages/app/package.json").write_text(
        json.dumps(
            {
                "name": "@mono/app",
                "private": True,
                "main": "./src/entry.ts",
                "dependencies": {"@mono/shared": "*", "@mono/publib": "*"},
            }
        )
    )
    (tmp_path / "packages/app/src/entry.ts").write_text(
        dedent(
            """
            import { usedShared } from "@mono/shared";
            import { Service, DynamicService } from "./service";

            const s = new Service();
            const d = new DynamicService();
            console.log(usedShared(), s.run(), d.read("secret"));
            """
        ).lstrip()
    )
    (tmp_path / "packages/app/src/service.ts").write_text(
        dedent(
            """
            function Column(): PropertyDecorator { return () => {}; }

            export class Service {
              private liveField = 1;
              private destructuredField = 2;
              private writeOnlyField = 3;
              private _ignoredField = 4;
              @Column()
              private decoratedField = 5;
              protected protectedField = 6;
              private static staticSecret = 7;

              run() {
                this.writeOnlyField = 99;
                const { destructuredField } = this;
                return this.liveField + destructuredField + Service.staticSecret + this.liveHelper();
              }

              private liveHelper() { return 10; }
              private deadPrivateMethod() { return 20; }
            }

            export class DynamicService {
              private secret = "ok";
              read(k: string) {
                return (this as any)[k];
              }
            }
            """
        ).lstrip()
    )
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples/demo.mjs").write_text(
        "export function demoApp() { return 'demo'; }\n"
    )

    rep = json.loads(analyze(str(tmp_path), conf=40, enable_quality=False, enable_danger=False))
    dead_fns = {item["simple_name"] for item in rep.get("unused_functions", [])}
    dead_vars = {item["simple_name"] for item in rep.get("unused_variables", [])}
    dead_exports = {item.get("name") or item.get("simple_name") for item in rep.get("unused_exports", [])}

    assert "deadPrivateMethod" in dead_fns
    assert "liveHelper" not in dead_fns
    assert "writeOnlyField" in dead_vars
    for keep in ("liveField", "destructuredField", "_ignoredField", "decoratedField", "protectedField", "staticSecret", "secret"):
        assert keep not in dead_vars

    assert "unusedPrivatePkgExport" in dead_exports or "unusedPrivatePkgExport" in dead_fns
    assert "usedShared" not in dead_exports
    assert "publicApiFn" not in dead_exports
    assert "demoApp" not in dead_exports


def test_ts_cross_file_barrels_and_constructor_di_edge_cases(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "barrel-di", "dependencies": {"express": "^4", "@prisma/client": "^5"}})
    )
    src = tmp_path / "src"
    (src / "services").mkdir(parents=True)
    (src / "repo.ts").write_text(
        dedent(
            """
            import { PrismaClient } from "@prisma/client";
            const prisma = new PrismaClient();
            export async function rawUserSql(q: string) {
              return prisma.$queryRawUnsafe(`SELECT * FROM users WHERE name = '${q}'`);
            }
            export class Repo {
              async run(q: string) {
                return prisma.$queryRawUnsafe("SELECT * FROM users WHERE id = '" + q + "'");
              }
            }
            """
        ).lstrip()
    )
    (src / "services/named.ts").write_text('export { rawUserSql as aliasedSql, Repo } from "../repo";\n')
    (src / "services/star.ts").write_text('export * from "../repo";\n')
    (src / "services/ns.ts").write_text('export * as repoNs from "../repo";\n')
    (src / "app.ts").write_text(
        dedent(
            """
            import express from "express";
            import { aliasedSql, Repo } from "./services/named";
            import { rawUserSql as starSql } from "./services/star";
            import { repoNs } from "./services/ns";

            const app = express();
            app.get("/named", async (req, res) => { res.json(await aliasedSql(req.query.q as string)); });
            app.get("/star", async (req, res) => { res.json(await starSql(req.query.q as string)); });
            app.get("/ns", async (req, res) => { res.json(await repoNs.rawUserSql(req.query.q as string)); });

            class UserController {
              constructor(private readonly repo: Repo) {}
              async handle(req: express.Request, res: express.Response) {
                res.json(await this.repo.run(req.query.q as string));
              }
            }
            const userController = new UserController(new Repo());

            export class FieldController {
              private readonly repo: Repo = new Repo();
              async handle(req: express.Request, res: express.Response) {
                res.json(await this.repo.run(req.query.q as string));
              }
            }
            """
        ).lstrip()
    )

    rep = json.loads(analyze(str(tmp_path), conf=40, enable_quality=False, enable_danger=True))
    app_d211 = [
        d for d in rep.get("danger", [])
        if str(d.get("file", "")).endswith("app.ts") and d["rule_id"] == "SKY-D211"
    ]
    assert len(app_d211) == 5


def test_ts_object_entries_prototype_pollution_edge_cases(tmp_path):
    code = """
    export function unsafeEntriesMerge(target: any, source: any) {
      for (const [key, val] of Object.entries(source)) {
        if (typeof val === "object" && val !== null) {
          target[key] = unsafeEntriesMerge(target[key] || {}, val);
        } else {
          target[key] = val;
        }
      }
      return target;
    }

    export function guardedEntriesMerge(target: any, source: any) {
      for (const [key, val] of Object.entries(source)) {
        if (key === "__proto__" || key === "constructor") continue;
        if (typeof val === "object" && val !== null) {
          target[key] = guardedEntriesMerge(target[key] || {}, val);
        } else {
          target[key] = val;
        }
      }
      return target;
    }

    export function arrayEntriesCopy(target: any[], items: any[]) {
      for (const [idx, item] of items.entries()) {
        if (Array.isArray(item)) {
          target[idx] = arrayEntriesCopy(target[idx] || [], item);
        } else {
          target[idx] = item;
        }
      }
      return target;
    }
    """
    danger = _scan_ts(tmp_path, code, "src/entries.ts")[7]
    d510 = [d for d in danger if d["rule_id"] == "SKY-D510"]
    assert len(d510) == 1
    assert d510[0]["line"] == 4


def test_ts_client_location_scan_accepts_path_objects(tmp_path):
    path = tmp_path / "client.js"
    path.write_text(
        'const tab = new URLSearchParams(window.location.search).get("tab");\n',
        encoding="utf-8",
    )

    assert scan_typescript_file(path)[7] == scan_typescript_file(str(path))[7] == []


def test_ts_websocket_graphql_and_client_dom_redirect_edge_cases(tmp_path):
    ws_gql = """
    import { ApolloServer } from "@apollo/server";
    import { WebSocketServer } from "ws";
    import { exec } from "node:child_process";
    import { sql } from "drizzle-orm";

    const wss = new WebSocketServer({ port: 8080 });
    wss.on("connection", (ws) => {
      ws.on("message", (data) => {
        exec("echo " + data.toString());
      });
    });

    export const resolvers = {
      Query: {
        findUser: (_parent: any, args: { name: string }, ctx: any) => {
          return ctx.db.execute(sql.raw(`SELECT * FROM users WHERE name = '${args.name}'`));
        },
      },
      Mutation: {
        deleteUser(_parent: any, { id }: { id: string }, ctx: any) {
          return ctx.db.execute(sql.raw("DELETE FROM users WHERE id = '" + id + "'"));
        },
      },
    };
    export const server = new ApolloServer({ resolvers });
    """
    non_ws = """
    import { EventEmitter } from "node:events";
    import { exec } from "node:child_process";
    const emitter = new EventEmitter();
    emitter.on("message", (msg: string) => { exec(msg); });
    """
    client = """
    import { useRouter } from "next/navigation";

    export function badRedirect() {
      const next = new URLSearchParams(window.location.search).get("next") || "/";
      window.location.href = next;
    }

    export function badRouterPush() {
      const router = useRouter();
      const params = new URLSearchParams(location.search);
      router.push(params.get("to") ?? "/home");
    }

    export function safeRelativeRedirect() {
      const next = new URLSearchParams(window.location.search).get("next") || "/";
      if (next.startsWith("/dashboard/")) {
        window.location.href = next;
      }
    }

    export function safeOriginRedirect() {
      const next = new URLSearchParams(window.location.search).get("next") || "/";
      const parsed = new URL(next, window.location.origin);
      if (parsed.origin === window.location.origin) {
        window.location.href = parsed.href;
      }
    }
    """
    d_ws_gql = _scan_ts(tmp_path, ws_gql, "src/ws_gql.ts")[7]
    assert any(d["rule_id"] == "SKY-D212" for d in d_ws_gql)
    assert sum(1 for d in d_ws_gql if d["rule_id"] == "SKY-D211") == 2

    d_non_ws = _scan_ts(tmp_path, non_ws, "src/emitter.ts")[7]
    assert not any(d["rule_id"] == "SKY-D212" for d in d_non_ws)

    d_client = _scan_ts(tmp_path, client, "src/client.ts")[7]
    d230 = [d for d in d_client if d["rule_id"] == "SKY-D230"]
    assert len(d230) == 2
