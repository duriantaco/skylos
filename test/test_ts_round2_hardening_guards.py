"""CI regression guards for TS/JS round-2 security hardening.

Covers vulnerable, safe, and lookalike twins for:
- Next.js App Router page/layout/generateMetadata/generateViewport params & searchParams taint
- Hono c.req.* properties, c.req.raw Web Fetch forwarding, and globalThis/window/typeof fetch SSRF sinks
- Factory-returned object method dispatch (local and imported factories)
- Timing-unsafe comparisons across array callbacks, for..of loops, typed config roots, and camelCase/plural credential keys
"""

from __future__ import annotations

from pathlib import Path

from skylos.visitors.languages.typescript import scan_typescript_file


def _scan(root: Path, rel: str, code: str) -> list[dict]:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(  # skylos: ignore[SKY-D324] pytest-owned temporary fixture path
        code, encoding="utf-8"
    )
    *_, danger, _, _, _, _, _ = scan_typescript_file(str(path))
    return danger


def _rules(findings: list[dict], rule_id: str) -> list[dict]:
    return [f for f in findings if f.get("rule_id") == rule_id]


def test_nextjs_app_page_destructured_await_params_cross_file_path_traversal(
    tmp_path: Path,
) -> None:
    (tmp_path / "package.json").write_text('{"name": "app"}', encoding="utf-8")
    (tmp_path / "tsconfig.json").write_text(
        '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["./src/*"]}}}',
        encoding="utf-8",
    )
    (tmp_path / "src" / "lib").mkdir(parents=True)
    (tmp_path / "src" / "lib" / "docs.ts").write_text(
        """
import fs from "node:fs";
import path from "node:path";

export async function getDocsPage(slug: string) {
  const docsDir = path.join(process.cwd(), "src/app/docs");
  return fs.readFileSync(path.join(docsDir, `${slug}.mdx`), "utf8");
}

export async function getSafeDocsPage(slug: string) {
  const docsDir = path.join(process.cwd(), "src/app/docs");
  return fs.readFileSync(path.join(docsDir, `${path.basename(slug)}.mdx`), "utf8");
}
""",
        encoding="utf-8",
    )
    vuln = _scan(
        tmp_path,
        "src/app/docs/[[...slug]]/page.tsx",
        """
import { getDocsPage } from "@/lib/docs";

interface PageProps {
  params: Promise<{ slug?: string[] }>;
}

export default async function DocsPage({ params }: PageProps) {
  const { slug } = await params;
  if (!slug || slug.length === 0) return null;
  const page = await getDocsPage(slug.join("/"));
  return <div>{page}</div>;
}
""",
    )
    d215 = _rules(vuln, "SKY-D215")
    assert len(d215) == 1
    assert d215[0]["line"] == 11

    safe = _scan(
        tmp_path,
        "src/app/safe-docs/[[...slug]]/page.tsx",
        """
import { getSafeDocsPage } from "@/lib/docs";

interface PageProps {
  params: Promise<{ slug?: string[] }>;
}

export default async function SafeDocsPage({ params }: PageProps) {
  const { slug } = await params;
  if (!slug || slug.length === 0) return null;
  const page = await getSafeDocsPage(slug.join("/"));
  return <div>{page}</div>;
}
""",
    )
    assert _rules(safe, "SKY-D215") == []


def test_nextjs_app_page_props_metadata_layout_and_safe_lookalikes(
    tmp_path: Path,
) -> None:
    vuln_props = _scan(
        tmp_path,
        "app/blog/[id]/page.tsx",
        """
import fs from "node:fs";
import { exec } from "node:child_process";

interface PageProps {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ q?: string }>;
  title: string;
}

export async function generateMetadata(props: PageProps) {
  const { id } = await props.params;
  return { title: fs.readFileSync("/srv/posts/" + id, "utf8") };
}

export async function generateViewport({ searchParams }: PageProps) {
  const { q } = await searchParams;
  exec("theme " + q);
  return {};
}

async function BlogPage(props: PageProps) {
  const { params } = props;
  const { id } = await params;
  const safeTitle = fs.readFileSync("/srv/static/" + props.title, "utf8");
  const vulnBody = fs.readFileSync("/srv/posts/" + id, "utf8");
  return <div>{safeTitle}{vulnBody}</div>;
}

export default BlogPage;
""",
    )
    assert sorted(f["line"] for f in _rules(vuln_props, "SKY-D215")) == [13, 26]
    assert [f["line"] for f in _rules(vuln_props, "SKY-D212")] == [18]

    safe_layout = _scan(
        tmp_path,
        "app/layout.tsx",
        """
import fs from "node:fs";

function internalHelper({ params }: { params: { id: string } }) {
  return fs.readFileSync("/srv/" + params.id, "utf8");
}

export default function RootLayout({ children }: { children: any }) {
  return <html><body>{children}</body></html>;
}
""",
    )
    assert _rules(safe_layout, "SKY-D215") == []

    non_app_component = _scan(
        tmp_path,
        "src/components/Card.tsx",
        """
import fs from "node:fs";

export default function Card({ params }: { params: { id: string } }) {
  return fs.readFileSync("/srv/" + params.id, "utf8");
}
""",
    )
    assert _rules(non_app_component, "SKY-D215") == []


def test_hono_req_properties_raw_forwarding_and_fetch_ssrf_twins(
    tmp_path: Path,
) -> None:
    (tmp_path / "package.json").write_text('{"name": "app"}', encoding="utf-8")
    (tmp_path / "src" / "lib").mkdir(parents=True)
    (tmp_path / "src" / "lib" / "types.ts").write_text(
        """
export interface TransportDeps {
  http: typeof fetch;
  logger: (msg: string) => void;
}
""",
        encoding="utf-8",
    )
    (tmp_path / "src" / "lib" / "proxy.ts").write_text(
        """
import type { TransportDeps } from "./types";

export async function forwardRaw(
  apiBase: string,
  client: typeof fetch,
  request: Request,
  pathname: string,
) {
  const u = new URL(request.url);
  const target = apiBase + pathname + u.search;
  return client(target);
}

export async function readSignalOnly(client: typeof fetch, request: Request) {
  return client("https://api.example.com/ping", { signal: request.signal });
}

export async function fixedUpstream(client: typeof fetch, id: string) {
  return client("https://api.example.com/v1/items/" + encodeURIComponent(id));
}

export async function untypedLookalike(fetchFn: (url: string) => void, target: string) {
  return fetchFn(target);
}

export async function viaInterface(deps: TransportDeps, target: string) {
  deps.logger(target);
  return deps.http(target);
}
""",
        encoding="utf-8",
    )

    findings = _scan(
        tmp_path,
        "src/server/app.ts",
        """
import { Hono } from "hono";
import {
  forwardRaw,
  readSignalOnly,
  fixedUpstream,
  untypedLookalike,
  viaInterface,
} from "../lib/proxy";

export function createApp(apiBase: string, deps: { http: typeof fetch; logger: (m: string) => void }) {
  const app = new Hono();
  const fetchFn: typeof fetch = (input, init) => globalThis.fetch(input, init);

  app.all("/v1/*", async (c) => {
    return forwardRaw(apiBase, fetchFn, c.req.raw, c.req.path);
  });

  app.get("/direct", async (c) => {
    await globalThis.fetch(c.req.url);
    await window.fetch(c.req.routePath);
    await viaInterface(deps, c.req.url);
    await readSignalOnly(fetchFn, c.req.raw);
    await fixedUpstream(fetchFn, c.req.path);
    await untypedLookalike(() => undefined, c.req.url);
    return c.text("ok");
  });

  app.get("/shadowed", async (c) => {
    const globalThis = { fetch: (_u: string) => Promise.resolve(null) };
    await globalThis.fetch(c.req.url);
    return c.text("ok");
  });

  return app;
}
""",
    )
    d216_lines = sorted(f["line"] for f in _rules(findings, "SKY-D216"))
    assert d216_lines == [16, 20, 21, 22]


def test_factory_returned_object_method_dispatch_local_and_imported(
    tmp_path: Path,
) -> None:
    (tmp_path / "package.json").write_text('{"name": "app"}', encoding="utf-8")
    (tmp_path / "src" / "svc").mkdir(parents=True)
    (tmp_path / "src" / "svc" / "runner.ts").write_text(
        """
import { exec } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export function createRemoteRunner() {
  function runShorthand(cmd: string) {
    exec("run " + cmd);
  }
  const readPair = (p: string) => fs.readFileSync("/srv/" + p, "utf8");
  return {
    runShorthand,
    readPair,
    direct(cmd: string) {
      exec("direct " + cmd);
    },
    safeRead(p: string) {
      return fs.readFileSync(path.join("/srv", path.basename(p)), "utf8");
    },
  };
}

export function createSpreadRunner(extra: Record<string, any>) {
  return {
    run(cmd: string) {
      exec("spread " + cmd);
    },
    ...extra,
  };
}

export const sharedRunner = createRemoteRunner();
""",
        encoding="utf-8",
    )

    findings = _scan(
        tmp_path,
        "src/routes/jobs.ts",
        """
import express from "express";
import { exec } from "node:child_process";
import { createRemoteRunner, createSpreadRunner, sharedRunner } from "../svc/runner";

function createLocalRunner() {
  return {
    execute(cmd: string) {
      exec("local " + cmd);
    },
    noop(_cmd: string) {
      return "ok";
    },
  };
}

const app = express();
const localSvc = createLocalRunner();
const remoteSvc = createRemoteRunner();

app.post("/jobs", (req, res) => {
  const input = String(req.body.cmd);
  localSvc.execute(input);
  createLocalRunner().execute(input);
  localSvc.noop(input);

  remoteSvc.runShorthand(input);
  createRemoteRunner().readPair(input);
  sharedRunner.direct(input);
  remoteSvc.safeRead(input);

  let reassigned = createRemoteRunner();
  reassigned = { runShorthand: () => undefined } as any;
  reassigned.runShorthand(input);

  createSpreadRunner({}).run(input);
  res.end();
});
""",
    )
    d212_lines = sorted(f["line"] for f in _rules(findings, "SKY-D212"))
    d215_lines = sorted(f["line"] for f in _rules(findings, "SKY-D215"))
    # Local execute reports on its sink line (9); remote helpers report on call lines (27, 29)
    assert d212_lines == [9, 27, 29]
    assert d215_lines == [28]


def test_timing_compare_collection_callbacks_for_of_typed_config_and_lookalikes(
    tmp_path: Path,
) -> None:
    findings = _scan(
        tmp_path,
        "src/auth.ts",
        """
interface ChatProxyConfig {
  authKey: string;
  authKeys: string[];
  signingKey: string;
  signingKeys: string[];
  apiKeys: string[];
  secretKeys: string[];
  accessKeys: string[];
  webhookSecrets: string[];
  clientSecrets: string[];
  sharedSecrets: string[];
  priceId: string;
  envKey: string;
  sortKey: string;
  primaryKey: string;
  foreignKey: string;
  cacheKey: string;
  publicKey: string;
  key: string;
  type: string;
}

export function checkAuth(cfg: ChatProxyConfig, requestKey: string, idx: number) {
  const a = cfg.authKeys.some((k) => k.toLowerCase() === requestKey.toLowerCase());
  const b = cfg.signingKeys.every((k) => k === requestKey);
  const c = cfg.apiKeys.find((k) => k === requestKey);
  const d = cfg.secretKeys.filter((k) => k === requestKey);
  const e = cfg.accessKeys.findIndex((k) => k === requestKey);
  const f = cfg.authKey === requestKey;
  const g = cfg.signingKey === requestKey;
  const h = cfg.webhookSecrets.some((s) => s === requestKey);
  const i = cfg.clientSecrets.some((s) => s === requestKey);
  const j = cfg.sharedSecrets.some((s) => s === requestKey);

  let found = false;
  for (const k of cfg.authKeys) {
    if (k === requestKey) found = true;
  }

  // Safe lookalikes and literals must stay quiet:
  const s1 = cfg.priceId === requestKey;
  const s2 = cfg.envKey === requestKey;
  const s3 = cfg.sortKey === requestKey;
  const s4 = cfg.primaryKey === requestKey;
  const s5 = cfg.foreignKey === requestKey;
  const s6 = cfg.cacheKey === requestKey;
  const s7 = cfg.publicKey === requestKey;
  const s8 = cfg.key === requestKey;
  const s9 = cfg.type === "azure";
  const s10 = cfg.authKeys.some((k) => k === "static-literal");
  const s11 = cfg.authKeys.some((_k, index) => index === idx);
  let s12 = false;
  for (const k in cfg.authKeys) {
    if (k === requestKey) s12 = true;
  }

  return a || b || c || d || e || f || g || h || i || j || found || s1 || s2 || s3 || s4 || s5 || s6 || s7 || s8 || s9 || s10 || s11 || s12;
}

type WorkerEnv = Record<string, string | undefined>;
let cached: { env: WorkerEnv } | undefined;
export function appFor(env: WorkerEnv) {
  if (cached && cached.env === env) return cached;
  cached = { env };
  return cached;
}
""",
    )
    d253_lines = sorted(f["line"] for f in _rules(findings, "SKY-D253"))
    assert d253_lines == [25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 38]
