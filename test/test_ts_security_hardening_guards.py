"""CI regression guards for TS/JS security hardening.

Covers vulnerable, safe, and lookalike twins for:
- Next.js Server Actions ('use server', next-safe-action, HOF wrappers, SQL dedup)
- execa / $ tagged template / cross-spawn command injection
- Imported/delegated webhook SDK verification and multi-export Next.js routes
- Dynamic process.env[expr] resolution in timing-safe comparisons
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


def test_server_action_inline_and_module_sinks_detected(tmp_path: Path) -> None:
    findings = _scan(
        tmp_path,
        "app/actions.ts",
        """
"use server";
import { exec } from "node:child_process";
import fs from "node:fs";

export async function runCmd(cmd: string) {
  exec("ls " + cmd);
}

export const readNote = async (formData: FormData) => {
  const name = String(formData.get("file"));
  return fs.readFileSync("/srv/notes/" + name, "utf8");
};

async function internalOnly(cmd: string) {
  exec("ls " + cmd);
}
""",
    )
    assert len(_rules(findings, "SKY-D212")) == 1
    assert _rules(findings, "SKY-D212")[0]["line"] == 7
    assert len(_rules(findings, "SKY-D215")) == 1
    assert _rules(findings, "SKY-D215")[0]["line"] == 12


def test_server_action_inline_directive_and_redos(tmp_path: Path) -> None:
    findings = _scan(
        tmp_path,
        "app/page.tsx",
        """
export function Page() {
  async function search(formData: FormData) {
    "use server";
    const pattern = String(formData.get("q"));
    return new RegExp(pattern).test("hello");
  }
  return search;
}
""",
    )
    assert len(_rules(findings, "SKY-D389")) == 1


def test_server_action_safe_action_seeds_parsed_input_only(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"name": "app"}', encoding="utf-8")
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "safe-action.ts").write_text(
        """
import { createSafeActionClient } from "next-safe-action";
export const actionClient = createSafeActionClient();
""",
        encoding="utf-8",
    )
    findings = _scan(
        tmp_path,
        "app/safe-actions.ts",
        """
"use server";
import { exec } from "node:child_process";
import { actionClient } from "../lib/safe-action";

export const vuln = actionClient.action(async ({ parsedInput, ctx }) => {
  exec("echo " + parsedInput.name);
  exec("echo " + ctx.serverRole);
});
""",
    )
    d212 = _rules(findings, "SKY-D212")
    assert len(d212) == 1
    assert d212[0]["line"] == 7


def test_server_action_hof_wrapper_seeds_forwarded_client_args_only(
    tmp_path: Path,
) -> None:
    (tmp_path / "package.json").write_text('{"name": "app"}', encoding="utf-8")
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "middleware.ts").write_text(
        """
export function validatedActionWithUser(schema: any, action: any) {
  return async (prevState: any, formData: FormData) => {
    const user = await getUser();
    const result = schema.safeParse(Object.fromEntries(formData));
    return action(result.data, formData, user);
  };
}
""",
        encoding="utf-8",
    )
    findings = _scan(
        tmp_path,
        "app/hof-actions.ts",
        """
"use server";
import { exec } from "node:child_process";
import { validatedActionWithUser } from "../lib/middleware";

export const update = validatedActionWithUser(schema, async (data, formData, user) => {
  exec("echo " + data.slug);
  exec("echo " + user.id);
});
""",
    )
    d212 = _rules(findings, "SKY-D212")
    assert len(d212) == 1
    assert d212[0]["line"] == 7


def test_server_action_sqli_deduplicates_d281_and_d211(tmp_path: Path) -> None:
    findings = _scan(
        tmp_path,
        "app/sql-action.ts",
        """
"use server";
export async function findUser(id: string) {
  return db.query(`SELECT * FROM users WHERE id = '${id}'`);
}
""",
    )
    sql_findings = [
        f for f in findings if f.get("rule_id") in {"SKY-D211", "SKY-D281"}
    ]
    assert len(sql_findings) == 1
    assert sql_findings[0]["rule_id"] == "SKY-D281"


def test_execa_and_cross_spawn_vulnerable_vs_safe_twins(tmp_path: Path) -> None:
    findings = _scan(
        tmp_path,
        "src/routes/run.ts",
        """
import express from "express";
import { execa, execaCommand, $ } from "execa";
import crossSpawn from "cross-spawn";

const app = express();

app.post("/run", async (req, res) => {
  const input = String(req.body.arg);
  await execa("git", ["status", input]);
  await $({ stdio: "ignore" })`open ${input}`;
  await crossSpawn("git", ["log", input]);

  await execa("sh", ["-c", input]);
  await execa("ls", [input], { shell: true });
  await execa(input, ["--version"]);
  await execaCommand("ls " + input);
  await $({ shell: true })`echo ${input}`;
  await $`cmd /c start "" ${input}`;
  await $`${input} --help`;
  await crossSpawn("cmd", ["/c", input]);
  await crossSpawn(input, ["--version"]);
  res.send("ok");
});
""",
    )
    lines = sorted(f["line"] for f in _rules(findings, "SKY-D212"))
    assert lines == [14, 15, 16, 17, 18, 19, 20, 21, 22]


def test_webhook_imported_stripe_singleton_verified_vs_lookalike(
    tmp_path: Path,
) -> None:
    (tmp_path / "package.json").write_text('{"name": "app"}', encoding="utf-8")
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "stripe.ts").write_text(
        """
import Stripe from "stripe";
export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
""",
        encoding="utf-8",
    )
    (tmp_path / "lib" / "fake-stripe.ts").write_text(
        """
export const stripe = {
  webhooks: {
    constructEvent(payload: string, _sig: string, _secret: string) {
      return JSON.parse(payload);
    },
  },
};
""",
        encoding="utf-8",
    )

    real_findings = _scan(
        tmp_path,
        "app/api/stripe/webhook/route.ts",
        """
import { stripe } from "../../../../lib/stripe";

export async function POST(request: Request) {
  const payload = await request.text();
  const signature = request.headers.get("stripe-signature") as string;
  const event = stripe.webhooks.constructEvent(
    payload,
    signature,
    process.env.STRIPE_WEBHOOK_SECRET!,
  );
  await handleEvent(event);
  return new Response("ok");
}
""",
    )
    assert _rules(real_findings, "SKY-D282") == []
    assert _rules(real_findings, "SKY-D280") == []

    fake_findings = _scan(
        tmp_path,
        "app/api/webhooks/fake-stripe/route.ts",
        """
import { stripe } from "../../../../lib/fake-stripe";

export async function POST(request: Request) {
  const payload = await request.text();
  const signature = request.headers.get("stripe-signature") as string;
  const event = stripe.webhooks.constructEvent(
    payload,
    signature,
    process.env.STRIPE_WEBHOOK_SECRET!,
  );
  await handleEvent(event);
  return new Response("ok");
}
""",
    )
    assert len(_rules(fake_findings, "SKY-D282")) == 1


def test_webhook_delegated_factory_verified_vs_unverified(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"name": "app"}', encoding="utf-8")
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "stripe.ts").write_text(
        """
export async function getStripe() {
  const { default: StripeSdk } = await import("stripe");
  return new StripeSdk(process.env.STRIPE_SECRET_KEY!);
}
""",
        encoding="utf-8",
    )
    (tmp_path / "lib" / "body.ts").write_text(
        """
export async function readBoundedBody(request: Request) {
  const reader = request.clone().body!.getReader();
  const { value } = await reader.read();
  return { body: new TextDecoder().decode(value) };
}
""",
        encoding="utf-8",
    )
    (tmp_path / "lib" / "trace.ts").write_text(
        """
import { tracing } from "cloudflare:workers";
export function withSpan(opts: { name: string; run: (span: any) => Promise<Response> }) {
  return tracing.enterSpan(opts.name, (span: any) => opts.run(span));
}
""",
        encoding="utf-8",
    )

    verified = _scan(
        tmp_path,
        "app/api/stripe-delegated/webhook/route.ts",
        """
import Stripe from "stripe";
import { getStripe } from "../../../../lib/stripe";
import { readBoundedBody } from "../../../../lib/body";
import { withSpan } from "../../../../lib/trace";

export async function POST(request: Request) {
  return withSpan({
    name: "webhook",
    run: (span) => handleWebhook({ request, span }),
  });
}

async function handleWebhook({ request, span }: { request: Request; span: any }) {
  const secret = process.env.STRIPE_WEBHOOK_SECRET;
  const signature = request.headers.get("stripe-signature");
  if (!secret || !signature) {
    span.setAttribute("outcome", "bad_request");
    return new Response("Bad request", { status: 400 });
  }
  const bodyRead = await readBoundedBody(request);
  const { body } = bodyRead;
  let event: Stripe.Event;
  try {
    event = await (await getStripe()).webhooks.constructEventAsync(
      body,
      signature,
      secret,
      undefined,
      Stripe.createSubtleCryptoProvider(),
    );
  } catch {
    return new Response("Invalid", { status: 400 });
  }
  await processStripeEvent(event);
  return new Response("ok");
}
""",
    )
    assert _rules(verified, "SKY-D280") == []
    assert _rules(verified, "SKY-D282") == []

    unverified = _scan(
        tmp_path,
        "app/api/stripe-delegated-bad/webhook/route.ts",
        """
import { readBoundedBody } from "../../../../lib/body";

export async function POST(request: Request) {
  return handleWebhook({ request });
}

async function handleWebhook({ request }: { request: Request }) {
  const { body } = await readBoundedBody(request);
  await processStripeEvent(body);
  return new Response("ok");
}
""",
    )
    assert len(_rules(unverified, "SKY-D282")) == 1


def test_nextjs_multi_export_dedup_and_local_headers_mutation(tmp_path: Path) -> None:
    findings = _scan(
        tmp_path,
        "app/api/mcp/route.ts",
        """
async function handle(request: Request) {
  await db.records.insert({ data: await request.json() });
  return new Response("ok");
}
export { handle as DELETE, handle as GET, handle as POST };
""",
    )
    d280 = _rules(findings, "SKY-D280")
    assert len(d280) == 1
    assert d280[0]["metadata"]["security_evidence"]["source"] == "Next.js DELETE,POST route entry"

    headers_before_auth = _scan(
        tmp_path,
        "app/api/headers/route.ts",
        """
import { getServerSession } from "next-auth";

export async function POST(request: Request) {
  const headers = new Headers();
  headers.set("x-custom", "1");
  const session = await getServerSession();
  if (!session) return new Response("Unauthorized", { status: 401 });
  await db.records.insert({ data: await request.json() });
  return new Response("ok", { headers });
}
""",
    )
    assert _rules(headers_before_auth, "SKY-D280") == []

    global_map_before_auth = _scan(
        tmp_path,
        "app/api/global-cache/route.ts",
        """
import { getServerSession } from "next-auth";

const cache = new Map<string, string>();

export async function POST(request: Request) {
  cache.set("k", "v");
  const session = await getServerSession();
  if (!session) return new Response("Unauthorized", { status: 401 });
  return new Response("ok");
}
""",
    )
    assert len(_rules(global_map_before_auth, "SKY-D280")) == 1


def test_timing_compare_dynamic_env_lookup_safe_vs_secret_twins(tmp_path: Path) -> None:
    findings = _scan(
        tmp_path,
        "src/plans.ts",
        """
const PRICE_ENV_BY_PLAN = {
  pro: "STRIPE_PRICE_PRO",
  team: "STRIPE_PRICE_TEAM",
} as const;

function addonPriceEnvVar(tier: string) {
  return `STRIPE_PRICE_ADDON_${tier.toUpperCase()}`;
}

export function matchPlan(plan: keyof typeof PRICE_ENV_BY_PLAN, priceId: string, tier: string, suppliedSecret: string) {
  const envKey = PRICE_ENV_BY_PLAN[plan];
  const isPlan = process.env[envKey as keyof typeof process.env] === priceId;
  const addonKey = addonPriceEnvVar(tier);
  const isAddon = process.env[addonKey] === priceId;

  const secretKey = "WEBHOOK_API_SECRET";
  const badSecret = process.env[secretKey] === suppliedSecret;
  return isPlan || isAddon || badSecret;
}
""",
    )
    d253 = _rules(findings, "SKY-D253")
    assert [f["line"] for f in d253] == [18]
