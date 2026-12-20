import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { foundLines } from "@/lib/engine/impact";
import { checksCaller, GAP_RULE, gapDrafts, type GapInput, middlewareChecksCaller, middlewareGaps } from "@/lib/engine/middleware-gap";
import { READS_THE_SOURCE, RETESTED_ALONE } from "@/lib/engine/retest";
import type { SourceRoute } from "@/lib/engine/routes";
import { type Reported, sameWeakness } from "@/lib/engine/same-weakness";
import { SENDS_NOTHING } from "@/lib/scan/budget";
import { planFor } from "@/lib/scan/plan";
import { readSource } from "@/lib/scan/source-routes";
import { gapInputOf } from "@/lib/scan/tools/routes";
import { PLANTED_GAPS, writePackRepo } from "../fixtures/pack-repo.mjs";

const route = (template: string, methods: string[] = ["GET"], kind: "page" | "handler" = "handler"): SourceRoute => ({ template, methods, file: `app${template}/${kind === "page" ? "page.tsx" : "route.ts"}`, kind });
const CHECKING = 'import { getToken } from "next-auth/jwt";\nexport async function middleware(request) { const token = await getToken({ req: request }); }';
const WRITES = "export async function DELETE(request) {\n  await db.orders.delete({});\n}\n";

function input(routes: SourceRoute[], covers: SourceRoute[], over: Partial<GapInput> & { texts?: Map<string, string> } = {}): GapInput {
  return { routes, middleware: { file: "middleware.ts", text: CHECKING, runsAt: ["/dashboard and below"], covers }, texts: new Map(routes.map((one) => [one.file, WRITES])), around: new Map(), ...over };
}

describe("a route that the middleware does not cover", () => {
  const admin = route("/api/admin/users");
  const orders = route("/api/orders", ["GET", "DELETE"]);

  it("is reported when it changes something and nothing in its file checks the caller", () => {
    const got = middlewareGaps(input([admin, orders], [admin]));
    expect(got).toMatchObject({ state: "compared", covered: 1, left: 1, unread: [] });
    expect(got.gaps).toEqual([{ route: orders, why: "changes", methods: ["DELETE"] }]);
  });

  it("is not reported when its file checks the caller, or proves a message of another system", () => {
    for (const text of ["const session = await getSession();", "if (!(await auth())) return;", "await requireUser();", "stripe.webhooks.constructEvent(body, signature, secret);"]) {
      expect(middlewareGaps(input([admin, orders], [admin], { texts: new Map([[orders.file, `${text}\n${WRITES}`]]) })).gaps, text).toEqual([]);
    }
    // A check that is only named in a comment or in a text is none.
    expect(middlewareGaps(input([admin, orders], [admin], { texts: new Map([[orders.file, `// await getSession();\nconst hint = "call auth() first";\n${WRITES}`]]) })).gaps).toHaveLength(1);
  });

  it("is not reported when it only reads and lies beside nothing that is covered", () => {
    expect(middlewareGaps(input([admin, route("/api/preview")], [admin])).gaps).toEqual([]);
    expect(middlewareGaps(input([route("/dashboard", ["GET"], "page"), route("/pricing", ["GET"], "page")], [route("/dashboard", ["GET"], "page")])).gaps).toEqual([]);
  });

  it("is reported, less surely, when it lies beside routes that are covered", () => {
    const [home, settings, billing] = [route("/dashboard", ["GET"], "page"), route("/dashboard/settings", ["GET"], "page"), route("/dashboard/billing", ["GET"], "page")];
    const got = middlewareGaps(input([home, settings, billing], [home, settings]));
    expect(got.gaps).toEqual([{ route: billing, why: "beside", methods: [], beside: "/dashboard" }]);
    expect(gapDrafts(input([home, settings, billing], [home, settings]), got.gaps)[0]?.confidence).toBe("low");
    // Under /api every handler lies: only the second folder says what stands beside what.
    expect(middlewareGaps(input([admin, route("/api/admin/export"), route("/api/public/prices")], [admin])).gaps.map((gap) => gap.route.template)).toEqual(["/api/admin/export"]);
  });

  it("is not reported when a layout around the page asks who the caller is", () => {
    const [home, help] = [route("/dashboard", ["GET"], "page"), route("/dashboard/help", ["GET"], "page")];
    const around = new Map([[help.file, ["app/dashboard/help/layout.tsx"]]]);
    const texts = new Map([[help.file, "export default function Help() {}"], ["app/dashboard/help/layout.tsx", "export default async function L() { if (!(await auth())) redirect('/login'); }"]]);
    expect(middlewareGaps(input([home, help], [home], { around, texts })).gaps).toEqual([]);
    expect(middlewareGaps(input([home, help], [home], { texts: new Map([[help.file, "export default function Help() {}"]]) })).gaps).toHaveLength(1);
  });

  it("is not reported when it must be open: signing in, a message of another system, a health check", () => {
    const open = ["/login", "/api/auth/{nextauth}", "/api/webhooks/pay", "/api/stripe/webhook", "/signup", "/api/health", "/auth/callback"].map((template) => route(template, ["GET", "POST"]));
    expect(middlewareGaps(input([admin, ...open], [admin])).gaps).toEqual([]);
  });

  it("says nothing of a route whose file was not read, and counts it", () => {
    expect(middlewareGaps(input([admin, orders], [admin], { texts: new Map() }))).toMatchObject({ gaps: [], unread: ["/api/orders"] });
  });

  it("compares nothing without a middleware, or with one that does not ask who the caller is", () => {
    expect(middlewareGaps({ ...input([orders], []), middleware: null })).toMatchObject({ state: "none", gaps: [] });
    const plain = { file: "middleware.ts", text: "export function middleware(request) { return NextResponse.next({ headers: { 'x-frame-options': 'DENY' } }); }", runsAt: ["every address"], covers: [admin] };
    expect(middlewareGaps({ ...input([admin, orders], [admin]), middleware: plain })).toMatchObject({ state: "no-check", gaps: [], covered: 1, left: 1 });
  });
});

describe("what counts as asking who the caller is", () => {
  it("a call of a known name, and a middleware that is handed on from a library or sends to the sign-in page", () => {
    expect(checksCaller("const { userId } = await auth();")).toBe(true);
    expect(checksCaller('export { auth as middleware } from "@/auth";')).toBe(true);
    expect(checksCaller("export default clerkMiddleware();")).toBe(true);
    expect(checksCaller("const author = authorName(post);")).toBe(false);
    expect(checksCaller("return NextResponse.next();")).toBe(false);
    expect(middlewareChecksCaller('if (!request.cookies.get("sid")) return NextResponse.redirect(new URL("/login", request.url));')).toBe(true);
    expect(middlewareChecksCaller('return NextResponse.redirect(new URL("/en", request.url));')).toBe(false);
  });
});

describe("on the planted Next.js source, read the way a scan reads it", () => {
  let root = "";
  let input: GapInput;
  beforeAll(async () => {
    root = writePackRepo(mkdtempSync(path.join(tmpdir(), "qaphela-gap-")), "nextjs");
    input = await gapInputOf(root, await readSource(root));
  });
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it("the middleware is found with its matcher, and the routes it runs for", () => {
    expect(input.middleware).toMatchObject({ file: "middleware.ts", runsAt: ["/dashboard", "/dashboard/settings and below", "/api/admin and below"] });
    expect(input.middleware?.covers.map((one) => one.template).sort()).toEqual(["/api/admin/users", "/dashboard", "/dashboard/settings"]);
  });

  it("exactly the planted routes are reported, each with its file, its line and how sure the rule is", () => {
    const result = middlewareGaps(input);
    expect(result).toMatchObject({ state: "compared", covered: 3, unread: [] });
    const drafts = gapDrafts(input, result.gaps);
    expect(drafts.map((one) => ({ file: one.location.value, line: one.location.kind === "file" ? one.location.line : 0, confidence: one.confidence }))).toEqual(PLANTED_GAPS.map(({ file, line, confidence }) => ({ file, line, confidence })));
    expect(result.gaps.map((gap) => [gap.route.template, gap.why])).toEqual(PLANTED_GAPS.map((one) => [one.route, one.why]));
    const orders = drafts[0];
    expect(orders).toMatchObject({ tool: "routes", ruleId: GAP_RULE, category: "access_control", cwe: "CWE-862", severity: "medium", title: "The middleware checks the caller and does not run for /api/orders: app/api/orders/route.ts" });
    expect(orders?.description).toContain("middleware.ts checks who the caller is, and runs at: /dashboard, /dashboard/settings and below, /api/admin and below. The route /api/orders, in app/api/orders/route.ts, is not among those addresses. It answers DELETE, which changes something.");
    expect(orders?.evidence).toMatchObject({ kind: "code", path: "app/api/orders/route.ts", startLine: 7 });
    expect(JSON.stringify(orders?.evidence)).toContain("export async function DELETE");
    for (const draft of drafts) expect(draft.verification).toBeUndefined();
  });

  it("the finding stays the same one when the code of the route is edited", () => {
    const result = middlewareGaps(input);
    const edited = { ...input, texts: new Map([...input.texts, ["app/api/orders/route.ts", `// a comment\n${input.texts.get("app/api/orders/route.ts")}`]]) };
    expect(gapDrafts(edited, middlewareGaps(edited).gaps)[0]?.fingerprint).toBe(gapDrafts(input, result.gaps)[0]?.fingerprint);
  });
});

describe("beside the rule that reads one file", () => {
  const at = (id: string, tool: string, ruleId: string, file: string, lastSeenAt = 1): Reported => ({ id, location: { kind: "file", value: file, line: 7 }, rules: [{ tool, ruleId }], createdAt: 1, lastSeenAt });

  it("the finding of the one-file rule for the same handler stands behind this one, and nothing else is joined", () => {
    const gap = at("g", "routes", GAP_RULE, "app/api/orders/route.ts");
    const one = at("o", "opengrep", "opengrep:next-handler-without-check", "app/api/orders/route.ts");
    expect(sameWeakness([one, gap])).toEqual([{ findingId: "o", leaderId: "g", weakness: "next-handler-open", label: "a route handler that changes something without a check of the caller" }]);
    expect(sameWeakness([gap, at("o", "opengrep", "opengrep:next-handler-without-check", "app/api/other/route.ts")])).toEqual([]);
    expect(sameWeakness([gap, at("o", "opengrep", "opengrep:js-sql-from-request", "app/api/orders/route.ts")])).toEqual([]);
    // A file is never joined to an address, whatever the rules are called.
    expect(sameWeakness([gap, { ...one, location: { kind: "url", value: "http://shop.test/app/api/orders/route.ts", method: "GET" } }])).toEqual([]);
  });
});

describe("where the step stands", () => {
  it("it runs after the source rules on Standard and Deep, sends nothing, and is retested without a crawl", () => {
    expect(planFor("recon").map((step) => step.tool)).not.toContain("routes");
    for (const profile of ["standard", "deep"] as const) {
      const tools = planFor(profile).map((step) => step.tool);
      expect(tools.indexOf("routes")).toBe(tools.indexOf("opengrep") + 1);
    }
    expect(SENDS_NOTHING.has("routes")).toBe(true);
    expect(READS_THE_SOURCE).toContain("routes");
    expect(RETESTED_ALONE).toContain("routes");
    expect(foundLines([{ tool: "routes", ruleId: GAP_RULE, identity: null }], { verification: "unverified" }).join(" ")).toContain("compared the routes of the project's source with the matcher of its middleware");
  });
});
