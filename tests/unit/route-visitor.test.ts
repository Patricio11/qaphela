import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { correlate } from "@/lib/engine/correlate";
import { HANDED_THE_CRAWL } from "@/lib/engine/diff";
import { foundLines } from "@/lib/engine/impact";
import type { GuardedRoute } from "@/lib/engine/laravel-gap";
import type { GapInput } from "@/lib/engine/middleware-gap";
import { READS_THE_SOURCE, RETESTED_ALONE } from "@/lib/engine/retest";
import type { SourceRoute } from "@/lib/engine/routes";
import { YII_GAP_RULE, type YiiGuarded, yiiGapDrafts, yiiGaps } from "@/lib/engine/yii-gap";
import { checkVisitor, fits, laravelCandidates, MOST_ASKED, nextCandidates, nowhereBeside, rowLine, VISITOR_RULE, type VisitorAnswer, type VisitorCandidate, yiiCandidates } from "@/lib/runners/route-visitor";
import { SENDS_NOTHING } from "@/lib/scan/budget";
import { planFor } from "@/lib/scan/plan";
import { readSource, type SourceReading } from "@/lib/scan/source-routes";
import { writeYiiGapRepo } from "../fixtures/yii-gap-repo.mjs";

/**
 * What the source rules report, asked of the running target as a visitor (lib/runners/route-visitor.ts).
 * The check is pure: it is handed the reported routes and a function that answers for the target. The
 * first part is which routes are asked for at all, the second what an answer means, and the last reads
 * the planted Yii folder the way a scan does.
 */

const ORIGIN = "http://shop.test";
const handler = (code = "{ return Order::findOne($id); }"): YiiGuarded["handler"] => ({ name: "app\\controllers\\OrderController::actionView", file: "controllers/OrderController.php", line: 9, snippet: "    public function actionView($id)", code, beyond: "", said: code });
const action = (route: string, over: Partial<YiiGuarded> = {}): YiiGuarded => ({ route, template: `/index.php?r=${route}`, methods: ["GET", "POST"], file: `controllers/${route.split("/").at(-2)}.php`, group: "", filters: [], left: [], guests: false, needs: [], builtin: null, ...over, handler: over.handler === null ? null : { ...(over.handler ?? (handler() as NonNullable<YiiGuarded["handler"]>)), name: `app\\controllers\\Controller::${route}` } });
const API = "app\\modules\\api\\Module";

describe("which routes of a source finding are asked for", () => {
  const list = action("order/index", { filters: ["AccessControl"] });
  const account = action("api/account/view", { group: API, filters: ["HttpBearerAuth"], handler: handler("{ return ['ok' => true]; }") });
  const version = action("api/lookup/version", { group: API, handler: handler("{ return '1'; }") });
  const view = action("order/view", { needs: ["id"], template: "/index.php?r=order/view&id={id}" });

  it("an action of Yii that only reads is asked for, with the guarded pages of the app as its controls, the nearest first", () => {
    const got = yiiCandidates([list, account, version, view]);
    expect(got).toEqual([
      { framework: "Yii 2", rule: YII_GAP_RULE, name: "api/lookup/version", template: "/index.php?r=api/lookup/version", file: "controllers/OrderController.php", line: 9, controls: ["/index.php?r=api/account/view", "/index.php?r=order/index"] },
      { framework: "Yii 2", rule: YII_GAP_RULE, name: "order/view", template: "/index.php?r=order/view&id={id}", file: "controllers/OrderController.php", line: 9, controls: ["/index.php?r=order/index", "/index.php?r=api/account/view"] },
    ]);
  });

  it("an action that writes, takes no GET, or is named for something that it does is listed and not asked for", () => {
    const held = (one: YiiGuarded, routes: SourceRoute[] = []) => yiiCandidates([list, account, one], routes)[0]?.held;
    expect(held(action("order/remove", { methods: ["POST"], handler: handler("{ $this->findModel($id)->delete(); }") }))).toBe("its code writes something, or it takes no GET");
    expect(held(action("order/edit", { needs: ["id"], handler: handler("{ $m = Order::findOne($id); $m->save(); }") }))).toBe("its code writes something, or it takes no GET");
    for (const route of ["api/lookup/sync", "api/lookup/run-report", "api/lookup/signout", "api/lookup/reset", "api/lookup/payout"]) expect(held(action(route, { group: API, handler: handler("{ return 1; }") })), route).toBe("its name says that it does something, and a GET could start it");
    // What the source reader found a GET to change (lib/engine/source-changes.ts).
    const seen = action("api/lookup/seen", { group: API, handler: handler("{ return $this->touch(); }") });
    expect(held(seen, [{ template: seen.template, methods: ["GET"], file: "x.php", kind: "handler", changes: "writes to the database" }])).toBe("the source says that opening it changes something: writes to the database");
    expect(held(version)).toBeUndefined();
  });

  it("a page of Yii that prints what the server knows of itself is asked for too, and not where it also writes", () => {
    const info = action("site/info", { handler: handler("{ var_dump($_SERVER); }") });
    // One that also writes is reported by the comparison of filters, and held.
    const trace = action("site/trace", { handler: handler("{ var_dump($_SERVER); $log->save(); }") });
    expect(yiiCandidates([list, info, trace]).map((one) => [one.name, one.rule, one.held])).toEqual([["site/trace", "routes:yii-action-without-access-check", "its code writes something, or it takes no GET"], ["site/info", "routes:debug-output-open", undefined]]);
  });

  it("a guarded page is a control only when it reads, names nothing in its address and does nothing by its name", () => {
    const controls = (others: YiiGuarded[]) => yiiCandidates([...others, version])[0]?.controls;
    const guarded = (route: string, over: Partial<YiiGuarded> = {}) => action(route, { group: API, filters: ["HttpBearerAuth"], handler: handler("{ return 1; }"), ...over });
    expect(controls([guarded("api/account/remove", { methods: ["POST"] }), guarded("api/account/save", { handler: handler("{ $m->save(); }") }), guarded("api/account/one", { needs: ["id"] }), guarded("site/logout"), guarded("api/account/create", { builtin: "create" })])).toEqual([]);
    expect(controls([guarded("api/account/mine")])).toEqual(["/index.php?r=api/account/mine"]);
  });

  it("a route of Laravel is asked for where a GET of its own answers, below the folder that the app lives in", () => {
    const h = (file = "app/Http/Controllers/ReportController.php"): GuardedRoute["handler"] => ({ name: "x", file, line: 12, snippet: "", code: "{ return view('x'); }", requests: [] });
    const route = (template: string, methods: string[], middleware: string[], over: Partial<GuardedRoute> = {}): GuardedRoute => ({ template, methods, file: "routes/web.php", middleware, handler: h(), ...over });
    const routes = [route("/reports", ["GET"], ["web", "auth"]), route("/reports/summary", ["GET", "HEAD"], ["web"]), route("/reports/{report}", ["DELETE"], ["web"]), route("/reports/any", ["GET", "POST"], ["web"])];
    expect(laravelCandidates(routes, [], "/shop")).toEqual([
      { framework: "Laravel", rule: "routes:laravel-route-without-auth", name: "/reports/{report}", template: "/shop/reports/{report}", file: "app/Http/Controllers/ReportController.php", line: 12, held: "it takes no GET", controls: ["/shop/reports"] },
      { framework: "Laravel", rule: "routes:laravel-route-without-auth", name: "/reports/any", template: "/shop/reports/any", file: "app/Http/Controllers/ReportController.php", line: 12, held: "one handler answers its GET and the methods that change something", controls: ["/shop/reports"] },
      { framework: "Laravel", rule: "routes:laravel-route-without-auth", name: "/reports/summary", template: "/shop/reports/summary", file: "app/Http/Controllers/ReportController.php", line: 12, controls: ["/shop/reports"] },
    ]);
  });

  it("a route of Next.js that the middleware leaves out is asked for where it is a page or answers a GET", () => {
    const route = (template: string, methods: string[] = ["GET"], kind: "page" | "handler" = "handler"): SourceRoute => ({ template, methods, file: `app${template}/${kind === "page" ? "page.tsx" : "route.ts"}`, kind });
    const [admin, orders, remove, team] = [route("/api/admin/users"), route("/api/admin/orders"), route("/api/admin/remove", ["DELETE"]), route("/api/admin/team/{id}")];
    const input: GapInput = { routes: [admin, team, orders, remove], middleware: { file: "middleware.ts", text: 'import { getToken } from "next-auth/jwt";\nexport async function middleware(request) { const token = await getToken({ req: request }); }', runsAt: ["/api/admin/users"], covers: [admin, team] }, texts: new Map([orders, remove].map((one) => [one.file, "export async function GET() { return Response.json(await db.orders.findMany()); }\nexport async function DELETE() {}\n"])), around: new Map() };
    expect(nextCandidates(input)).toEqual([
      { framework: "Next.js", rule: "routes:next-middleware-gap", name: "/api/admin/orders", template: "/api/admin/orders", file: orders.file, controls: ["/api/admin/users"] },
      { framework: "Next.js", rule: "routes:next-middleware-gap", name: "/api/admin/remove", template: "/api/admin/remove", file: remove.file, held: "it takes no GET", controls: ["/api/admin/users"] },
    ]);
  });
});

describe("what the answer of the target to a visitor means", () => {
  const candidate = (over: Partial<VisitorCandidate> = {}): VisitorCandidate => ({ framework: "Yii 2", rule: YII_GAP_RULE, name: "api/lookup/version", template: "/index.php?r=api/lookup/version", file: "modules/api/controllers/LookupController.php", line: 10, controls: ["/index.php?r=api/account/mine"], ...over });
  const page = (body: string, status = 200, contentType = "text/html"): VisitorAnswer => ({ status, body, contentType });
  const LOGIN = page("", 302);
  const NOT_FOUND = page("<h1>Not Found (#404)</h1> Page not found.", 404);
  const RECORD = page('{"version":"1.4","build":"harbour","region":"south"}', 200, "application/json");

  /** A target that answers by the page a request names, and writes down every request. */
  function target(pages: Record<string, VisitorAnswer>, missing: VisitorAnswer = NOT_FOUND) {
    const asked: string[] = [];
    const ask = async (url: string) => {
      asked.push(url.slice(ORIGIN.length));
      return pages[url.slice(ORIGIN.length)] ?? missing;
    };
    return { asked, run: (candidates: VisitorCandidate[], more: { seen?: string[]; rules?: { route: string; expected: "allow" | "refuse" | "limited" }[] } = {}) => checkVisitor({ baseUrl: `${ORIGIN}/`, candidates, seen: more.seen ?? [], rules: more.rules ?? [], ask, random: () => "qaphela-0000" }) };
  }

  it("is a verified finding when a visitor opens the page and is refused at a guarded page of the same app", async () => {
    const { run, asked } = target({ "/index.php?r=api/lookup/version": RECORD, "/index.php?r=api/account/mine": LOGIN });
    const got = await run([candidate()]);
    expect(asked).toEqual(["/index.php?r=api/lookup/version", "/index.php?r=api/lookup/qaphela-0000", "/index.php?r=api/account/mine"]);
    expect(got.requests).toBe(3);
    expect(got.rows).toMatchObject([{ outcome: "opens", status: 200, proven: true }]);
    expect(got.drafts).toHaveLength(1);
    expect(got.drafts[0]).toMatchObject({ tool: "route-visitor", ruleId: VISITOR_RULE, category: "access_control", cwe: "CWE-862", severity: "medium", confidence: "high", verification: "verified", location: { kind: "url", value: `${ORIGIN}/index.php?r=api/lookup/version`, method: "GET" }, title: "A visitor who is not signed in opens api/lookup/version, which no check of the source stands before" });
    expect(got.drafts[0]?.description).toContain("modules/api/controllers/LookupController.php:10");
    expect(got.drafts[0]?.description).toContain("/index.php?r=api/account/mine, which a check does stand before, answered 302");
    // Nothing of the answer is kept but its status, its type and its length.
    expect(JSON.stringify(got.drafts[0])).not.toContain("harbour");
    expect(got.drafts[0]?.evidence).toMatchObject({ kind: "http", request: "GET /index.php?r=api/lookup/version\n(as a visitor: no cookie and no token)" });
    expect(JSON.stringify(got.drafts[0]?.evidence)).toContain("52 bytes");
  });

  it("is a finding of medium confidence, and not verified, when no guarded page refuses a visitor", async () => {
    const open = page("<h1>Account</h1> balance and the names of everybody", 200);
    for (const [pages, controls] of [[{ "/index.php?r=api/lookup/version": RECORD }, []], [{ "/index.php?r=api/lookup/version": RECORD, "/index.php?r=api/account/mine": open }, ["/index.php?r=api/account/mine"]], [{ "/index.php?r=api/lookup/version": RECORD, "/index.php?r=api/account/mine": page("oops", 500) }, ["/index.php?r=api/account/mine"]]] as const) {
      const got = await target(pages).run([candidate({ controls: [...controls] })]);
      expect(got.rows).toMatchObject([{ outcome: "opens", proven: false }]);
      expect(got.drafts[0]).toMatchObject({ confidence: "medium" });
      expect(got.drafts[0]?.verification).toBeUndefined();
    }
    // The second control is asked when the first does not refuse.
    const two = target({ "/index.php?r=api/lookup/version": RECORD, "/a": open, "/b": page("", 401) });
    expect((await two.run([candidate({ controls: ["/a", "/b"] })])).drafts[0]).toMatchObject({ verification: "verified" });
    expect(two.asked.slice(-2)).toEqual(["/a", "/b"]);
  });

  it("is no finding when the target refuses the visitor: a check stands where the rule did not see it", async () => {
    for (const status of [301, 302, 401, 403]) {
      const { run, asked } = target({ "/index.php?r=api/lookup/version": page("", status) });
      const got = await run([candidate()]);
      expect(got.drafts, String(status)).toEqual([]);
      expect(got.rows).toMatchObject([{ outcome: "refused", status }]);
      // No control is needed for a refusal.
      expect(asked).toHaveLength(1);
    }
  });

  it("is no finding when the answer says nothing: no such address, an error, nothing in it, a sign-in page", async () => {
    const said = async (answer: VisitorAnswer) => (await target({ "/index.php?r=api/lookup/version": answer }).run([candidate()])).rows[0];
    expect(await said(NOT_FOUND)).toMatchObject({ outcome: "unclear", detail: "The target answered 404: the route of the source is not at this address of the target, so nothing is known." });
    expect(await said(page("Internal Server Error", 500))).toMatchObject({ outcome: "unclear", status: 500 });
    expect(await said(page("  ", 200))).toMatchObject({ outcome: "unclear", detail: "The target answered 200 with nothing in it." });
    expect(await said(page('<form><input name="u"><input type="password" name="p"></form>'))).toMatchObject({ outcome: "unclear" });
    expect(await said({ status: 0, body: "", contentType: "", blocked: "out of scope" })).toMatchObject({ outcome: "not-asked", detail: "Not asked: out of scope." });
  });

  it("is no finding when an address that does not exist gets the same page, or a guarded page does", async () => {
    const shell = page("<html><div id=app></div> Welcome to the harbour shop, please wait while the page loads</html>");
    // A target that answers every address with one page.
    const everywhere = await target({}, shell).run([candidate()]);
    expect(everywhere.drafts).toEqual([]);
    expect(everywhere.rows[0]?.detail).toBe("The target answered 200 with the same page as an address that does not exist.");
    // A target that shows its sign-in words with a 200 where it refuses.
    const politely = await target({ "/index.php?r=api/lookup/version": shell, "/index.php?r=api/account/mine": shell }).run([candidate()]);
    expect(politely.drafts).toEqual([]);
    expect(politely.rows[0]?.detail).toContain("the same page as it gives a visitor at /index.php?r=api/account/mine");
  });

  it("asks for a record only at an address that the crawl of this scan saw, and guesses none", async () => {
    const view = candidate({ name: "order/view", template: "/index.php?r=order/view&id={id}" });
    const none = target({});
    expect((await none.run([view])).rows).toMatchObject([{ outcome: "no-address" }]);
    expect(none.asked).toEqual([]);
    // Seen by somebody who was signed in, of another origin, of another page, and without its id.
    const { run, asked } = target({ "/index.php?r=order/view&id=41": RECORD, "/index.php?r=api/account/mine": LOGIN });
    const got = await run([view], { seen: ["http://other.test/index.php?r=order/view&id=7", `${ORIGIN}/index.php?r=order/list&id=3`, `${ORIGIN}/index.php?r=order/view`, `${ORIGIN}/index.php?r=order/view&id=41`] });
    expect(asked).toEqual(["/index.php?r=order/view&id=41", "/index.php?r=order/qaphela-0000&id=41", "/index.php?r=api/account/mine"]);
    expect(got.drafts[0]).toMatchObject({ verification: "verified", location: { value: `${ORIGIN}/index.php?r=order/view&id=41` } });
    // The same with addresses that are paths.
    const pretty = target({ "/orders/41": RECORD });
    await pretty.run([candidate({ name: "/orders/{order}", template: "/orders/{order}", controls: [] })], { seen: [`${ORIGIN}/orders/41`] });
    expect(pretty.asked).toEqual(["/orders/41", "/orders/qaphela-0000"]);
  });

  it("never asks for a route that is held, or that a person said a visitor may open", async () => {
    const { run, asked } = target({ "/index.php?r=api/lookup/version": RECORD });
    const got = await run([candidate({ held: "its code writes something, or it takes no GET" }), candidate({ name: "site/about", template: "/site/about" })], { rules: [{ route: "/site/about", expected: "allow" }] });
    expect(asked).toEqual([]);
    expect(got).toMatchObject({ drafts: [], requests: 0, rows: [{ outcome: "held", detail: "Not asked for, its code writes something, or it takes no GET." }, { outcome: "allowed" }] });
    expect(rowLine(got.rows[0] as (typeof got.rows)[number])).toBe("api/lookup/version (/index.php): Not asked for, its code writes something, or it takes no GET.");
  });

  it("asks for each route once, each control once, and for no more routes than its limit", async () => {
    const many = Array.from({ length: MOST_ASKED + 5 }, (_unused, i) => candidate({ name: `page/${i}`, template: `/page/p${"abcdefghij"[i % 10]}${"abcdefghij"[Math.floor(i / 10)]}` }));
    const pages = Object.fromEntries(many.map((one) => [one.template, RECORD]));
    const { run, asked } = target({ ...pages, "/index.php?r=api/account/mine": LOGIN });
    const got = await run([...many, many[0] as VisitorCandidate]);
    expect(got.drafts).toHaveLength(MOST_ASKED);
    expect(got.rows.filter((row) => row.outcome === "not-asked")).toHaveLength(5);
    // The page that does not exist is one address here, and the guarded page is another: each is asked once.
    expect(asked).toHaveLength(MOST_ASKED + 2);
    expect(new Set(asked).size).toBe(asked.length);
  });

  it("builds the address beside a page, and knows which address belongs to a template", () => {
    expect(nowhereBeside("/index.php?r=order/view&id={id}", `${ORIGIN}/index.php?r=order/view&id=4`, "zz")).toBe(`${ORIGIN}/index.php?r=order/zz&id=4`);
    expect(nowhereBeside("/api/admin/orders", `${ORIGIN}/api/admin/orders`, "zz")).toBe(`${ORIGIN}/api/admin/zz`);
    expect(nowhereBeside("/", `${ORIGIN}/`, "zz")).toBe(`${ORIGIN}/zz`);
    expect(fits("/orders/{order}", `${ORIGIN}/orders/41?tab=1`, ORIGIN)).toBe(true);
    expect(fits("/orders/{order}", `${ORIGIN}/orders/41/lines`, ORIGIN)).toBe(false);
    expect(fits("/orders/{order}", "not an address", ORIGIN)).toBe(false);
  });
});

describe("the planted Yii app, read the way a scan reads it", () => {
  let root = "";
  let source: SourceReading;
  beforeAll(async () => {
    root = writeYiiGapRepo(mkdtempSync(path.join(tmpdir(), "qaphela-visitor-")));
    source = await readSource(root);
  });
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it("every reported action is a candidate, and those that write are held", () => {
    const actions = source.yiiGuarded ?? [];
    const gaps = yiiGaps(actions).gaps;
    const got = yiiCandidates(actions, source.routes);
    expect(got.map((one) => one.name)).toEqual(gaps.map((gap) => gap.action.route));
    for (const [i, gap] of gaps.entries()) expect(got[i]?.held !== undefined, gap.action.route).toBe(gap.why === "changes" || got[i]?.held === "its name says that it does something, and a GET could start it");
    expect(got.some((one) => one.held === undefined)).toBe(true);
    // No control is a page that signs somebody out, and every one is a page that a filter stands before.
    const guarded = new Set(actions.filter((one) => one.filters.length > 0).map((one) => one.template));
    for (const one of got) for (const control of one.controls) expect(guarded.has(control) && !/logout/.test(control), control).toBe(true);
  });

  it("a finding of the running target is joined to the finding of the source that it confirms", async () => {
    const actions = source.yiiGuarded ?? [];
    const candidates = yiiCandidates(actions, source.routes);
    const clid = candidates.find((one) => one.name === "api/lookup/clid");
    expect(clid?.held).toBeUndefined();
    const address = `${ORIGIN}${clid?.template.replace("{organisation}", "7").replace("{clid}", "27821234567")}`;
    const got = await checkVisitor({
      baseUrl: ORIGIN,
      candidates: clid ? [clid] : [],
      seen: [address],
      source: source.routes,
      ask: async (url) => (url === address ? { status: 200, contentType: "application/json", body: '{"name":"A member","organisation":7}' } : { status: url.includes("qaphela") ? 404 : 401, contentType: "text/html", body: "no" }),
      random: () => "qaphela-1",
    });
    expect(got.drafts).toHaveLength(1);
    expect(got.drafts[0]).toMatchObject({ verification: "verified", confidence: "high" });
    const inSource = yiiGapDrafts(yiiGaps(actions).gaps).find((one) => one.title.includes("api/lookup/clid"));
    const joined = correlate([{ id: "source", location: inSource?.location ?? { kind: "file", value: "" }, cwe: inSource?.cwe ?? null, lastSeenAt: 1 }], [{ id: "running", location: got.drafts[0]?.location ?? { kind: "url", value: "" }, cwe: got.drafts[0]?.cwe ?? null, lastSeenAt: 1 }], source.routes);
    expect(joined).toMatchObject([{ sourceId: "source", runningId: "running", file: "modules/api/controllers/LookupController.php" }]);
  });
});

describe("the step in the plan", () => {
  it("runs on Standard and Deep after the crawls of everybody and before what changes the target, sends reads, and can be run again alone", () => {
    const changing = planFor("standard", { identities: [{ id: "1", label: "user A", role: "user" }], recovery: {} as never }).map((one) => one.tool);
    expect(changing.indexOf("route-visitor")).toBeLessThan(changing.indexOf("recovery"));
    expect(planFor("recon").map((one) => one.tool)).not.toContain("route-visitor");
    for (const profile of ["standard", "deep"] as const) {
      const plan = planFor(profile, { identities: [{ id: "1", label: "user A", role: "user" }] }).map((one) => one.tool);
      expect(plan.indexOf("route-visitor")).toBe(plan.indexOf("payment-pages") + 1);
      expect(plan.indexOf("route-visitor")).toBeGreaterThan(plan.lastIndexOf("katana"));
      expect(plan.indexOf("route-visitor")).toBeLessThan(plan.indexOf("zap", plan.indexOf("exposure")));
    }
    expect(SENDS_NOTHING.has("route-visitor")).toBe(false);
    expect(READS_THE_SOURCE).not.toContain("route-visitor");
    expect(RETESTED_ALONE).toContain("route-visitor");
    // It asks at addresses of its own, so a place that the crawl reached does not count as looked at by it.
    expect(HANDED_THE_CRAWL).not.toContain("route-visitor");
    expect(foundLines([{ tool: "route-visitor", ruleId: VISITOR_RULE, identity: null }] as Parameters<typeof foundLines>[0], { verification: "verified" }).join(" ")).toContain("asked once, as a visitor who is not signed in");
  });
});
