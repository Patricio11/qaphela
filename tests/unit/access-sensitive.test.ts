import type http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { type AccessInput, type AccessResult, type Answer, compareAccess, type Reached, type Subject, tenantParam } from "@/lib/engine/access";
import { heldDrafts, sensitiveRoute } from "@/lib/engine/access-sensitive";
import type { SiteMapEntry } from "@/lib/engine/types";
import { heldByFloor } from "@/lib/scan/held";
import { activeRefusal } from "@/scanner-images/egress-proxy/guard";
import { type IdentityConfig, IdentitySession } from "@/scanner-images/egress-proxy/identity";
import { createEgressProxy, createSender, DENIED_HEADER, type EgressServer, GUARD_REFUSED, type ProxyConfig, type ProxyLogEntry, signInWay } from "@/scanner-images/egress-proxy/proxy";
import { createSensitiveApp, SENSITIVE_USERS } from "../fixtures/sensitive-app.mjs";
import { testLedger } from "./write-setup";

/**
 * Two checks of the access engine, each on a careless and a careful copy of one small application that
 * lives in memory: a route that moves money or reaches a person and is open to a reader who is not led
 * there, and a list that takes its tenant from the query. And what the proxy held back under the
 * real-world floor, as findings. The engine only reads, so the application counts everything else.
 */

const BASE = "http://shop.test";
const PEOPLE: Record<string, { org: number; admin?: boolean }> = { alice: { org: 7 }, bob: { org: 8 }, root: { org: 1, admin: true } };
const ORDERS: Record<number, number[]> = { 7: [7001, 7002, 7003], 8: [8001, 8002] };
const REPORTS: Record<number, string> = { 7: "Quarterly figures for the bakery on Long Street, with flour, yeast, ovens and deliveries", 8: "Monthly summary of the bicycle workshop, with frames, tyres, chains and repairs" };

const html = (body: string, status = 200): Answer => ({ status, body: `<html><body>${body}</body></html>`, contentType: "text/html" });
const json = (value: unknown, status = 200): Answer => ({ status, body: JSON.stringify(value), contentType: "application/json" });
const link = (href: string) => `<a href="${href}">${href}</a>`;

function createApp(fixed: boolean) {
  const counts = { other: 0 };
  const answer = (as: string | null, address: string): Answer => {
    const url = new URL(address);
    const who = as === null ? null : (PEOPLE[as] ?? null);
    const org = Number(url.searchParams.get("organisation_id") ?? url.searchParams.get("tenant_id") ?? NaN);
    switch (url.pathname) {
      case "/":
        if (!who) return html("<h1>Welcome to the shop</h1><p>Please sign in to go on.</p>");
        return html(
          [`/api/orders?organisation_id=${who.org}`, `/reports?tenant_id=${who.org}`, "/api/news?org_id=" + who.org, "/payments/history", ...(who.admin ? ["/admin/payouts"] : [])].map(link).join(" "),
        );
      case "/payments/history":
        // The careless copy forgets to ask who is calling.
        if (!who && fixed) return json({ error: "sign in first" }, 401);
        return html("<h1>Payments of this shop</h1><table><tr><td>Card payments settled last week and the fees charged for them</td></tr></table>");
      case "/admin/payouts":
        if (!who) return json({ error: "sign in first" }, 401);
        if (!who.admin && fixed) return json({ error: "administrators only" }, 403);
        return html("<h1>Payouts to merchants</h1><p>Approve the bank transfers that are waiting, and hold the ones under review.</p>");
      case "/api/orders":
        if (!who) return json({ error: "sign in first" }, 401);
        if (fixed && org !== who.org) return json({ error: "not your organisation" }, 403);
        return json({ items: (ORDERS[org] ?? []).map((id) => ({ id, total: id * 3, currency: "ZAR", status: "paid" })) });
      case "/reports":
        if (!who) return html("<form><input type=password name=p></form>", 200);
        if (fixed && org !== who.org) return html("<h1>Forbidden</h1>", 403);
        return html(REPORTS[org] ? `<h1>Report</h1><p>${REPORTS[org]}</p>` : "<h1>Report</h1><p>Nothing here.</p>");
      case "/api/news":
        // The parameter is there and filters nothing: one list for every signed-in account.
        if (!who) return json({ error: "sign in first" }, 401);
        return json({ items: [{ id: 51, headline: "New opening hours" }, { id: 52, headline: "Maintenance on Sunday" }] });
      default:
        counts.other++;
        return html("<h1>Not found</h1>", 404);
    }
  };
  return { answer, counts };
}

async function run(fixed: boolean, over: Partial<AccessInput> = {}) {
  const app = createApp(fixed);
  const subjects: Subject[] = [
    { id: null, label: "Signed out", role: "", markers: [] },
    { id: "alice", label: "alice", role: "user", markers: [], username: "alice" },
    { id: "bob", label: "bob", role: "user", markers: [], username: "bob" },
    { id: "root", label: "root", role: "admin", markers: [], username: "root" },
  ];
  const asked: { as: string | null; url: string }[] = [];
  const ask: AccessInput["ask"] = (as, url) => {
    asked.push({ as, url });
    return Promise.resolve(app.answer(as, url));
  };
  // A small crawl as each of them, from the front page.
  const reached: Reached[] = [];
  for (const subject of subjects) {
    const queue = ["/"];
    const seen = new Set<string>();
    for (let path = queue.shift(); path; path = queue.shift()) {
      if (seen.has(path)) continue;
      seen.add(path);
      const got = app.answer(subject.id, BASE + path);
      reached.push({ by: subject.id, url: BASE + path, status: got.status, contentType: got.contentType, headers: {} });
      for (const [, href = ""] of got.body.matchAll(/href="([^"]+)"/g)) queue.push(href);
    }
  }
  const result = await compareAccess({ baseUrl: `${BASE}/`, subjects, reached, source: [], rules: [], inScope: (url) => url.startsWith(BASE), ask, ...over });
  return { result, asked };
}

const found = (result: AccessResult) => [...new Set(result.findings.map(({ draft, as }) => `${draft.ruleId} ${new URL(draft.location.value).pathname} as ${as ?? "a visitor"}`))].sort();
const one = (result: AccessResult, rule: string, as?: string | null) => result.findings.find(({ draft, as: who }) => draft.ruleId === rule && (as === undefined || who === as))?.draft;

describe("a route that moves money or reaches a person", () => {
  it("is known by the words of the egress proxy's floor, in a path and in a route", () => {
    for (const route of ["/payments/history", "/admin/payouts", "/api/v1/invoices/{id}", "/team/invite", "/orders/{id}/refund", "/api/webhooks"]) expect(sensitiveRoute(route), route).toBe(true);
    for (const route of ["/", "/api/orders/{id}", "/reports?tenant_id={id}", "/products?sort=pay", "/pages/repayable"]) expect(sensitiveRoute(route), route).toBe(false);
  });

  it("is a high finding where it opens without signing in, and where it opens for an account of a lower role", async () => {
    const { result } = await run(false);
    expect(found(result).filter((line) => line.startsWith("access:sensitive-route"))).toEqual(["access:sensitive-route /admin/payouts as alice", "access:sensitive-route /admin/payouts as bob", "access:sensitive-route /payments/history as a visitor"]);

    const visitor = one(result, "access:sensitive-route", null);
    expect(visitor).toMatchObject({ severity: "high", confidence: "medium", category: "access_control", cwe: "CWE-306" });
    expect(visitor?.verification).toBeUndefined();
    expect(visitor?.description).toContain("without sending a payment, a message or a call to another system");
    expect(visitor?.evidence).toMatchObject({ kind: "http" });
    expect(visitor?.evidence.kind === "http" ? visitor.evidence.request : "").toContain("GET /payments/history HTTP/1.1\nhost: shop.test\n(no session)");
    // Nothing of the page is kept.
    expect(JSON.stringify(visitor)).not.toContain("settled last week");

    const lower = one(result, "access:sensitive-route", "alice");
    expect(lower).toMatchObject({ severity: "high", cwe: "CWE-285", title: "A route that moves money or reaches a person opens for an account of a lower role" });
    expect(lower?.description).toContain("root (admin)");
    // The cell of the table points at the finding.
    const row = result.rows.find((r) => r.route === "/admin/payouts");
    expect(row?.cells.find((cell) => cell.subject === "alice")?.finding).toBe(lower?.fingerprint);
  });

  it("is one finding for information where every such route turns a visitor away, and names the routes", async () => {
    const { result } = await run(true);
    expect(found(result)).toEqual(["access:sensitive-route-gated / as a visitor"]);
    const gated = one(result, "access:sensitive-route-gated");
    expect(gated).toMatchObject({ severity: "info", confidence: "high" });
    expect(gated?.description).toContain("/admin/payouts (401)");
    expect(gated?.description).toContain("/payments/history (401)");
    expect(gated?.description).toContain("A visitor was refused at each.");
  });

  it("is not reported where a person said that the reader may open it", async () => {
    const rules = [
      { route: "/payments/history", subject: null, expected: "allow" as const },
      { route: "/admin/payouts", subject: "alice", expected: "allow" as const },
      { route: "/admin/payouts", subject: "bob", expected: "allow" as const },
    ];
    const { result } = await run(false, { rules });
    // What is left is the route that still turns a visitor away, for information.
    expect(found(result).filter((line) => line.startsWith("access:sensitive-route"))).toEqual(["access:sensitive-route-gated / as a visitor"]);
    expect(one(result, "access:sensitive-route-gated")?.description).not.toContain("/payments/history");
  });

  it("only reads", async () => {
    const { asked } = await run(false);
    // `ask` is a GET by its signature. Nothing was asked outside the application.
    expect(asked.every(({ url }) => url.startsWith(BASE))).toBe(true);
  });
});

describe("a list that takes its tenant from the query", () => {
  it("knows the parameters that name a tenant", () => {
    for (const name of ["organisation_id", "organization_id", "org_id", "tenant_id", "merchant_id", "account_id", "tenantId", "orgId", "TransactionSearch[merchant_id]", "company-id", "workspace_uuid"]) expect(tenantParam(name), name).toBe(true);
    for (const name of ["id", "order_id", "user_id", "page", "organisation", "merchant_name", "Search[id]"]) expect(tenantParam(name), name).toBe(false);
  });

  it("is a finding where another account reads the list by putting the first one's value in the parameter", async () => {
    const { result } = await run(false);
    expect(found(result).filter((line) => line.startsWith("access:tenant-list"))).toEqual(["access:tenant-list /api/orders as alice", "access:tenant-list /api/orders as bob", "access:tenant-list /reports as alice", "access:tenant-list /reports as bob"]);

    const byIds = result.findings.find(({ draft, as }) => draft.ruleId === "access:tenant-list" && as === "bob" && draft.location.value.includes("/api/orders"))?.draft;
    expect(byIds).toMatchObject({ severity: "high", confidence: "medium", cwe: "CWE-639", category: "access_control" });
    expect(byIds?.verification).toBeUndefined();
    expect(byIds?.location).toMatchObject({ value: `${BASE}/api/orders?organisation_id=7`, method: "GET", param: "organisation_id" });
    expect(byIds?.description).toContain("3 record identifier(s)");
    expect(byIds?.description).toContain("A visitor who is not signed in was refused the same list");
    expect(byIds?.remediation).toContain("take the tenant from the session");
    // Rule 9: field names and a masked shape, and no value and no identifier of the list.
    const response = byIds?.evidence.kind === "http" ? byIds.evidence.response : "";
    expect(response).toContain('"total"');
    for (const value of ["7001", "7002", "7003", "21003", "ZAR", "paid"]) expect(JSON.stringify(byIds), value).not.toContain(value);

    // A page without identifiers is told apart by its wording, which is weaker: medium.
    const byWords = result.findings.find(({ draft, as }) => draft.ruleId === "access:tenant-list" && as === "bob" && draft.location.value.includes("/reports"))?.draft;
    expect(byWords).toMatchObject({ severity: "medium", confidence: "medium" });
    expect(JSON.stringify(byWords)).not.toContain("bakery");

    expect(result.tenantCompared).toBe(4);
    expect(result.notes.join(" ")).toContain("4 list(s) filtered by a tenant parameter");
    // The log names each one, by its route and whose tenant was named, and never the value.
    const named = result.notes.find((note) => note.startsWith("They are: ")) ?? "";
    expect(named).toContain("/api/orders?organisation_id={id} (the tenant of alice)");
    expect(named.split(", ")).toHaveLength(4);
    // The cell of the table points at the finding.
    const row = result.rows.find((r) => r.route === "/api/orders?organisation_id={id}");
    expect(row?.cells.find((cell) => cell.subject === "bob")?.finding).toBe(byIds?.fingerprint);
  });

  it("is silent where the server checks that the caller belongs to the tenant", async () => {
    const { result } = await run(true);
    expect(found(result).filter((line) => line.startsWith("access:tenant-list"))).toEqual([]);
    // It did compare: the lists of all three accounts were asked for by the others, and refused.
    expect(result.tenantCompared).toBe(6);
  });

  it("claims nothing where the parameter filters nothing, and nothing of an administrator", async () => {
    const { result } = await run(false);
    expect(found(result).some((line) => line.includes("/api/news"))).toBe(false);
    expect(found(result).some((line) => line.startsWith("access:tenant-list") && line.endsWith("as root"))).toBe(false);
  });

  it("asks only for values that the crawl of an account named, and never for a neighbour", async () => {
    const { asked } = await run(false);
    const values = new Set(asked.flatMap(({ url }) => [...new URL(url).searchParams].filter(([name]) => tenantParam(name)).map(([, value]) => value)));
    // 7, 8 and 1 are the test accounts' own. The other is the control: a tenant that does not exist.
    expect([...values].sort()).toEqual(["1", "2147480017", "7", "8"]);
  });

  it("is not reported where a person said that the other account may read it", async () => {
    const rules = ["alice", "bob"].map((subject) => ({ route: "/api/orders?organisation_id={id}", subject, expected: "allow" as const }));
    const { result } = await run(false, { rules });
    expect(found(result).some((line) => line.startsWith("access:tenant-list /api/orders"))).toBe(false);
  });
});

describe("what the proxy held back under the real-world floor", () => {
  const entry = (over: Partial<ProxyLogEntry>): ProxyLogEntry => ({ event: "request", at: "2026-12-23T10:00:00.000Z", kind: "http", method: "POST", host: "shop.test", port: 443, secure: true, path: "/", decision: "deny", ...over });
  const floor = (path: string) => `${GUARD_REFUSED} ${activeRefusal(path)}`;

  const form = (path: string): SiteMapEntry => ({ method: "POST", url: `https://shop.test${path}`, kind: "form", source: "katana", statusCode: null, params: [] });

  it("is one finding for information for each form that the crawl saw, without the query", () => {
    const { drafts, other } = heldByFloor(
      [
        entry({ path: "/payments/new?amount=%27%20OR%201=1", reason: floor("/payments/new"), identity: "alice" }),
        entry({ path: "/payments/new?amount=2", reason: floor("/payments/new"), identity: "alice" }),
        entry({ path: "/orders/15/refund", reason: floor("/orders/15/refund"), identity: "alice" }),
        // A scanner tried a POST on a page it had read, and on an address it made up: no form is there, so nothing is said of the target.
        entry({ path: "/payments/history", reason: floor("/payments/history"), identity: "alice" }),
        entry({ path: "/payments", reason: floor("/payments"), identity: "alice" }),
        entry({ path: "/payments?x=1", reason: floor("/payments"), identity: "alice" }),
        // Held for another reason, allowed, or a read: none of these is the floor.
        entry({ path: "/account/password", reason: floor("/account/password"), identity: "alice" }),
        entry({ path: "/profile/update", decision: "allow", identity: "alice" }),
        entry({ path: "/logout", reason: `${GUARD_REFUSED} it signs out`, identity: "alice" }),
      ],
      [form("/payments/new"), form("/orders/15/refund"), form("/account/password"), { ...form("/payments/history"), method: "GET", kind: "page" }],
    );
    expect(other).toBe(2);
    expect(drafts.map((draft) => `${draft.location.kind === "url" ? draft.location.method : ""} ${new URL(draft.location.value).pathname}`).sort()).toEqual(["POST /orders/15/refund", "POST /payments/new"]);
    const [pay] = drafts.filter((draft) => draft.location.value.endsWith("/payments/new"));
    expect(pay).toMatchObject({ ruleId: "access:sensitive-route-held", category: "access_control", severity: "info", confidence: "low", location: { value: "https://shop.test/payments/new", method: "POST" } });
    expect(pay?.description).toContain("as alice was held back by the egress proxy, 2 times");
    expect(pay?.description).toContain("without sending a payment or a message");
    const text = JSON.stringify(drafts);
    // The scanner's payload is not kept.
    expect(text).not.toContain("OR%201");
    expect(text).not.toContain("amount");
    expect(pay?.evidence.kind === "http" ? pay.evidence.response : "").toContain("Not sent.");
    expect(pay?.description).toContain("The crawl saw a form or a call of the target");
    expect(new Set(drafts.map((draft) => draft.fingerprint)).size).toBe(2);
  });

  it("says nothing of a route that the floor does not name, and of a scan that was held nowhere", () => {
    expect(heldByFloor([], [])).toEqual({ drafts: [], other: 0 });
    expect(heldDrafts([{ method: "POST", host: "shop.test", port: 80, path: "/profile/update" }])).toEqual([]);
    const [plain] = heldDrafts([{ method: "post", host: "shop.test", port: 8080, path: "/team/invite" }]);
    expect(plain?.location).toMatchObject({ value: "http://shop.test:8080/team/invite", method: "POST" });
    expect(plain?.description).toContain("as a visitor");
  });
});

describe("the planted app for both checks, behind the real proxy with three people signed in", () => {
  const open: http.Server[] = [];
  afterEach(() => {
    for (const server of open.splice(0)) {
      server.closeAllConnections();
      server.close();
    }
  });

  async function scanned(fixed: boolean) {
    const app = createSensitiveApp(0, { fixed });
    const port = await new Promise<number>((resolve) => app.listen(0, "127.0.0.1", () => resolve((app.address() as AddressInfo).port)));
    open.push(app);
    const base = `http://localhost:${port}`;
    const config: ProxyConfig = { allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" }, methods: ["GET", "HEAD", "OPTIONS"] };
    const log: ProxyLogEntry[] = [];
    const doors = new Map<string | null, EgressServer>([[null, createEgressProxy(config, (entry) => log.push(entry))]]);
    const subjects: Subject[] = [{ id: null, label: "Signed out", role: "", markers: [] }];
    for (const [name, user] of Object.entries(SENSITIVE_USERS)) {
      const identity: IdentityConfig = { id: name, label: name, origin: base, kind: "json", loginPath: "/api/login", usernameField: "email", passwordField: "password", username: name, checkPath: "/me", secret: user.password };
      const session = new IdentitySession(identity, createSender(config, identity, () => {}, undefined, signInWay(identity, testLedger().gate)), () => 0);
      await session.start();
      doors.set(name, createEgressProxy(config, (entry) => log.push(entry), undefined, { session }));
      subjects.push({ id: name, label: name, role: user.role, markers: [], username: name, checkUrl: `${base}/me` });
    }
    const ask: AccessInput["ask"] = async (as, url, headers) => {
      const got = await (doors.get(as) as EgressServer).ask(url, headers);
      const denied = got.headers[DENIED_HEADER];
      return { status: got.status, body: got.body, contentType: String(got.headers["content-type"] ?? ""), ...(denied ? { blocked: String(denied) } : {}) };
    };
    const reached: Reached[] = [];
    for (const subject of subjects) {
      const queue = ["/"];
      const seen = new Set<string>();
      for (let path = queue.shift(); path; path = queue.shift()) {
        if (seen.has(path)) continue;
        seen.add(path);
        const got = await ask(subject.id, base + path, {});
        reached.push({ by: subject.id, url: base + path, status: got.status, contentType: got.contentType, headers: {} });
        for (const [, href = ""] of got.body.matchAll(/href="([^"]+)"/g)) queue.push(href);
      }
    }
    const result = await compareAccess({ baseUrl: `${base}/`, subjects, reached, source: [], rules: [], inScope: (url) => url.startsWith(base), ask });
    return { app, result, log };
  }

  it("finds the three planted cases on the careless copy, with reads alone", async () => {
    const { app, result, log } = await scanned(false);
    expect(found(result)).toEqual([
      "access:sensitive-route /admin/payouts as alice",
      "access:sensitive-route /admin/payouts as bob",
      "access:sensitive-route /payments/history as a visitor",
      "access:tenant-list /api/sales as alice",
      "access:tenant-list /api/sales as bob",
    ]);
    expect(app.planted).toMatchObject({ strangerReads: 0, posts: {} });
    expect(log.every((entry) => entry.method === "GET")).toBe(true);
  });

  it("reports nothing but the list of gated routes on the careful copy", async () => {
    const { app, result } = await scanned(true);
    expect(found(result)).toEqual(["access:sensitive-route-gated / as a visitor"]);
    expect(app.planted.strangerReads).toBe(0);
  });
});

describe("a sensitive route of the source that no page links to", () => {
  const origin = "http://crm.test";
  const subjects: Subject[] = [
    { id: null, label: "Signed out", role: "", markers: [] },
    { id: "a", label: "user a", role: "user", markers: [], username: "a", checkUrl: `${origin}/me` },
  ];
  const page = (title: string): Answer => html(`<h1>${title}</h1><p>${title}: the lines of last month, one for each customer, with the amount and the day.</p>`);
  /** `open`: the routes that forget to ask who is calling. Everything else of the application wants a session. */
  const app = (open: string[]): AccessInput["ask"] => async (as, url) => {
    const path = new URL(url).pathname;
    if (path === "/") return html(as ? `<a href="/payouts/history">history</a> <a href="/messages/outbox">outbox</a>` : "<h1>Welcome</h1><p>Please sign in to go on.</p>");
    if (path === "/me") return as ? json({ name: as }) : json({ error: "sign in first" }, 401);
    if (!["/payouts/history", "/payouts/pending", "/payouts/topup-ipn", "/payouts/rates", "/messages/outbox", "/transfers/summary"].includes(path)) return html("<h1>Not found</h1>", 404);
    if (!as && !open.includes(path)) return json({ error: "sign in first" }, 401);
    if (path === "/payouts/rates") return { status: 200, body: `<?xml version="1.0"?><rates><rate currency="ZAR">1</rate><rate currency="EUR">20</rate></rates>`, contentType: "application/xml" };
    return page(`Page ${path}`);
  };
  const reached: Reached[] = ["/", "/payouts/history", "/messages/outbox"].map((path) => ({ by: "a", url: origin + path, status: 200, contentType: "text/html", headers: {} }));
  const route = (template: string) => ({ template, methods: ["GET"], file: "app/controllers.php", kind: "handler" as const });
  const source = ["/payouts/history", "/payouts/pending", "/payouts/topup-ipn", "/payouts/rates", "/messages/outbox", "/transfers/summary"].map(route);
  const compare = (open: string[], rules: AccessInput["rules"] = []) => compareAccess({ baseUrl: `${origin}/`, subjects, reached, source, rules, inScope: (url) => url.startsWith(origin), ask: app(open) });
  const unlinked = (result: AccessResult) => result.findings.filter(({ draft }) => draft.ruleId === "access:sensitive-route-unlinked").map(({ draft }) => new URL(draft.location.value).pathname);

  it("is a finding for a person to decide where it opens for a visitor and the routes beside it turn that visitor away", async () => {
    const result = await compare(["/payouts/pending"]);
    expect(unlinked(result)).toEqual(["/payouts/pending"]);
    const draft = result.findings.find(({ draft }) => draft.ruleId === "access:sensitive-route-unlinked")?.draft;
    expect(draft).toMatchObject({ severity: "medium", confidence: "low", cwe: "CWE-306", category: "access_control" });
    expect(draft?.description).toContain("/payouts/history");
    // Rule 9: nothing of the page is kept.
    expect(JSON.stringify(draft)).not.toContain("the lines of last month");
    // The cell of the table points at the finding.
    expect(result.rows.find((row) => row.route === "/payouts/pending")?.cells.find((cell) => cell.subject === null)?.finding).toBe(draft?.fingerprint);
  });

  it("is silent where the route turns a visitor away", async () => {
    expect(unlinked(await compare([]))).toEqual([]);
  });

  it("is silent for a route that another system calls, for a schema, and where no route beside it is gated", async () => {
    // A callback has to open without a session. An answer in XML is no page. And /transfers has no other route to compare with.
    expect(unlinked(await compare(["/payouts/topup-ipn", "/payouts/rates", "/transfers/summary"]))).toEqual([]);
  });

  it("is not reported where a person said that a visitor may open it", async () => {
    expect(unlinked(await compare(["/payouts/pending"], [{ route: "/payouts/pending", subject: null, expected: "allow" }]))).toEqual([]);
  });
});
