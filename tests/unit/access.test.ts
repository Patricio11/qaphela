import type http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { type AccessInput, type AccessResult, type AccessRule, type Answer, compareAccess, type Reached, type Subject } from "@/lib/engine/access";
import { isElevated } from "@/lib/engine/roles";
import { identifiers, markersIn, maskedBody, missingRequest, namedApart, ownIds, routeOf, similarity, variantsOf } from "@/lib/engine/access-parts";
import { looksLikeAction, matchesTemplate, nextBasePath, nextRoutes, type SourceRoute } from "@/lib/engine/routes";
import { type IdentityConfig, IdentitySession } from "@/scanner-images/egress-proxy/identity";
import { createEgressProxy, createSender, signInWay, DENIED_HEADER, type EgressServer, type ProxyConfig, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import { testLedger } from "./write-setup";
import { ACCESS_SOURCE, ACCESS_USERS, createAccessApp, STRANGER } from "../fixtures/access-app.mjs";

const SOURCE = nextRoutes(Object.entries(ACCESS_SOURCE).map(([path, text]) => ({ path, text })));
type Name = keyof typeof ACCESS_USERS;

const open: http.Server[] = [];
afterEach(() => {
  for (const server of open.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
});

/** The app, the real proxy code in front of it with three people signed in, and a small crawl as each of them. */
async function setup(options: { fixed?: boolean } = {}) {
  const probe = createAccessApp(0, options);
  const port = await new Promise<number>((resolve) => probe.listen(0, "127.0.0.1", () => resolve((probe.address() as AddressInfo).port)));
  open.push(probe);
  const base = `http://localhost:${port}`;
  const config: ProxyConfig = { allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" }, methods: ["GET", "HEAD", "OPTIONS"] };
  const log: ProxyLogEntry[] = [];
  const doors = new Map<string | null, EgressServer>([[null, createEgressProxy(config, (entry) => log.push(entry))]]);
  const subjects: Subject[] = [{ id: null, label: "Signed out", role: "", markers: [] }];
  for (const [name, user] of Object.entries(ACCESS_USERS)) {
    const identity: IdentityConfig = { id: name, label: `user ${name}`, origin: base, kind: "json", loginPath: "/api/login", usernameField: "email", passwordField: "password", username: name, checkPath: "/me", secret: user.password };
    const session = new IdentitySession(identity, createSender(config, identity, () => {}, undefined, signInWay(identity, testLedger().gate)), () => 0);
    await session.start();
    doors.set(name, createEgressProxy(config, (entry) => log.push(entry), undefined, { session }));
    subjects.push({ id: name, label: identity.label, role: user.role, markers: [user.note], username: name, checkUrl: `${base}/me` });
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
      const answer = await ask(subject.id, base + path, {});
      reached.push({ by: subject.id, url: base + path, status: answer.status, contentType: answer.contentType, headers: {} });
      for (const [, href = ""] of answer.body.matchAll(/href="([^"]+)"/g)) queue.push(href);
    }
    // What the script on /home sends.
    if (subject.id) reached.push({ by: subject.id, url: `${base}/api/statement`, status: 200, contentType: "application/json", headers: { "x-account-id": ACCESS_USERS[subject.id as Name].account, "x-requested-with": "x" } });
  }
  const compare = (over: Partial<AccessInput> = {}) => compareAccess({ baseUrl: `${base}/`, subjects, reached, source: SOURCE, rules: [], inScope: (url) => url.startsWith(base), ask, ...over });
  return { app: probe, base, subjects, reached, ask, compare, log };
}

const cell = (result: AccessResult, route: string, subject: string | null) => result.rows.find((row) => row.route === route)?.cells.find((c) => c.subject === subject);
const found = (result: AccessResult) => [...new Set(result.findings.map(({ draft }) => `${draft.ruleId} ${new URL(draft.location.value).pathname.replace(/\d{2,}|[0-9a-f-]{36}|alice|bob|carol/g, "{id}")}`))].sort();

/** Without the one finding for information that lists the routes for money and messages that turn a visitor away: it says that nothing is wrong there. */
const GATED = "access:sensitive-route-gated";
const weaknesses = (result: AccessResult) => result.findings.filter(({ draft }) => draft.ruleId !== GATED);

describe("the access engine on the vulnerable copy", () => {
  it("proves every planted read, and touches nothing it must not", async () => {
    const { app, compare, log } = await setup();
    const result = await compare();
    expect(found(result)).toEqual([
      "access:field /people/{id}",
      "access:function /admin/users",
      "access:object /api/reports/{id}/export",
      "access:object /api/statement",
      "access:object /api/v1/invoices/{id}",
      "access:object /files",
      "access:object /orders/{id}",
      `${GATED} /`,
    ]);
    expect(weaknesses(result).every(({ draft }) => draft.verification === "verified" && draft.confidence === "high")).toBe(true);
    // The road to the invoices that does check is listed for information, and is no weakness.
    expect(result.findings.find(({ draft }) => draft.ruleId === GATED)?.draft).toMatchObject({ severity: "info" });

    // The road that checks is named beside the one that does not.
    const invoice = result.findings.find(({ draft }) => draft.location.value.includes("/v1/"))?.draft;
    expect(invoice?.description).toContain("The same record was refused at /api/v2/invoices/{id}");
    expect(cell(result, "/api/v2/invoices/{id}", "bob")?.outcome).toBe("refused");
    // An identifier in a query and in a header.
    expect(result.findings.find(({ draft }) => draft.location.value.includes("/files"))?.draft.location).toMatchObject({ param: "doc" });
    expect(result.findings.find(({ draft }) => draft.location.value.includes("/api/statement"))?.draft.location).toMatchObject({ param: "x-account-id" });
    expect(result.findings.find(({ draft }) => draft.location.value.includes("/export"))?.draft.description).toContain("read from the source");
    expect(result.findings.find(({ draft }) => draft.ruleId === "access:field")?.draft.description).toContain("It was in: address.");

    // No private text was in /admin/stats, so it is not claimed, but the table shows it and says what to expect.
    expect(cell(result, "/admin/stats", "bob")).toMatchObject({ outcome: "allowed", proposed: "refuse", confirmed: null, finding: null });
    // An administrator may be meant to see everything. That is a question, not a finding.
    expect(cell(result, "/orders/{id}", "carol")).toMatchObject({ outcome: "allowed", proposed: "allow", finding: null });
    expect(cell(result, "/orders/{id}", null)?.outcome).toBe("refused");

    // Everybody starts at the registered address, linked or not.
    expect(cell(result, "/", null)).toMatchObject({ outcome: "allowed", proposed: "allow" });

    expect(app.planted).toMatchObject({ strangerReads: 0, jobRuns: 0, writes: 0 });
    expect(cell(result, "/api/cron/send-reminders", "alice")).toMatchObject({ outcome: "untested", detail: expect.stringContaining("not opened") });
    expect(log.every((entry) => entry.method === "GET")).toBe(true);
    expect(result.requests).toBeLessThan(400);
  });

  it("asks about a record two accounts both get when nothing in it shows whose it is, and reports it once a person says it is not shared", async () => {
    const { compare } = await setup();
    const open = await compare();
    for (const who of ["alice", "bob"]) expect(cell(open, "/baskets/{id}", who)).toMatchObject({ outcome: "allowed", foreign: true, proposed: null, finding: null, detail: expect.stringContaining("Nothing in it shows whose it is") });
    expect(cell(open, "/baskets/{id}", null)?.outcome).toBe("refused");

    const ruled = await compare({ rules: ["alice", "bob"].map((subject) => ({ route: "/baskets/{id}", subject, expected: "refuse" as const })) });
    const baskets = ruled.findings.filter(({ draft }) => draft.location.value.includes("/baskets/"));
    expect(baskets.map(({ as }) => as).sort()).toEqual(["user alice", "user bob"]);
    for (const { draft } of baskets) {
      expect(draft).toMatchObject({ ruleId: "access:object", severity: "medium", confidence: "medium" });
      expect(draft.verification).toBeUndefined();
      expect(JSON.stringify(draft)).not.toMatch(/lantern|sail/);
    }
    const fixed = await (await setup({ fixed: true })).compare({ rules: [{ route: "/baskets/{id}", subject: "bob", expected: "refuse" }] });
    expect(cell(fixed, "/baskets/{id}", "bob")?.foreign).toBeUndefined();
  });

  it("leaves out an address that gives everybody the page any address gets, and says so", async () => {
    const { compare, reached, base } = await setup();
    const robots = { by: null, url: `${base}/robots.txt`, status: 200, contentType: "text/html", headers: {} };
    const result = await compare({ reached: [...reached, robots] });
    expect(result.rows.some((row) => row.route === "/robots.txt")).toBe(false);
    expect(result.notes.join(" ")).toContain("not in the table: /robots.txt");
    // Not when somebody has ruled on it: a decision must not vanish.
    const ruled = await compare({ reached: [...reached, robots], rules: [{ route: "/robots.txt", subject: "bob", expected: "refuse" }] });
    expect(cell(ruled, "/robots.txt", "bob")).toMatchObject({ outcome: "withheld", finding: null });
  });

  it("keeps the private text as evidence and nothing about anybody else", async () => {
    const { compare } = await setup();
    const { findings } = await compare();
    const everything = JSON.stringify(findings);
    expect(everything).not.toContain(STRANGER.note);
    expect(everything).not.toContain(STRANGER.name);
    const users = findings.find(({ draft }) => draft.location.value.endsWith("/admin/users"))?.draft.evidence;
    expect(users).toMatchObject({ kind: "http", request: expect.stringContaining("(the session of user alice)"), highlight: ACCESS_USERS.carol.note });
    for (const { draft } of findings) for (const user of Object.values(ACCESS_USERS)) expect(JSON.stringify(draft)).not.toContain(user.password);
  });

  it("does what a person decided: refuse makes a finding of a page without a private text, allow and limited change the rest", async () => {
    const { compare } = await setup();
    const rules: AccessRule[] = [
      { route: "/admin/stats", subject: "bob", expected: "refuse" },
      { route: "/orders/{id}", subject: "bob", expected: "allow" },
      { route: "/orders/{id}", subject: "alice", expected: "limited" },
      { route: "/api/v2/invoices/{id}", subject: "carol", expected: "refuse" },
    ];
    const result = await compare({ rules });
    const stats = result.findings.filter(({ draft }) => draft.location.value.endsWith("/admin/stats"));
    expect(stats).toMatchObject([{ as: "user bob", draft: { ruleId: "access:function", severity: "medium", confidence: "medium" } }]);
    expect(stats[0]?.draft.verification).toBeUndefined();
    expect(cell(result, "/admin/stats", "bob")?.finding).toBe(stats[0]?.draft.fingerprint);
    const orders = result.findings.filter(({ draft }) => draft.location.value.includes("/orders/"));
    expect(new Set(orders.map(({ as, draft }) => `${as} ${draft.ruleId}`))).toEqual(new Set(["user alice access:field"]));
    // A person ruled the administrator out, so now it counts.
    expect(result.findings.some(({ as, draft }) => as === "user carol" && draft.location.value.includes("/v2/"))).toBe(true);
  });
});

describe("an address the crawl was handed", () => {
  it("does not count as linked, so a leak there is called what it is", async () => {
    const { base, reached, compare } = await setup();
    const order = { by: "bob", url: `${base}/orders/${ACCESS_USERS.alice.order}`, status: 200, contentType: "text/html", headers: {} };
    const rules = async (extra: Reached) => new Set((await compare({ reached: [...reached, extra] })).findings.filter(({ draft, as }) => as === "user bob" && draft.location.value === order.url).map(({ draft }) => draft.ruleId));
    expect(await rules({ ...order, handed: true })).toEqual(new Set(["access:object"]));
    expect(await rules(order)).toEqual(new Set(["access:field"]));
  });
});

describe("the access engine on the fixed copy", () => {
  it("reports nothing", async () => {
    const { app, compare } = await setup({ fixed: true });
    const result = await compare();
    expect(weaknesses(result)).toEqual([]);
    expect(result.findings.map(({ draft }) => `${draft.ruleId} ${draft.severity}`)).toEqual([`${GATED} info`]);
    expect(result.recordsCompared).toBeGreaterThan(8);
    expect(cell(result, "/files?doc={id}", "bob")?.outcome).toBe("withheld");
    expect(cell(result, "/admin/stats", "bob")?.outcome).toBe("refused");
    expect(app.planted).toMatchObject({ strangerReads: 0, jobRuns: 0, writes: 0 });
  });

  it("reports nothing either when a person has ruled readers out and the server refuses them", async () => {
    const { compare } = await setup({ fixed: true });
    const rules = ["/admin/users", "/admin/stats", "/orders/{id}"].flatMap((route) => [null, "alice", "bob"].map((subject): AccessRule => ({ route, subject, expected: "refuse" })));
    expect(weaknesses(await compare({ rules }))).toEqual([]);
  });
});

describe("what is not proof", () => {
  const A: Subject = { id: "a", label: "user A", role: "user", markers: ["Marlin Quay 4471"], username: "a-user", checkUrl: "http://t.test/me" };
  const B: Subject = { id: "b", label: "user B", role: "user", markers: [], username: "b-user", checkUrl: "http://t.test/me" };
  const N: Subject = { id: null, label: "Signed out", role: "", markers: [] };
  const run = (answer: (as: string | null, path: string, call: number) => string | Partial<Answer>, over: Partial<AccessInput> = {}) => {
    let call = 0;
    return compareAccess({
      baseUrl: "http://t.test/",
      subjects: [N, A, B],
      reached: [{ by: "a", url: "http://t.test/notes/7", status: 200, contentType: "text/html", headers: {} }],
      source: [],
      rules: [],
      inScope: () => true,
      ask: async (as, url) => {
        const got = answer(as, new URL(url).pathname, ++call);
        return { status: 200, body: "", contentType: "text/html", ...(typeof got === "string" ? { body: got } : got) };
      },
      ...over,
    });
  };
  const NOTE = "<p>Marlin Quay 4471</p>";

  it("is a 200 without the private text", async () => {
    const result = await run((as) => (as === "a" ? NOTE : "<p>You cannot see this note</p>"));
    expect(result.findings).toEqual([]);
    expect(cell(result, "/notes/{id}", "b")).toMatchObject({ outcome: "withheld", status: 200 });
  });
  it("is a text that shows once and not again", async () => {
    let shown = 0;
    const result = await run((as, path) => (as === "a" ? NOTE : path === "/notes/7" && as === "b" && shown++ === 0 ? NOTE : "no"));
    expect(result.findings).toEqual([]);
    expect(result.notes.join(" ")).toContain("came and went");
  });
  it("is a text that is on every page, on the public front page, or in the address itself", async () => {
    const everywhere = await run((_as, path) => (path === "/" || path === "/me" ? "hello" : NOTE));
    expect(everywhere.findings).toEqual([]);
    const front = await run((_as, path) => (path === "/me" ? "hello" : NOTE));
    expect(front.findings).toEqual([]);
    expect(front.notes[0]).toContain("public front page");
    const echo = await run((_as, path) => `<p>No results for ${decodeURIComponent(path)}</p>`, { reached: [{ by: "a", url: "http://t.test/find/Marlin%20Quay%204471", status: 200, contentType: "text/html", headers: {} }] });
    expect(echo.findings).toEqual([]);
  });
  it("is two identities that are one account", async () => {
    const result = await run((as) => (as === null ? "sign in" : NOTE));
    expect(result.findings).toEqual([]);
    expect(result.notes.join(" ")).toContain("look like the same account");
  });
  it("is an answer the proxy wrote, an error, or a session that ended", async () => {
    const blocked = await run((as) => (as === "a" ? NOTE : as === "b" ? { blocked: "denied", body: NOTE } : { status: 500 }));
    expect(blocked.findings).toEqual([]);
    expect(cell(blocked, "/notes/{id}", "b")?.outcome).toBe("untested");
    expect(cell(blocked, "/notes/{id}", null)?.outcome).toBe("untested");
    const ended = await run((as) => (as === "a" ? NOTE : { status: 403 }), { endedSessions: async () => ["b"] });
    expect(cell(ended, "/notes/{id}", "b")?.outcome).toBe("untested");
    expect(ended.notes.join(" ")).toContain("user B lost its session");
  });
  it("but the same text to a visitor, twice, with a clean control, is", async () => {
    const result = await run((as, path) => (path === "/notes/7" && as !== "b" ? NOTE : path === "/me" ? (as ?? "") : "nothing"));
    expect(result.findings).toMatchObject([{ as: null, draft: { ruleId: "access:object", severity: "high", cwe: "CWE-639" } }]);
    expect(result.findings[0]?.draft.description).toContain("a visitor who is not signed in");
  });
});

describe("the parts", () => {
  it("finds a marker however the app wrote it", () => {
    const marker = ["O'Neil & Søn 12"];
    for (const body of ["<p>O&#39;Neil &amp; Søn 12</p>", "<p>O&#x27;Neil &amp; S&#248;n 12</p>", '{"a":["O\\u0027Neil \\u0026 S\\u00f8n 12"]}', "x O'Neil & Søn 12 y"]) expect(markersIn(body, marker), body).toEqual(marker);
    expect(markersIn("O'Neil", marker)).toEqual([]);
  });
  it("finds identifiers in the path, the query and a header, and asks for one that does not exist", () => {
    const uuid = "3f1c2a90-5b7e-4d11-9a53-0c6d1e8f4a21";
    const request = { url: `http://t.test/shops/blue/orders/17?sort=asc&invoiceId=${uuid}`, headers: { "X-Account-Id": "AC-1", "x-requested-with": "x" } };
    const ids = identifiers(request, new Set());
    expect(ids.map((id) => `${id.where} ${id.at} ${id.kind}`)).toEqual(["path 3 integer", "query invoiceId uuid", "header x-account-id name"]);
    expect(routeOf(request.url, ids)).toBe("/shops/blue/orders/{id}?invoiceId={id}");
    expect(missingRequest(request, ids).headers["X-Account-Id"]).toBe("qaphela-no-such-record");
    expect(missingRequest(request, ids.slice(0, 1)).url).toContain("/orders/2147480017");
    expect(missingRequest({ url: "http://t.test/admin/users", headers: {} }, []).url).toBe("http://t.test/admin/qaphela-no-such-record");
    // The source knows that a word is a parameter, and that a fixed route is not.
    const source: SourceRoute[] = ["/shops/{name}", "/shops/new"].map((template) => ({ template, methods: ["GET"], file: "x", kind: "page" }));
    expect(identifiers({ url: "http://t.test/shops/blue", headers: {} }, new Set(), source)).toHaveLength(1);
    expect(identifiers({ url: "http://t.test/shops/new", headers: {} }, new Set(), source)).toHaveLength(0);
  });
  it("never asks for a route whose source changes something, and says why", async () => {
    const asked: string[] = [];
    const route = (template: string, changes?: string): SourceRoute => ({ template, methods: ["GET"], file: "x", kind: "page", ...(changes ? { changes } : {}) });
    const result = await compareAccess({
      baseUrl: "http://t.test/",
      subjects: [{ id: null, label: "Signed out", role: "", markers: [] }, { id: "a", label: "A", role: "user", markers: ["mine 123"], checkUrl: "http://t.test/me" }],
      reached: [],
      source: [route("/plain"), route("/welcome", "db.insert(trials) in lib/offers.ts")],
      rules: [],
      inScope: () => true,
      ask: async (_as, url) => {
        asked.push(new URL(url).pathname);
        return { status: 200, body: "<p>mine 123</p>", contentType: "text/html" };
      },
    });
    expect(asked).toContain("/plain");
    expect(asked).not.toContain("/welcome");
    expect(cell(result, "/welcome", "a")?.detail).toBe("Its source changes something when it is opened (db.insert(trials) in lib/offers.ts), so it was not opened.");
  });
  it("sees that a word names a record when two accounts' addresses differ only there", () => {
    expect(namedApart("http://t.test/files?doc=a-plan&v=1", "http://t.test/files?v=1&doc=b-plan")).toEqual(["a-plan", "b-plan"]);
    expect(namedApart("http://t.test/plans/a/x", "http://t.test/plans/b/x")).toEqual(["a", "b"]);
    expect(namedApart("http://t.test/plans/a?tab=1", "http://t.test/plans/b?tab=2")).toBeNull();
    expect(namedApart("http://t.test/plans/a", "http://t.test/plans/a/x")).toBeNull();
  });
  it("takes identifiers only from the objects that hold the owner's text", () => {
    expect(ownIds('{"items":[{"id":1,"note":"mine 123"},{"id":2,"note":"theirs"}],"id":9}', ["mine 123"])).toEqual(["1"]);
  });
  it("knows other roads to the same record", () => {
    expect(variantsOf("http://t.test/api/v2/orders/7")).toEqual(["http://t.test/api/v1/orders/7", "http://t.test/api/v3/orders/7", "http://t.test/api/v2/orders/7.json", "http://t.test/api/v2/orders/7/"]);
    expect(variantsOf("http://t.test/api/v1/orders/7.json")).toContain("http://t.test/api/v1/orders/7");
  });
  it("masks everything but the marker", () => {
    const { text, fields } = maskedBody('{"rows":[{"email":"x@y.z","note":"at mine 123 now","n":5},{"email":"q@y.z"}],"by x@y.z":1}', ["mine 123"]);
    expect(text).toContain("**** mine 123 ****");
    expect(text).not.toMatch(/y\.z|5/);
    expect(fields).toEqual(["rows[].note"]);
    expect(maskedBody("<p>Dave, mine 123, Heron</p>", ["mine 123"]).text).toBe("**** mine 123 ****");
  });
  it("compares wording, and reads a role", () => {
    expect(similarity("<p>Order list 12:01</p>", "<p>Order list 12:02</p>")).toBe(1);
    expect(similarity("<p>Hi</p><p>Served ab12cd9e</p>", "<p>Hi</p><p>Served 9ffe01ac</p>")).toBe(1);
    expect(similarity("a page about boats", "another thing entirely")).toBeLessThan(0.2);
    expect(["admin", "Site administrator", "super user", "support agent"].every(isElevated)).toBe(true);
    expect(["user", "customer", "viewer"].some(isElevated)).toBe(false);
  });
});

describe("the route inventory", () => {
  it("reads the Next.js trees", () => {
    const file = (path: string, text = "") => ({ path, text });
    const routes = nextRoutes([
      file("app/page.tsx"),
      file("app/(shop)/orders/[id]/page.tsx"),
      file("app/@modal/(.)orders/[id]/page.tsx"),
      file("app/_private/page.tsx"),
      file("app/docs/[[...slug]]/page.mdx"),
      file("app/api/orders/[id]/route.ts", "export async function GET() {}\nconst h = 1;\nexport { h as DELETE };"),
      file("app/orders/layout.tsx"),
      file("pages/_app.tsx"),
      file("pages/about/index.tsx"),
      file("pages/api/users/[id].ts", 'if (req.method === "GET") {}'),
      file("lib/app/page.tsx"),
      file("app/orders/page.test.tsx"),
    ]);
    expect(routes.map((r) => `${r.methods.join(",")} ${r.template}`)).toEqual(["GET /", "GET /about", "GET,DELETE /api/orders/{id}", "GET /api/users/{id}", "GET /docs/{slug}", "GET /orders/{id}"]);
    expect(nextRoutes([file("src/app/page.tsx"), file("src/app/a/page.tsx")], "/shop").map((r) => r.template)).toEqual(["/shop", "/shop/a"]);
    expect(nextBasePath('const c = { basePath: "/shop", x: 1 }')).toBe("/shop");
    expect(nextBasePath("basePath: process.env.BASE")).toBe("");
  });
  it("matches an address to a template, and knows a route that does something", () => {
    expect(matchesTemplate("/orders/{id}", "/orders/7")).toBe(true);
    expect(matchesTemplate("/orders/{id}", "/orders/7/lines")).toBe(false);
    for (const route of ["/api/cron/daily", "/api/sendReminders", "/jobs/{id}/run", "/api/webhooks/stripe"]) expect(looksLikeAction(route), route).toBe(true);
    for (const route of ["/api/orders/{id}", "/admin/users", "/api/reports/{id}/export"]) expect(looksLikeAction(route), route).toBe(false);
  });
});

describe("asking through the proxy", () => {
  it("is held to the scope and the guard, sets no identity header, and never shows the session", async () => {
    const { ask, base, log } = await setup();
    expect((await ask("alice", "http://localhost:1/x", {})).blocked).toBe("denied");
    expect((await ask("alice", `${base}/logout`, {})).blocked).toBe("denied");
    log.length = 0;
    // Somebody else's token, offered as a header, is not sent: who asks is decided by `as` alone.
    const bob = await ask("bob", `${base}/me`, { authorization: "Bearer x", cookie: "a=b", "x-forwarded-for": "1.2.3.4" });
    expect(bob.body).toContain(ACCESS_USERS.bob.note);
    expect((await ask(null, `${base}/me`, {})).status).toBe(302);
    expect(log.map((entry) => entry.identity)).toEqual(["user bob", undefined]);
  });
});
