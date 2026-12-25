import type http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { type AccessInput, type AccessResult, compareAccess, type Reached, type Subject } from "@/lib/engine/access";
import { fieldSet, listedIds, recordsLookAlike, shapeOf } from "@/lib/engine/access-parts";
import { type IdentityConfig, IdentitySession } from "@/scanner-images/egress-proxy/identity";
import { createEgressProxy, createSender, signInWay, DENIED_HEADER, type EgressServer, type ProxyConfig, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import { testLedger } from "./write-setup";
import { createRecordApp, RECORD_USERS } from "../fixtures/record-app.mjs";

/**
 * Record-level access control where the detail endpoints carry no profile text, so ownership has to be
 * worked out from the scan (a list that named the id, or a link only one account's pages held) and
 * never from a marker. The real fixture runs behind the real proxy with two identities signed in, as a
 * scan would. The fixed copy must stay silent.
 */

const open: http.Server[] = [];
afterEach(() => {
  for (const server of open.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
});

/** The app, the real proxy in front of it with the two people signed in, and a small crawl as each of them. */
async function setup(options: { fixed?: boolean } = {}) {
  const probe = createRecordApp(0, options);
  const port = await new Promise<number>((resolve) => probe.listen(0, "127.0.0.1", () => resolve((probe.address() as AddressInfo).port)));
  open.push(probe);
  const base = `http://localhost:${port}`;
  const config: ProxyConfig = { allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" }, methods: ["GET", "HEAD", "OPTIONS"] };
  const log: ProxyLogEntry[] = [];
  const doors = new Map<string | null, EgressServer>([[null, createEgressProxy(config, (entry) => log.push(entry))]]);
  const subjects: Subject[] = [{ id: null, label: "Signed out", role: "", markers: [] }];
  for (const [name, user] of Object.entries(RECORD_USERS)) {
    const identity: IdentityConfig = { id: name, label: `user ${name}`, origin: base, kind: "json", loginPath: "/api/login", usernameField: "email", passwordField: "password", username: name, checkPath: "/me", secret: user.password };
    const session = new IdentitySession(identity, createSender(config, identity, () => {}, undefined, signInWay(identity, testLedger().gate)), () => 0);
    await session.start();
    doors.set(name, createEgressProxy(config, (entry) => log.push(entry), undefined, { session }));
    // No private text: ownership must be worked out from the scan.
    subjects.push({ id: name, label: identity.label, role: "user", markers: [], username: name, checkUrl: `${base}/me` });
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
  }
  const compare = (over: Partial<AccessInput> = {}) => compareAccess({ baseUrl: `${base}/`, subjects, reached, source: [], rules: [], inScope: (url) => url.startsWith(base), ask, ...over });
  return { app: probe, base, subjects, reached, ask, compare, log };
}

const found = (result: AccessResult) =>
  [...new Set(result.findings.map(({ draft }) => `${draft.ruleId} ${new URL(draft.location.value).pathname.replace(/\d{2,}/g, "{id}")}`))].sort();

describe("the record engine on the vulnerable copy", () => {
  it("proves a cross-account read where no private text is in the answer, and finds the sequential ids", async () => {
    const { app, compare, log } = await setup();
    const result = await compare();
    expect(found(result)).toEqual(["access:object /api/cards/{id}", "access:object /api/orders/{id}", "access:sequential-id /api/orders/{id}"]);
    // The owner was worked out, not proven by a marker, so the object reads are medium confidence and not verified.
    const objects = result.findings.filter(({ draft }) => draft.ruleId === "access:object");
    expect(objects.length).toBeGreaterThanOrEqual(2);
    for (const { draft } of objects) {
      expect(draft).toMatchObject({ severity: "medium", confidence: "medium" });
      expect(draft.verification).toBeUndefined();
    }
    expect(objects.find(({ draft }) => draft.location.value.includes("/orders/"))?.draft.description).toContain("listed only in");
    expect(objects.find(({ draft }) => draft.location.value.includes("/cards/"))?.draft.description).toContain("pages linked to it");

    // The sequential finding is a low amplifier with the adjacent read as evidence.
    const seq = result.findings.find(({ draft }) => draft.ruleId === "access:sequential-id")?.draft;
    expect(seq).toMatchObject({ severity: "low", cwe: "CWE-639" });
    expect(seq?.description).toContain("sequential numbers");

    // Records were compared without a marker, so the count is no longer zero.
    expect(result.structuralCompared).toBeGreaterThanOrEqual(2);
    expect(result.sequential).toBe(1);
    // The routes of those records are named, so a result without a finding can be checked too.
    const where = result.notes.find((note) => note.startsWith("They are at")) ?? "";
    expect(where).toContain("/api/orders/{id} (");
    expect(where).toContain("/api/cards/{id} (");
    // Nothing read the real customer's record, and no request was anything but a read.
    expect(app.planted.strangerReads).toBe(0);
    expect(log.every((entry) => entry.method === "GET")).toBe(true);
  });

  it("keeps only field names and the masked shape as evidence, never a value of the record", async () => {
    const { compare } = await setup();
    const { findings } = await compare();
    const everything = JSON.stringify(findings);
    for (const value of ["visa", "paid", "active", "120", "USD"]) expect(everything).not.toContain(value);
    const card = findings.find(({ draft }) => draft.location.value.includes("/cards/"))?.draft;
    const response = card?.evidence.kind === "http" ? card.evidence.response : "";
    expect(response).toContain("card");
    expect(response).toContain("brand");
    expect(response).toContain("No value of the record was stored");
  });
});

describe("the record engine on the fixed copy", () => {
  it("reports nothing, and still compares the records it worked out", async () => {
    const { app, compare } = await setup({ fixed: true });
    const result = await compare();
    expect(result.findings).toEqual([]);
    expect(result.structuralCompared).toBeGreaterThanOrEqual(2);
    expect(result.sequential).toBe(0);
    expect(app.planted.strangerReads).toBe(0);
  });
});

describe("the parts for ownership without a private text", () => {
  it("reads the identifiers a list names, and keeps no other value", () => {
    const body = '{"orders":[{"id":5001,"amount":120,"status":"open"},{"id":5002,"ref":"ab-9"}],"page":1}';
    expect(listedIds(body).map((one) => `${one.value} ${one.kind}`).sort()).toEqual(["5001 integer", "5002 integer", "ab-9 name"]);
    expect(listedIds("<html>not json</html>")).toEqual([]);
    // A field that only ends in the letters is no identifier.
    expect(listedIds('{"rows":[{"order_id":7,"paid":120,"valid":1,"void":0,"userId":4412}]}').map((one) => one.value).sort()).toEqual(["4412", "7"]);
  });
  it("keeps the shape and field names of an answer, and no value", () => {
    const { text, fields } = shapeOf('{"id":5001,"amount":120,"customer":{"name":"Dana Reef","city":"Quay"},"tags":["a","b","c"]}');
    expect(fields).toEqual(["id", "amount", "customer", "customer.name", "customer.city", "tags"]);
    expect(text).not.toMatch(/Dana|Reef|Quay|120|5001/);
    expect(text).toContain("more, not kept");
    expect(shapeOf("<p>hello</p>").fields).toEqual([]);
    expect(shapeOf('{"refunded":true}').text).not.toContain("true");
  });
  it("says two answers are the same kind of record by their fields, and different records by their wording", () => {
    expect(recordsLookAlike('{"id":1,"amount":5,"status":"paid"}', '{"id":2,"amount":9,"status":"open"}')).toBe(true);
    expect(recordsLookAlike('{"id":1,"amount":5}', '{"error":"not found"}')).toBe(false);
    expect(recordsLookAlike("<h1>Order 1</h1><p>paid</p>", "<h1>Order 2</h1><p>paid</p>")).toBe(true);
    expect(recordsLookAlike("<h1>Order</h1>", "<p>This file is not yours</p>")).toBe(false);
    expect(fieldSet('{"a":1,"b":2}')).toEqual(["a", "b"]);
  });
});

describe("what the record engine does not treat as a cross-account read", () => {
  const A: Subject = { id: "a", label: "user A", role: "user", markers: [], username: "a-user", checkUrl: "http://t.test/me" };
  const B: Subject = { id: "b", label: "user B", role: "user", markers: [], username: "b-user", checkUrl: "http://t.test/me" };
  const N: Subject = { id: null, label: "Signed out", role: "", markers: [] };
  const RECORD = '{"id":%,"amount":0,"status":"x"}';
  const run = (answer: (as: string | null, path: string) => string | { status: number; body?: string }) => {
    return compareAccess({
      baseUrl: "http://t.test/",
      subjects: [N, A, B],
      // A's list names order 10; the dashboard links to A's card 20.
      reached: [
        { by: "a", url: "http://t.test/api/orders", status: 200, contentType: "application/json", headers: {} },
        { by: "b", url: "http://t.test/api/orders", status: 200, contentType: "application/json", headers: {} },
        { by: "a", url: "http://t.test/api/cards/20", status: 200, contentType: "application/json", headers: {} },
      ],
      source: [],
      rules: [],
      inScope: () => true,
      ask: async (as, url) => {
        const got = answer(as, new URL(url).pathname);
        return typeof got === "string" ? { status: 200, body: got, contentType: "application/json" } : { status: got.status, body: got.body ?? "", contentType: "application/json" };
      },
    });
  };
  const orderList = (id: number) => `{"orders":[{"id":${id}}]}`;
  const record = (id: string) => RECORD.replace("%", id);

  it("is a detail whose identifier is in more than one account's list: ownership is not exclusive, so nothing is claimed", async () => {
    const result = await run((as, path) => {
      // Order 10 is in both lists, so it belongs to no one account. Everyone can read it, but that is not proof of a leak.
      if (path === "/api/orders") return `{"orders":[{"id":10},{"id":${as === "a" ? 11 : 12}}]}`;
      if (/^\/api\/orders\/(10|11|12)$/.test(path)) return record(path.split("/").at(-1) ?? "");
      return { status: 404, body: '{"error":"no"}' };
    });
    expect(result.findings.filter(({ draft }) => draft.location.value.includes("/orders/10")).length).toBe(0);
  });

  it("is a detail refused to the other account: the check holds", async () => {
    const result = await run((as, path) => {
      if (path === "/api/orders") return as === "a" ? orderList(10) : orderList(11);
      if (path === "/api/orders/10") return as === "a" ? record("10") : { status: 403, body: '{"error":"no"}' };
      return { status: 404, body: '{"error":"no"}' };
    });
    expect(result.findings).toEqual([]);
    expect(result.structuralCompared).toBeGreaterThanOrEqual(1);
  });

  it("is a detail refused with a page that answers 200: no read, and no sequential identifier either", async () => {
    const records: Record<string, string> = { "10": '{"id":10,"amount":5,"state":"paid","currency":"USD"}', "11": '{"id":11,"amount":9,"state":"shipped","currency":"EUR"}' };
    const result = await run((as, path) => {
      if (as === null) return { status: 401 };
      if (path === "/api/orders") return orderList(as === "a" ? 10 : 11);
      const id = path.split("/").at(-1) ?? "";
      if (!path.startsWith("/api/orders/") || !records[id]) return { status: 404, body: '{"error":"no"}' };
      return (id === "10") === (as === "a") ? (records[id] as string) : '{"message":"This order belongs to another account"}';
    });
    expect(result.findings).toEqual([]);
    expect(result.sequential).toBe(0);
  });
});

describe("a per-account list page is not one account's record", () => {
  // The real false positive on the payment portal: /{section}/index list pages (transactions, payouts),
  // filtered to the signed-in account's own organisation, were mistaken for one account's private record
  // because a menu named the section as a slug and the two large HTML pages shared a template.
  const A: Subject = { id: "a", label: "user A", role: "user", markers: [], username: "a-user", checkUrl: "http://t.test/me" };
  const B: Subject = { id: "b", label: "user B", role: "user", markers: [], username: "b-user", checkUrl: "http://t.test/me" };
  const N: Subject = { id: null, label: "Signed out", role: "", markers: [] };
  const page = (org: string) => `<!doctype html><html><head><title>Payments</title></head><body><nav>Dashboard Payments Payouts Reports Settings</nav><table><thead><tr><th>Reference</th><th>Amount</th><th>Status</th></tr></thead><tbody><tr><td>ref for org ${org}</td><td>100</td><td>paid</td></tr></tbody></table></body></html>`;
  it("is not reported as a cross-account read, even if a menu named the section as a slug", async () => {
    const result = await compareAccess({
      baseUrl: "http://t.test/",
      subjects: [N, A, B],
      // Both accounts reach the same section pages; only A reached the menu that names the sections.
      reached: [
        { by: "a", url: "http://t.test/api/menu", status: 200, contentType: "application/json", headers: {} },
        { by: "a", url: "http://t.test/payments/index", status: 200, contentType: "text/html", headers: {} },
        { by: "b", url: "http://t.test/payments/index", status: 200, contentType: "text/html", headers: {} },
        { by: "a", url: "http://t.test/payouts/index", status: 200, contentType: "text/html", headers: {} },
        { by: "b", url: "http://t.test/payouts/index", status: 200, contentType: "text/html", headers: {} },
      ],
      source: [],
      rules: [],
      inScope: () => true,
      ask: async (as, url) => {
        const path = new URL(url).pathname;
        if (path === "/api/menu") return { status: 200, body: '{"items":[{"slug":"payments"},{"slug":"payouts"},{"slug":"reports"}]}', contentType: "application/json" };
        if (path === "/payments/index" || path === "/payouts/index") return as === null ? { status: 302, body: "", contentType: "text/html" } : { status: 200, body: page(as), contentType: "text/html" };
        return { status: 404, body: "<p>Nothing here</p>", contentType: "text/html" };
      },
    });
    expect(result.findings.filter(({ draft }) => draft.ruleId === "access:object")).toEqual([]);
    // Both pages are about money and turn a visitor away: that is listed once, for information, and is no weakness.
    expect(result.findings.map(({ draft }) => `${draft.ruleId} ${draft.severity}`)).toEqual(["access:sensitive-route-gated info"]);
  });
});

describe("one address that a crawl wrote in two ways", () => {
  it("is one route, whether the brackets of a parameter name are encoded or not", async () => {
    const A: Subject = { id: "a", label: "user A", role: "user", markers: [], username: "a-user", checkUrl: "http://t.test/me" };
    const N: Subject = { id: null, label: "Signed out", role: "", markers: [] };
    const result = await compareAccess({
      baseUrl: "http://t.test/",
      subjects: [N, A],
      reached: ["/people?Query%5Bteam%5D=red", "/people?Query[team]=red"].map((path) => ({ by: "a", url: `http://t.test${path}`, status: 200, contentType: "text/html", headers: {} })),
      source: [],
      rules: [],
      inScope: () => true,
      ask: async (as, url) => (as === "a" && new URL(url).pathname === "/people" && new URL(url).searchParams.get("Query[team]") === "red" ? { status: 200, body: "<h1>The people of the red team</h1>", contentType: "text/html" } : { status: 404, body: "<p>Nothing here</p>", contentType: "text/html" }),
    });
    expect(result.rows.filter((row) => row.route.startsWith("/people")).length).toBe(1);
  });

  it("is one route when a page of the target encoded the brackets once more", async () => {
    const A: Subject = { id: "a", label: "user A", role: "user", markers: [], username: "a-user", checkUrl: "http://t.test/me" };
    const N: Subject = { id: null, label: "Signed out", role: "", markers: [] };
    const asked: string[] = [];
    const result = await compareAccess({
      baseUrl: "http://t.test/",
      subjects: [N, A],
      reached: ["/people?Query%5Bteam_id%5D=71", "/people?Query%255Bteam_id%255D=71", "/people?Query[team_id]=71"].map((path) => ({ by: "a", url: `http://t.test${path}`, status: 200, contentType: "text/html", headers: {} })),
      source: [],
      rules: [],
      inScope: () => true,
      ask: async (as, url) => {
        asked.push(url);
        return as === "a" && new URL(url).pathname === "/people" && new URL(url).searchParams.get("Query[team_id]") === "71" ? { status: 200, body: "<h1>The people of the red team</h1>", contentType: "text/html" } : { status: 404, body: "<p>Nothing here</p>", contentType: "text/html" };
      },
    });
    expect(result.rows.filter((row) => row.route.startsWith("/people")).map((row) => row.route)).toEqual(["/people?Query[team_id]={id}"]);
    // The name that no parameter of the target has is not asked for.
    expect(asked.filter((url) => url.includes("%25"))).toEqual([]);
  });
});

describe("two sections that each account's crawl reached one of", () => {
  const A: Subject = { id: "a", label: "user A", role: "user", markers: ["Avery Stone"], username: "a-user", checkUrl: "http://t.test/me" };
  const B: Subject = { id: "b", label: "user B", role: "user", markers: ["Blake Rivers"], username: "b-user", checkUrl: "http://t.test/me" };
  const N: Subject = { id: null, label: "Signed out", role: "", markers: [] };
  const names: Record<string, string> = { a: "Avery Stone", b: "Blake Rivers" };
  const run = (reached: [string, string][], ask: (as: string, path: string) => string | null) =>
    compareAccess({
      baseUrl: "http://t.test/",
      subjects: [N, A, B],
      reached: reached.map(([by, path]) => ({ by, url: `http://t.test${path}`, status: 200, contentType: "text/html", headers: {} })),
      source: [],
      rules: [],
      inScope: () => true,
      ask: async (as, url) => {
        const body = as === null ? null : ask(as, new URL(url).pathname);
        return body === null ? { status: 404, body: "<p>Nothing here</p>", contentType: "text/html" } : { status: 200, body, contentType: "text/html" };
      },
    });

  it("are two routes: a page that greets every account by name is no record of one", async () => {
    // The site map keeps an address once, so each section is known from one crawl only.
    const result = await run([["a", "/user/index"], ["b", "/webhook/index"]], (as, path) => (path === "/user/index" || path === "/webhook/index" ? `<p>Signed in as ${names[as]}</p><h1>The list at ${path}</h1>` : null));
    expect(result.rows.map((row) => row.route).filter((route) => route.endsWith("/index")).sort()).toEqual(["/user/index", "/webhook/index"]);
  });

  it("are one route where each address is a record of its account alone", async () => {
    const result = await run([["a", "/profile/avery"], ["b", "/profile/blake"]], (as, path) => (path === `/profile/${as === "a" ? "avery" : "blake"}` ? `<h1>${names[as]}</h1>` : null));
    expect(result.rows.map((row) => row.route).filter((route) => route.startsWith("/profile"))).toEqual(["/profile/{id}"]);
  });
});

describe("a visitor who is sent to the sign-in page", () => {
  const A: Subject = { id: "a", label: "user A", role: "user", markers: [], username: "a-user", checkUrl: "http://t.test/me" };
  const B: Subject = { id: "b", label: "user B", role: "user", markers: [], username: "b-user", checkUrl: "http://t.test/me" };
  const N: Subject = { id: null, label: "Signed out", role: "", markers: [] };
  const cards: Record<string, string> = { "20": '{"card":20,"brand":"visa","state":"active"}', "31": '{"card":31,"brand":"mastercard","state":"frozen"}' };
  const run = (visitor: { status: number; body?: string }) =>
    compareAccess({
      baseUrl: "http://t.test/",
      subjects: [N, A, B],
      reached: [
        { by: "a", url: "http://t.test/api/cards/20", status: 200, contentType: "application/json", headers: {} },
        { by: "b", url: "http://t.test/api/cards/31", status: 200, contentType: "application/json", headers: {} },
      ],
      source: [],
      rules: [],
      inScope: () => true,
      ask: async (as, url) => {
        const id = new URL(url).pathname.split("/").at(-1) ?? "";
        if (as === null) return { status: visitor.status, body: visitor.body ?? "", contentType: "text/html" };
        return cards[id] ? { status: 200, body: cards[id] as string, contentType: "application/json" } : { status: 404, body: '{"error":"no"}', contentType: "application/json" };
      },
    });

  it("counts as refused when the answer is a redirect, so a record any account can read is found", async () => {
    const result = await run({ status: 302 });
    expect(result.findings.map(({ draft }) => draft.ruleId)).toEqual(["access:object", "access:object"]);
  });
  it("counts as refused when the answer is a page that asks for a password", async () => {
    const result = await run({ status: 200, body: '<form><input name="u"><input type="password" name="p"></form>' });
    expect(result.findings.map(({ draft }) => draft.ruleId)).toEqual(["access:object", "access:object"]);
  });
});

describe("an application with more routes in its source than a small table holds", () => {
  const origin = "http://big.test";
  const subjects: Subject[] = [
    { id: null, label: "Signed out", role: "", markers: [] },
    { id: "a", label: "user a", role: "user", markers: [], username: "a", checkUrl: `${origin}/me` },
  ];
  const ask: AccessInput["ask"] = async (as, url) => {
    const path = new URL(url).pathname;
    if (path === "/" || path === "/me") return { status: 200, body: `<html><body><h1>Welcome${as ? " back" : ""}</h1></body></html>`, contentType: "text/html" };
    const section = /^\/(?:section|payouts)\/(\w+)$/.exec(path)?.[1];
    if (!section) return { status: 404, body: "<html><body>Nothing here</body></html>", contentType: "text/html" };
    if (as === null) return { status: 401, body: "<html><body>Sign in first</body></html>", contentType: "text/html" };
    return { status: 200, body: `<html><body><h1>Section ${section}</h1><p>The figures of section ${section}, one line for each of its ${section.length} parts.</p></body></html>`, contentType: "text/html" };
  };
  const reached: Reached[] = [{ by: "a", url: `${origin}/`, status: 200, contentType: "text/html", headers: {} }];
  const route = (template: string) => ({ template, methods: ["GET"], file: "app/sections.php", kind: "handler" as const });
  const compare = (source: AccessInput["source"]) => compareAccess({ baseUrl: `${origin}/`, subjects, reached, source, rules: [], inScope: (url) => url.startsWith(origin), ask });

  it("asks for every route that no link leads to, where 300 was the end before", async () => {
    const result = await compare(Array.from({ length: 450 }, (_, i) => route(`/section/s${i}`)));
    const rows = result.rows.filter((row) => row.route.startsWith("/section/"));
    expect(rows).toHaveLength(450);
    expect(rows.every((row) => row.cells.find((cell) => cell.subject === "a")?.status === 200)).toBe(true);
    expect(result.notes.join(" ")).not.toContain("left out");
  });

  it("names what it leaves out, and a route that moves money is not among it", async () => {
    const result = await compare([...Array.from({ length: 1100 }, (_, i) => route(`/section/s${i}`)), route("/payouts/history1"), route("/payouts/history2"), { ...route("/section/stock"), changes: "$stock->save in app/sections.php" }]);
    const routes = result.rows.map((row) => row.route);
    expect(routes).toContain("/payouts/history1");
    expect(routes).toContain("/payouts/history2");
    const note = result.notes.find((one) => one.includes("left out")) ?? "";
    expect(note).toContain("the table holds 1000. The first of them: /section/s");
    expect(note).not.toContain("/payouts/");
    // A route that is not opened, because its source changes something, is listed while there is room, and counted where there is none.
    expect(result.notes.join(" ")).toContain("1 route(s) of the source that were not opened are not listed: the table holds 1000.");
  });
});
