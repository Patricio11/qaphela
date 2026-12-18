import { describe, expect, it } from "vitest";
import { isCard, isIban, isSaId, type Kind, luhn, maskSensitive, sensitiveIn, sensitiveValues } from "@/lib/engine/sensitive";
import { addressesOf, checkExposure, countable, type ExposureInput, fingerprintOf, MOST_ADDRESSES, readable, routeFor, RULE } from "@/lib/runners/exposure";
import { planFor } from "@/lib/scan/plan";
import type { ObservationDraft } from "@/lib/engine/types";
import { maskAnswer, maskSeen, seenPattern } from "@/lib/scan/clean-draft";
import { createStepLogger, type ScanContext, type StepLogger } from "@/lib/scan/steps";
import { cleanAnswer, cleanBody } from "@/lib/traffic/clean";
import { createExposureApp } from "../fixtures/exposure-app.mjs";

const BASE = "http://harbour.test";
const PATHS: [string, string][] = [
  ["/", "text/html"],
  ["/about", "text/html"],
  ["/api/products", "application/json"],
  ["/api/staff", "application/json"],
  ["/api/customers", "application/json"],
  ["/api/customers/2", "application/json"],
  ["/export/orders", "text/csv"],
  ["/debug/status", "application/json"],
];
const REACHED = PATHS.map(([path, contentType]) => ({ url: `${BASE}${path}`, contentType }));

async function run(mode: "open" | "fixed", over: Partial<ExposureInput> = {}) {
  const app = createExposureApp(mode);
  const asked: string[] = [];
  const result = await checkExposure({
    baseUrl: `${BASE}/`,
    reached: REACHED,
    source: [],
    rules: [],
    ask: async (url) => {
      asked.push(url);
      const got = app.answer(new URL(url).pathname);
      return { status: got.status, contentType: got.headers["content-type"] ?? "", body: got.body };
    },
    ...over,
  });
  const by = Object.fromEntries(result.drafts.map((one) => [new URL(one.location.value).pathname, one]));
  return { ...result, urls: asked, app, by, found: Object.keys(by).sort() };
}
const kindsOf = (text: string) => Object.fromEntries(sensitiveIn(text).map((one) => [one.kind, one.count]));

describe("a value counts by its form and its check digit", () => {
  it("knows the check of Luhn", () => {
    expect(luhn("79927398713")).toBe(true);
    expect(luhn("79927398714")).toBe(false);
    expect(luhn("7992739871a")).toBe(false);
  });

  it("takes an identity number only with a date that exists, the two fixed digits and the check digit", () => {
    expect(isSaId("8001015009087")).toBe(true);
    // The check digit.
    expect(isSaId("8001015009086")).toBe(false);
    // The thirteenth month, and the thirty-first of April.
    expect(isSaId("8013015009082")).toBe(false);
    expect(luhn("8004315009088")).toBe(true);
    expect(isSaId("8004315009088")).toBe(false);
    // The citizenship digit, and the digit that was 8 or 9.
    expect(luhn("8001015009582")).toBe(true);
    expect(isSaId("8001015009582")).toBe(false);
    expect(luhn("8001015009079")).toBe(true);
    expect(isSaId("8001015009079")).toBe(false);
    expect(isSaId("800101500908")).toBe(false);
  });

  it("takes a card number only with the start of a scheme and the check digit", () => {
    expect(isCard("4539578763621486")).toBe(true);
    expect(isCard("4539578763621487")).toBe(false);
    expect(isCard("378282246310005")).toBe(true);
    // The check digit fits, the start is no scheme's.
    expect(luhn("9539578763621485")).toBe(true);
    expect(isCard("9539578763621485")).toBe(false);
    // Thirteen digits are left to the identity number.
    expect(isCard("4222222222222")).toBe(false);
  });

  it("takes an IBAN only with its check", () => {
    expect(isIban("GB82 WEST 1234 5698 7654 32")).toBe(true);
    expect(isIban("GB83WEST12345698765432")).toBe(false);
    expect(isIban("DE89370400440532013000")).toBe(true);
    expect(isIban("GB82")).toBe(false);
  });
});

describe("what a text holds", () => {
  it("counts different values, not how often one is written", () => {
    expect(kindsOf("a@harbour.example, A@harbour.example and b@harbour.example")).toEqual({ email: 2 });
  });

  it("finds the kinds that have a form wherever they stand", () => {
    const text = `<p>4539 5787 6362 1486</p> id 8001015009087, GB82 WEST 1234 5698 7654 32, $2y$10$${"a".repeat(53)} sk_live_${"a1".repeat(8)} 10.0.3.14 /var/www/site/app.php`;
    expect(kindsOf(text)).toEqual({ "password-hash": 1, key: 1, card: 1, "id-number": 1, iban: 1, internal: 2 });
  });

  it("does not take a number inside a longer one, a version, a bar code or the name of a picture", () => {
    expect(kindsOf("order 98001015009087 and 80010150090871")).toEqual({});
    expect(kindsOf("45395787636214861")).toEqual({});
    expect(kindsOf("94539578763621486")).toEqual({});
    expect(kindsOf("1.4539578763621486 and 4539578763621486.5 and 8001015009087.25")).toEqual({});
    // A full stop ends a sentence.
    expect(kindsOf("Card 4539578763621486. Number 8001015009087.")).toEqual({ card: 1, "id-number": 1 });
    expect(kindsOf('{"barcode":"6001234567891","at":1701234567890}')).toEqual({});
    expect(kindsOf('<img src="logo@2x.png"> <img src="mark@3x.webp">')).toEqual({});
    expect(kindsOf("version 8.8.8.8 and 172.15.0.1 and 11.0.0.1")).toEqual({});
  });

  it("takes a phone number, a bank account and a date of birth only in a field named for one", () => {
    expect(kindsOf('{"name":"A","phone":"+27 82 555 0100","account_number":"1234567890","date_of_birth":"1990-04-12"}')).toEqual({ "bank-account": 1, phone: 1, "birth-date": 1 });
    expect(kindsOf('{"name":"A","note":"+27 82 555 0100","total":"1234567890","made":"1990-04-12"}')).toEqual({});
    // A field named for one, with something else in it.
    expect(kindsOf('{"name":"A","phone":"ask at the desk","accountNumber":"none","dob":"unknown"}')).toEqual({});
  });

  it("takes a date of birth only beside a name", () => {
    expect(kindsOf('{"date_of_birth":"1990-04-12"}')).toEqual({});
    expect(kindsOf('{"surname":"A","dob":"12/04/1990"}')).toEqual({ "birth-date": 1 });
  });

  it("takes a password in a field named for one, and not one that is hidden or empty", () => {
    expect(kindsOf('{"password":"hunter2hunter2"}')).toEqual({ password: 1 });
    expect(kindsOf('{"userPassword":"hunter2hunter2"}')).toEqual({ password: 1 });
    expect(kindsOf('{"password":"********"}')).toEqual({});
    expect(kindsOf('{"password":""}')).toEqual({});
    expect(kindsOf('{"password_hint":"hunter2hunter2","passwordless":"yes-it-is"}')).toEqual({});
  });

  it("reads a table as text by the names of its columns", () => {
    const seen = sensitiveIn("name;phone;card\nA;082 555 0100;4539578763621486\nB;082 555 0101;378282246310005\n");
    expect(seen).toEqual([
      { kind: "card", count: 2, fields: ["card"] },
      { kind: "phone", count: 2, fields: ["phone"] },
    ]);
  });

  it("gives the names of the fields and never a value", () => {
    const app = createExposureApp("open");
    const seen = sensitiveIn(app.answer("/api/customers").body);
    expect(seen).toEqual([
      { kind: "id-number", count: 5, fields: ["id_number"] },
      { kind: "iban", count: 5, fields: ["iban"] },
      { kind: "bank-account", count: 5, fields: ["account_number"] },
      { kind: "email", count: 5, fields: ["email"] },
      { kind: "phone", count: 5, fields: ["phone"] },
      { kind: "birth-date", count: 5, fields: ["date_of_birth"] },
    ]);
    for (const value of app.values) expect(JSON.stringify(seen)).not.toContain(value);
  });

  it("does not show the name of a field that is not a plain name", () => {
    expect(sensitiveIn('{"a@b.example <x>":"c@harbour.example"}')[0]?.fields).toEqual([]);
  });
});

describe("what counts", () => {
  const seen = (kind: Parameters<typeof countable>[0][number]["kind"], count: number) => ({ kind, count, fields: [] });

  it("takes a credential at once", () => {
    expect(countable([seen("password-hash", 1)])).toHaveLength(1);
    expect(countable([seen("key", 1)])).toHaveLength(1);
    expect(countable([seen("password", 1)])).toHaveLength(1);
  });

  it("takes anything else from three different values on", () => {
    expect(countable([seen("email", 2), seen("card", 2), seen("internal", 2)])).toEqual([]);
    expect(countable([seen("email", 3), seen("internal", 2)]).map((one) => one.kind)).toEqual(["email"]);
    expect(countable([seen("internal", 3)])).toHaveLength(1);
  });

  it("takes one record that says three different things about a person", () => {
    expect(countable([seen("email", 1), seen("phone", 1)])).toEqual([]);
    expect(countable([seen("email", 1), seen("phone", 1), seen("id-number", 1)]).map((one) => one.kind)).toEqual(["email", "phone", "id-number"]);
    // Where a server stands is nothing about a person.
    expect(countable([seen("email", 1), seen("phone", 1), seen("internal", 1)])).toEqual([]);
  });
});

describe("which addresses are asked", () => {
  it("leaves out what cannot hold a record", () => {
    for (const type of ["image/png", "font/woff2", "application/javascript", "text/css", "application/pdf", "application/zip", "application/octet-stream", "video/mp4"]) expect(readable(type), type).toBe(false);
    for (const type of ["text/html; charset=utf-8", "application/json", "text/csv", "text/plain", "application/xml", ""]) expect(readable(type), type).toBe(true);
  });

  it("asks one address for each route, an API first, and never another origin", () => {
    const got = addressesOf(
      [
        { url: `${BASE}/orders/8`, contentType: "text/html" },
        { url: `${BASE}/orders/7`, contentType: "text/html" },
        { url: `${BASE}/api/orders/7`, contentType: "application/json" },
        { url: `${BASE}/app.js`, contentType: "application/javascript" },
        { url: "http://elsewhere.test/api/users", contentType: "application/json" },
        { url: "not an address", contentType: "text/html" },
      ],
      `${BASE}/`,
    );
    expect(got).toEqual([
      { route: "/api/orders/{id}", url: `${BASE}/api/orders/7` },
      { route: "/orders/{id}", url: `${BASE}/orders/7` },
    ]);
  });

  it("asks an answer of an API before a page, whatever their names", () => {
    const got = addressesOf(
      [
        { url: `${BASE}/a/list`, contentType: "text/html" },
        { url: `${BASE}/z/list`, contentType: "application/json" },
      ],
      `${BASE}/`,
    );
    expect(got.map((one) => one.route)).toEqual(["/z/list", "/a/list"]);
  });

  it("names a route as the access table does", () => {
    expect(routeFor(`${BASE}/api/customers/2`)).toBe("/api/customers/{id}");
    expect(routeFor(`${BASE}/api/customers`)).toBe("/api/customers");
  });

  it("asks sixty routes at most, and says so", async () => {
    const reached = Array.from({ length: MOST_ADDRESSES + 5 }, (_, i) => ({ url: `${BASE}/page-${String(i).padStart(3, "0")}`, contentType: "text/html" }));
    const got = await run("open", { reached });
    expect(got.urls).toHaveLength(MOST_ADDRESSES);
    expect(got.asked).toBe(MOST_ADDRESSES);
    expect(got.notes).toEqual([`A visitor reached ${MOST_ADDRESSES + 5} routes during the crawl. The first ${MOST_ADDRESSES} were looked at.`]);
  });
});

describe("on the open copy", () => {
  it("finds the five routes that hand out too much, and not the others", async () => {
    const got = await run("open");
    expect(got.found).toEqual(["/api/customers", "/api/customers/2", "/api/staff", "/debug/status", "/export/orders"]);
    expect(got.requests).toBe(REACHED.length);
    expect(got.asked).toBe(REACHED.length);
    expect(got.notes).toEqual([]);
  });

  it("asks every address once, as the crawl found it, and for no other record", async () => {
    const got = await run("open");
    expect([...got.urls].sort()).toEqual(REACHED.map((one) => one.url).sort());
  });

  it("says what it is, how bad, and that nobody has decided", async () => {
    const { by } = await run("open");
    expect(by["/api/customers"]).toMatchObject({
      tool: "exposure",
      ruleId: RULE,
      severity: "high",
      confidence: "low",
      category: "info_leak",
      cwe: "CWE-200",
      title: "A visitor who is not signed in is handed financial and personal information. Is it meant to be public?",
      location: { kind: "url", value: `${BASE}/api/customers`, method: "GET" },
    });
    expect(by["/api/customers"]?.severityReasons[1]).toBe("Nobody has said whether a visitor may have this, so the confidence is low. Say it in the access table of the target: then the next scan knows.");
    expect(by["/api/customers"]?.description).toContain("with 5 South African identity numbers, 5 IBANs, 5 bank account numbers, 5 email addresses, 5 phone numbers and 5 dates of birth beside a name.");
    expect(by["/debug/status"]).toMatchObject({ severity: "high", title: "A visitor who is not signed in is handed credential and internal information. Is it meant to be public?" });
    expect(by["/debug/status"]?.description).toContain("with 1 password hash, 1 key or token of a service and 3 internal addresses or paths of a server.");
    expect(by["/export/orders"]).toMatchObject({ severity: "high" });
    expect(by["/export/orders"]?.description).toContain("with 4 card numbers, 4 email addresses and 4 phone numbers.");
    // Email addresses alone: Medium.
    expect(by["/api/staff"]).toMatchObject({ severity: "medium", confidence: "low", title: "A visitor who is not signed in is handed personal information. Is it meant to be public?" });
    // One record that says six things about a person.
    expect(by["/api/customers/2"]?.description).toContain("with 1 South African identity number, 1 IBAN, 1 bank account number, 1 email address, 1 phone number and 1 date of birth beside a name.");
  });

  it("keeps the kinds, the counts and the names of the fields, and no value", async () => {
    const got = await run("open");
    expect(got.by["/api/customers"]?.evidence).toEqual({
      kind: "text",
      text: [
        `GET ${BASE}/api/customers`,
        "Status: 200",
        "Signed in: no",
        "In the answer: 5 South African identity numbers, 5 IBANs, 5 bank account numbers, 5 email addresses, 5 phone numbers and 5 dates of birth beside a name",
        "South African identity numbers: in the fields id_number",
        "IBANs: in the fields iban",
        "bank account numbers: in the fields account_number",
        "email addresses: in the fields email",
        "phone numbers: in the fields phone",
        "dates of birth beside a name: in the fields date_of_birth",
        "Values: not kept",
      ].join("\n"),
    });
    const stored = JSON.stringify([got.drafts, got.exposed, got.notes]);
    for (const value of [...got.app.values, ...got.app.customers.map((c) => c.date_of_birth), ...got.app.staff.map((s) => s.email), got.app.hash, got.app.key, "10.0.3.14", "/var/www"]) expect(stored).not.toContain(value);
  });

  it("files a finding under its route, so another record of the same kind is the same finding", async () => {
    const first = await run("open");
    const other = await run("open", { reached: [{ url: `${BASE}/api/customers/3`, contentType: "application/json" }] });
    expect(other.found).toEqual(["/api/customers/3"]);
    expect(other.by["/api/customers/3"]?.fingerprint).toBe(first.by["/api/customers/2"]?.fingerprint);
    expect(first.by["/api/customers/2"]?.fingerprint).toBe(fingerprintOf(BASE, "/api/customers/{id}"));
    expect(first.by["/api/customers/2"]?.fingerprint).not.toBe(first.by["/api/customers"]?.fingerprint);
  });

  it("gives a line for the access table for each route", async () => {
    const got = await run("open");
    const line = got.exposed.find((one) => one.route === "/api/customers/{id}");
    expect(line).toMatchObject({ url: `${BASE}/api/customers/2`, status: 200, expected: null, finding: got.by["/api/customers/2"]?.fingerprint });
    expect(line?.detail).toBe("The answer holds 1 South African identity number, 1 IBAN, 1 bank account number, 1 email address, 1 phone number and 1 date of birth beside a name.");
    expect(got.exposed.map((one) => one.route).sort()).toEqual(["/api/customers", "/api/customers/{id}", "/api/staff", "/debug/status", "/export/orders"]);
  });
});

describe("whether it is meant to be public", () => {
  it("has no finding where a person said a visitor may open it, and says so", async () => {
    const got = await run("open", { rules: [{ route: "/api/staff", expected: "allow" }] });
    expect(got.found).not.toContain("/api/staff");
    expect(got.found).toHaveLength(4);
    expect(got.exposed.find((one) => one.route === "/api/staff")).toMatchObject({ expected: "allow", finding: null, detail: "The answer holds 3 email addresses. A person said a visitor may open this." });
    expect(got.notes).toEqual(["1 route hands a visitor such information, and a person has said that a visitor may open it: /api/staff. No finding."]);
  });

  it("is sure where a person said a visitor must not open it", async () => {
    const { by } = await run("open", { rules: [{ route: "/api/customers", expected: "refuse" }] });
    expect(by["/api/customers"]).toMatchObject({ confidence: "high", severity: "high", title: "A visitor who is not signed in is handed financial and personal information" });
    expect(by["/api/customers"]?.severityReasons[1]).toBe("A person decided that a visitor must not open this address, and it opens.");
    // The decision is for that route and no other.
    expect(by["/api/customers/2"]).toMatchObject({ confidence: "low" });
  });

  it("is sure where a visitor may open it but must not see private values", async () => {
    const { by } = await run("open", { rules: [{ route: "/api/customers/{id}", expected: "limited" }] });
    expect(by["/api/customers/2"]).toMatchObject({ confidence: "high" });
    expect(by["/api/customers/2"]?.severityReasons[1]).toBe("A person decided that a visitor may open this address but must not see private values, and they are in the answer.");
  });

  it("is the same finding before and after the decision", async () => {
    const before = await run("open");
    const after = await run("open", { rules: [{ route: "/api/customers", expected: "refuse" }] });
    expect(after.by["/api/customers"]?.fingerprint).toBe(before.by["/api/customers"]?.fingerprint);
  });
});

describe("how bad it is", () => {
  const only = async (body: string) => (await run("open", { reached: [{ url: `${BASE}/x`, contentType: "text/plain" }], ask: async () => ({ status: 200, contentType: "text/plain", body }) })).drafts[0]?.severity;

  it("is High for identity numbers alone, Medium for email addresses alone, Low for where servers stand", async () => {
    expect(await only("8001015009087 8101015009085 8201015009083")).toBe("high");
    expect(await only("a@harbour.example b@harbour.example c@harbour.example")).toBe("medium");
    expect(await only("10.0.3.14 10.0.3.15 10.0.3.16")).toBe("low");
  });
});

describe("on the fixed copy", () => {
  it("finds only the list that is public on purpose, and nothing once a person has said so", async () => {
    expect((await run("fixed")).found).toEqual(["/api/staff"]);
    const decided = await run("fixed", { rules: [{ route: "/api/staff", expected: "allow" }] });
    expect(decided.drafts).toEqual([]);
    expect(decided.requests).toBe(REACHED.length);
  });
});

describe("what does not count", () => {
  const one = (answer: Awaited<ReturnType<ExposureInput["ask"]>>) => run("open", { reached: [{ url: `${BASE}/api/customers`, contentType: "application/json" }], ask: async () => answer });
  const body = createExposureApp("open").answer("/api/customers").body;

  it("is an answer that says no, whatever is in it", async () => {
    for (const status of [401, 403, 404, 302, 500]) expect((await one({ status, contentType: "application/json", body })).drafts, String(status)).toEqual([]);
    expect((await one({ status: 200, contentType: "application/json", body })).drafts).toHaveLength(1);
  });

  it("is an answer that is not the target's, and that is said", async () => {
    const got = await one({ status: 200, contentType: "application/json", body, blocked: "refused by the proxy" });
    expect(got.drafts).toEqual([]);
    expect(got.notes).toEqual(["1 of the 1 requests were not answered by the target: the proxy refused them, or nothing came back. What they would have shown is not known."]);
  });

  it("is an answer that is a file now, where the crawl got a page", async () => {
    expect((await one({ status: 200, contentType: "application/octet-stream", body })).drafts).toEqual([]);
  });

  it("is the query of the address, which is not shown", async () => {
    const got = await run("open", { reached: [{ url: `${BASE}/api/customers?page=2`, contentType: "application/json" }] });
    expect(got.drafts[0]?.location).toEqual({ kind: "url", value: `${BASE}/api/customers`, method: "GET" });
    expect(JSON.stringify(got.drafts)).not.toContain("page=2");
  });

  it("says when only the first part of an answer was read", async () => {
    const got = await one({ status: 200, contentType: "application/json", body, truncated: true });
    expect(got.drafts[0]?.description).toContain("with at least 5 South African identity numbers,");
    expect(got.drafts[0]?.description).toContain("Only the first part of the answer was read, so there may be more.");
    expect(got.notes).toEqual(["1 of the answers was longer than what is read of one. What comes after the first part was not looked at."]);
  });
});

describe("an answer that is stored", () => {
  it("loses every value of a customer, and keeps the names of the fields", () => {
    const app = createExposureApp("open");
    for (const [path, type] of PATHS) {
      const stored = cleanAnswer(app.answer(path).body, type);
      for (const value of app.values) expect(stored, `${path} ${value}`).not.toContain(value);
      for (const customer of app.customers) expect(stored, path).not.toContain(customer.date_of_birth);
    }
    const stored = cleanAnswer(app.answer("/api/customers").body, "application/json");
    expect(stored).toContain('"name":"Thandi Mokoena","email":"****@harbour.example","phone":"****","id_number":"****","date_of_birth":"****","account_number":"****","iban":"****"');
    expect(cleanAnswer(app.answer("/export/orders").body, "text/csv")).toContain("Thandi Mokoena,****@harbour.example,****,****");
    expect(cleanAnswer(app.answer("/debug/status").body, "application/json")).toContain('"password_hash":"****"');
  });

  it("keeps the method of a hash where its field does not say what it is", () => {
    expect(maskSensitive(`{"h":"$2y$10$${"a".repeat(53)}","g":"$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo"}`)).toBe('{"h":"$2y$****","g":"$argon2id$****"}');
  });

  it("leaves what is not sensitive as it was", () => {
    const text = '{"id":7,"name":"Rope","barcode":"6001234567891","price":101.5,"at":1701234567890,"img":"logo@2x.png","phone":"ask at the desk"}';
    expect(maskSensitive(text)).toBe(text);
    expect(cleanAnswer("<p>Hello, world</p>\n<p>1, 2, 3</p>", "text/html")).toBe("<p>Hello, world</p>\n<p>1, 2, 3</p>");
  });

  it("is safe to run twice", () => {
    const app = createExposureApp("open");
    for (const [path, type] of PATHS) {
      const once = cleanAnswer(app.answer(path).body, type);
      expect(cleanAnswer(once, type), path).toBe(once);
    }
  });

  it("does not halve a value where the answer is cut", () => {
    const card = "4539578763621486";
    const stored = cleanAnswer(`${"x".repeat(16 * 1024 - 8)} ${card} `, "text/plain");
    expect(stored).not.toContain(card.slice(0, 6));
  });

  it("leaves a request that is stored as it was: only an answer is masked", () => {
    expect(cleanBody('{"email":"a@harbour.example"}', "application/json")).toBe('{"email":"a@harbour.example"}');
  });
});

describe("an answer that a finding of any tool quotes", () => {
  const draft = (response: string, highlight?: string) => ({ evidence: { kind: "http", request: "GET /api/customers HTTP/1.1", response, ...(highlight === undefined ? {} : { highlight }) } }) as ObservationDraft;
  const answerOf = (one: ObservationDraft) => (one.evidence.kind === "http" ? one.evidence : null);

  it("loses every value of a customer", () => {
    const app = createExposureApp("open");
    const stored = JSON.stringify(maskAnswer(draft(`HTTP/1.1 200 OK\ncontent-type: application/json\n\n${app.answer("/api/customers").body}`)));
    for (const value of app.values) expect(stored).not.toContain(value);
    expect(stored).toContain("Thandi Mokoena");
  });

  it("keeps the text the finding points at, and masks around it", () => {
    const got = answerOf(maskAnswer(draft("x-powered-by: Harbour 1.2\n\na@harbour.example and 4539578763621486", "x-powered-by: Harbour 1.2")));
    expect(got).toMatchObject({ response: "x-powered-by: Harbour 1.2\n\n****@harbour.example and ****", highlight: "x-powered-by: Harbour 1.2" });
  });

  it("does not keep the text the finding points at when that is such a value itself", () => {
    const got = answerOf(maskAnswer(draft("card 4539578763621486 here", "4539578763621486")));
    expect(got).toMatchObject({ response: "card **** here", highlight: "****" });
  });

  it("leaves the request and every other kind of proof as it is", () => {
    const text = { evidence: { kind: "text", text: "a@harbour.example" } } as ObservationDraft;
    expect(maskAnswer(text)).toBe(text);
    const asked = { evidence: { kind: "http", request: "GET /?mail=a@harbour.example", response: "ok" } } as ObservationDraft;
    expect(answerOf(maskAnswer(asked))?.request).toBe("GET /?mail=a@harbour.example");
  });
});

describe("a value the scan saw in an answer, in the words of a finding", () => {
  const app = createExposureApp("open");
  const seen = new Map([...sensitiveValues(app.answer("/api/customers").body), ...sensitiveValues(app.answer("/export/orders").body), ...sensitiveValues(app.answer("/debug/status").body)]);
  const account = app.customers[0]!.account_number;
  const mail = app.customers[0]!.email;
  const finding = (tool: string, text: string): ObservationDraft => ({ tool, title: text, description: text, severityReasons: [text], evidence: { kind: "text", text } }) as ObservationDraft;

  it("knows the values as they are written, with their kind", () => {
    expect(seen.get(account)).toBe("bank-account");
    expect(seen.get(app.customers[0]!.phone)).toBe("phone");
    expect(seen.get(app.customers[0]!.id_number)).toBe("id-number");
    expect(seen.get(app.orders[0]!.card)).toBe("card");
    expect(seen.get(mail)).toBe("email");
    expect(seen.get("10.0.3.14")).toBe("internal");
    // As it is written, not as it is counted.
    expect([...sensitiveValues("card 4539 5787 6362 1486.")]).toEqual([["4539 5787 6362 1486", "card"]]);
  });

  it("is taken out of the title, the description, the reasons and the proof", () => {
    const got = maskSeen(finding("zap", `A timestamp was disclosed: ${account}, which evaluates to 2017.`), seen);
    expect(JSON.stringify(got)).not.toContain(account);
    expect(got.title).toBe("A timestamp was disclosed: ****, which evaluates to 2017.");
    expect(got.description).toBe(got.title);
    expect(got.severityReasons).toEqual([got.title]);
    expect(got.evidence).toEqual({ kind: "text", text: got.title });
  });

  it("is taken out of a quoted request and answer, and of the text the finding points at", () => {
    const http = { ...finding("nuclei", "x"), evidence: { kind: "http", request: `GET /?a=${account}`, response: `acc ${account}`, highlight: account } } as ObservationDraft;
    expect(maskSeen(http, seen).evidence).toEqual({ kind: "http", request: "GET /?a=****", response: "acc ****", highlight: "****" });
  });

  it("is left where it is part of a longer number", () => {
    const text = `id 9${account} and ${account}7`;
    expect(maskSeen(finding("zap", text), seen).description).toBe(text);
  });

  it("is left when it is short, or says where a server stands", () => {
    const few = new Map<string, Kind>([["123456", "bank-account"], ["10.0.3.14", "internal"]]);
    const text = "port 123456 at 10.0.3.14";
    expect(maskSeen(finding("zap", text), few).description).toBe(text);
  });

  it("takes an email address out of what another tool writes, and not out of our own steps, which name an identity by it", () => {
    expect(maskSeen(finding("zap", `Seen: ${mail}`), seen).description).toBe("Seen: ****");
    expect(maskSeen(finding("nuclei", `Seen: ${mail}`), seen).description).toBe("Seen: ****");
    expect(maskSeen(finding("access", `${mail} opened it`), seen).description).toBe(`${mail} opened it`);
    // Anything else goes, whatever the tool.
    expect(maskSeen(finding("access", `account ${account}`), seen).description).toBe("account ****");
  });

  it("takes the longer value first, where one is the start of another", () => {
    const two = new Map<string, Kind>([["12345678", "bank-account"], ["12345678-90", "bank-account"]]);
    expect(maskSeen(finding("zap", "a 12345678-90 b"), two).description).toBe("a **** b");
  });

  it("reads a value with signs of a pattern in it as plain text", () => {
    const odd = new Map<string, Kind>([["+27 (82) 555.0100", "phone"]]);
    expect(maskSeen(finding("zap", "call +27 (82) 555.0100 or +27 (82) 555x0100"), odd).description).toBe("call **** or +27 (82) 555x0100");
  });
});

describe("what a tool prints, before it is logged", () => {
  const logged = async (feed: (logger: StepLogger) => void, also?: (line: string) => string) => {
    const rows: { stream: string; line: string }[] = [];
    const ctx = { db: { insert: () => ({ values: async (batch: typeof rows) => void rows.push(...batch) }) }, clock: { now: () => new Date(0) }, scanId: "s", projectId: "p" } as unknown as ScanContext;
    const logger = createStepLogger(ctx, "step", also);
    feed(logger);
    await logger.flush();
    return rows.map((row) => `${row.stream}: ${row.line}`);
  };
  // As a scanner quotes an answer inside its own report: the quotes of the answer are escaped.
  const quoted = String.raw`{"response-body": "[{\"email\":\"a@harbour.example\",\"phone\":\"+27 82 555 0100\",\"id_number\":\"8001015009087\"}]"}`;

  it("loses the values that have a form, on both streams of the tool", async () => {
    const lines = await logged((logger) => {
      logger.sink("stdout", quoted);
      logger.sink("stderr", "card 4539578763621486");
    });
    expect(lines).toEqual([String.raw`stdout: {"response-body": "[{\"email\":\"****@harbour.example\",\"phone\":\"+27 82 555 0100\",\"id_number\":\"****\"}]"}`, "stderr: card ****"]);
  });

  it("loses the values the scan saw, which have no form of their own", async () => {
    const all = seenPattern(new Map<string, Kind>([["+27 82 555 0100", "phone"]]), true);
    const lines = await logged((logger) => logger.sink("stdout", quoted), (line) => line.replace(all!, "****"));
    expect(lines[0]).toContain(String.raw`\"phone\":\"****\"`);
  });

  it("leaves a line of Qaphela itself, which names an identity by its label", async () => {
    const lines = await logged((logger) => logger.system("alice@harbour.example: signed in"), () => "never");
    expect(lines).toEqual(["system: alice@harbour.example: signed in"]);
  });

  it("still loses a key, on every stream", async () => {
    const lines = await logged((logger) => {
      logger.system("key sk_live_abcdefghijklmnop");
      logger.sink("stdout", "key sk_live_abcdefghijklmnop");
    });
    expect(lines).toEqual(["system: key sk_live_****", "stdout: key sk_live_****"]);
  });
});

describe("the plan", () => {
  it("has the step on Standard and Deep, before the headers, and not on Recon", () => {
    expect(planFor("recon").map((one) => one.tool)).not.toContain("exposure");
    for (const profile of ["standard", "deep"] as const) {
      const plan = planFor(profile).map((one) => one.tool);
      expect(plan.indexOf("exposure")).toBe(plan.indexOf("headers") - 1);
      expect(plan.filter((tool) => tool === "exposure")).toHaveLength(1);
    }
  });
});
