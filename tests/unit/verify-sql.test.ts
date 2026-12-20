import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { crawledValue, judgeSql, LINES, MOST_SQL, planVerification, type Probe, type SqlAnswer, type SqlAsk, sqlAsks, sqlBase, sqlShape, verdictDraft } from "@/lib/engine/verify";
import { createSqlApp } from "../fixtures/sql-app.mjs";

type SqlProbe = Extract<Probe, { method: "sql" }>;
const probe = (url: string, param: string, base: string): SqlProbe => ({ method: "sql", fingerprint: "f", url, param, base, rule: "zap:40018" });
const numbers = (): [number, number] => [10_007, 99_991];

describe("SQL injection: what is tested again", () => {
  const found = (value: string, more: object = {}) => ({ fingerprint: "f", location: { kind: "url" as const, value, method: "GET", param: "category" }, rules: ["zap:40018"], signedInOnly: false, ...more });

  it("on a Deep scan, with the harmless start of what the scanner sent", () => {
    const plan = planVerification([found("http://shop.test/products?category=tea%27+AND+%271%27%3D%271%27+--+&page=2")], { scripts: true, numbers });
    expect(plan.probes).toEqual([{ method: "sql", fingerprint: "f", url: "http://shop.test/products?category=tea%27+AND+%271%27%3D%271%27+--+&page=2", param: "category", base: "tea", rule: "zap:40018" }]);
    expect(plan.left).toEqual([]);
  });

  it("every rule of ZAP for it, with its numbered forms", () => {
    for (const rule of ["zap:40018", "zap:40019", "zap:40020", "zap:40021", "zap:40022", "zap:40024", "zap:40027", "zap:40018-1"]) {
      expect(planVerification([{ ...found("http://shop.test/products?category=tea'"), rules: [rule] }], { scripts: true, numbers }).probes[0]?.method, rule).toBe("sql");
    }
    expect(LINES.filter((line) => line.method === "sql")).toHaveLength(1);
  });

  it("not on Standard, not for a form that is sent with POST, not signed in only, and not more than a handful", () => {
    const at = "http://shop.test/products?category=tea'";
    expect(planVerification([found(at)], { scripts: false, numbers })).toEqual({ probes: [], left: ["Not tested again: zap:40018 at /products. A condition is sent in a parameter on a Deep scan only."] });
    expect(planVerification([{ ...found(at), location: { kind: "url", value: "http://shop.test/products", method: "GET", param: "category" } }], { scripts: true, numbers }).left).toEqual(["Not tested again: zap:40018 at /products. The parameter the scanner used is not in the address, and this step only reads."]);
    expect(planVerification([{ ...found(at), location: { kind: "url", value: at, method: "POST", param: "category" } }], { scripts: true, numbers }).left).toEqual(["Not tested again: zap:40018 at /products was found with POST, and this step only reads."]);
    expect(planVerification([found(at, { signedInOnly: true })], { scripts: true, numbers }).probes).toEqual([]);
    const many = Array.from({ length: MOST_SQL + 3 }, (_, n) => ({ ...found(`http://shop.test/p${n}?category=tea'`), fingerprint: `f${String(n).padStart(2, "0")}` }));
    const plan = planVerification(many, { scripts: true, numbers });
    expect(plan.probes).toHaveLength(MOST_SQL);
    expect(plan.left).toHaveLength(3);
  });

  it("the value the page was crawled with comes first, and a scanner that sent only its own text is not followed into nothing", () => {
    const crawled = ["http://shop.test/products?category=tea", "http://shop.test/products?category=coffee&page=2", "http://shop.test/item?id=1", "http://other.test/products?category=zzz", "http://shop.test/products?category=a%27b", "not an address"];
    expect(crawledValue(crawled, "http://shop.test/products?category=%27", "category")).toBe("coffee");
    expect(crawledValue(crawled, "http://shop.test/item?id=%27", "id")).toBe("1");
    expect(crawledValue(crawled, "http://shop.test/echo?q=%27", "q")).toBeNull();
    expect(crawledValue(crawled, "not an address", "q")).toBeNull();
    const bare = found("http://shop.test/products?category=%27");
    expect(planVerification([bare], { scripts: true, numbers, crawled }).probes[0]).toMatchObject({ method: "sql", base: "coffee", url: "http://shop.test/products?category=%27" });
    expect(planVerification([bare], { scripts: true, numbers })).toEqual({ probes: [], left: ["Not tested again: zap:40018 at /products. No value of the parameter category is known that the page shows something for, and a condition added to nothing says nothing."] });
  });

  it("the start of a value is what a scanner added to", () => {
    expect(sqlBase("tea' AND '1'='1' -- ")).toBe("tea");
    expect(sqlBase("7 AND 1=1")).toBe("7");
    expect(sqlBase("a.b-c_d@e")).toBe("a.b-c_d@e");
    expect(sqlBase("' OR '1'='1")).toBe("");
    expect(sqlBase("")).toBe("");
  });
});

describe("SQL injection: what is asked", () => {
  it("the value alone, and with a condition that is true and one that is not, and nothing that reads or waits", () => {
    const asks = sqlAsks(probe("http://shop.test/products?category=x&page=2", "category", "tea")) ?? [];
    expect(asks.map((ask) => [ask.id, ask.value])).toEqual([
      ["plain", "tea"],
      ["text-true", "tea' AND '1'='1"],
      ["text-false", "tea' AND '1'='2"],
    ]);
    expect(asks.every((ask) => new URL(ask.url).searchParams.get("page") === "2")).toBe(true);
    for (const ask of sqlAsks(probe("http://shop.test/item?id=x", "id", "7")) ?? []) {
      expect(ask.value, ask.id).not.toMatch(/select|union|sleep|delay|benchmark|waitfor|drop|insert|update|delete|;|--|#/i);
    }
  });

  it("a number is also tried as a number", () => {
    expect((sqlAsks(probe("http://shop.test/item?id=x", "id", "7")) ?? []).map((ask) => ask.value)).toEqual(["7", "7' AND '1'='1", "7' AND '1'='2", "7 AND 1=1", "7 AND 1=2"]);
    expect(sqlAsks(probe("http://shop.test/item", "id", "7"))).toBeNull();
    expect(sqlAsks(probe("not an address", "id", "7"))).toBeNull();
  });
});

describe("SQL injection: an answer without its own echo", () => {
  it("the value is taken out wherever the page shows it again, however it is written", () => {
    const sent = "tea' AND '1'='1";
    const shown = (text: string) => sqlShape({ status: 200, body: `<p>Results for ${text}</p><ul><li>Assam</li></ul>` }, sent);
    const bare = "200\n<p>Results for </p><ul><li>Assam</li></ul>";
    for (const text of [sent, "tea&#39; AND &#39;1&#39;=&#39;1", "tea&#x27; AND &#x27;1&#x27;=&#x27;1", "tea&apos; AND &apos;1&apos;=&apos;1", encodeURIComponent(sent), "tea'+AND+'1'='1"]) expect(shown(text), text).toBe(bare);
    expect(sqlShape({ status: 500, body: "x" }, "")).toBe("500\nx");
  });
});

describe("SQL injection: judged against a real database", () => {
  const apps = { open: createSqlApp(), fixed: createSqlApp({ fixed: true }) };
  const base = { open: "", fixed: "" };
  beforeAll(async () => {
    for (const name of ["open", "fixed"] as const) {
      await new Promise<void>((resolve) => apps[name].server.listen(0, "127.0.0.1", resolve));
      base[name] = `http://127.0.0.1:${(apps[name].server.address() as AddressInfo).port}`;
    }
  });
  afterAll(() => {
    for (const app of Object.values(apps)) {
      app.server.closeAllConnections();
      app.server.close();
    }
  });

  /** As the step does it: every value once, then every value once more. */
  async function run(one: SqlProbe) {
    const asks = sqlAsks(one) ?? [];
    const get = async (ask: SqlAsk): Promise<SqlAnswer> => {
      const answer = await fetch(ask.url);
      return { status: answer.status, body: await answer.text() };
    };
    const first: SqlAnswer[] = [];
    for (const ask of asks) first.push(await get(ask));
    const answers = new Map<SqlAsk["id"], [SqlAnswer, SqlAnswer]>();
    for (const [index, ask] of asks.entries()) answers.set(ask.id, [first[index] as SqlAnswer, await get(ask)]);
    return { verdict: judgeSql(one, asks, answers), asks };
  }

  it("a text in quotes that the database works out is verified", async () => {
    const { verdict } = await run(probe(`${base.open}/products?category=tea'`, "category", "tea"));
    expect(verdict.verification).toBe("verified");
    expect(verdict.reason).toBe("Verified by a second method: the parameter category is worked out by the database. With a condition that is always true the page stayed the same, and with one that is never true it changed, twice each.");
    expect(verdict.evidence.join("\n")).toContain("Added to the value: ' AND '1'='1 gave the page of the value alone, and ' AND '1'='2 gave another page.");
    // No name of a product is in what is kept.
    expect(verdict.evidence.join("\n")).not.toMatch(/Assam|Sencha|Arabica/);
  });

  it("a number that the database works out is verified, as a number", async () => {
    const { verdict } = await run(probe(`${base.open}/item?id=1 AND 1=1`, "id", "1"));
    expect(verdict.verification).toBe("verified");
    expect(verdict.evidence.join("\n")).toContain("Added to the value:  AND 1=1 gave the page of the value alone, and  AND 1=2 gave another page.");
  });

  it("the repaired copy, and a page that only shows what it was asked: could not tell, and never refuted", async () => {
    for (const one of [probe(`${base.fixed}/products?category=tea'`, "category", "tea"), probe(`${base.fixed}/item?id=1`, "id", "1"), probe(`${base.open}/echo?q=tea'`, "q", "tea")]) {
      const { verdict } = await run(one);
      expect(verdict.verification, one.url).toBeUndefined();
      expect(verdict.reason, one.url).toBe("A second method could not tell: a condition that is always true and one that is never true made no difference to the page that this step can see. The scanner may have found it by an error message or by a delay, which this step does not repeat.");
    }
  });

  it("a page that is never the same twice: could not tell", async () => {
    const { verdict } = await run(probe(`${base.open}/clock?q=tea'`, "q", "tea"));
    expect(verdict.verification).toBeUndefined();
    expect(verdict.reason).toContain("the page was not the same when it was asked for twice with the same value");
  });

  it("nothing but reads was sent, and no statement that could change a row", () => {
    const all = [...apps.open.opened, ...apps.fixed.opened];
    expect(all.length).toBeGreaterThan(20);
    expect(all.every((line) => line.startsWith("GET "))).toBe(true);
    expect(all.join("\n")).not.toMatch(/select|union|drop|insert|update|delete|sleep/i);
  });
});

describe("SQL injection: what cannot be judged, and what is stored", () => {
  const one = probe("http://shop.test/products?category=tea'", "category", "tea");
  const asks = sqlAsks(one) ?? [];
  const page = (body: string, status = 200): SqlAnswer => ({ status, body });

  it("a request that the proxy refused, or that got no answer: could not tell", () => {
    const answers = new Map<SqlAsk["id"], [SqlAnswer, SqlAnswer]>(asks.map((ask) => [ask.id, [page("a"), ask.id === "text-false" ? { status: 0, body: "", blocked: "the request budget of this scan is used up" } : page("a")]]));
    expect(judgeSql(one, asks, answers)).toMatchObject({ reason: "A second method could not tell: the request budget of this scan is used up." });
    expect(judgeSql(one, asks, new Map()).verification).toBeUndefined();
  });

  it("an error for both conditions says nothing", () => {
    const answers = new Map<SqlAsk["id"], [SqlAnswer, SqlAnswer]>([["plain", [page("rows"), page("rows")]], ["text-true", [page("error", 500), page("error", 500)]], ["text-false", [page("error", 500), page("error", 500)]]]);
    expect(judgeSql(one, asks, answers).verification).toBeUndefined();
  });

  it("a difference that does not repeat says nothing", () => {
    const answers = new Map<SqlAsk["id"], [SqlAnswer, SqlAnswer]>([["plain", [page("rows"), page("rows")]], ["text-true", [page("rows"), page("rows")]], ["text-false", [page("none"), page("rows")]]]);
    expect(judgeSql(one, asks, answers).verification).toBeUndefined();
  });

  it("the verdict is stored as the verifier's own observation, under its own rule", () => {
    const stored = { fingerprint: "f", title: "SQL Injection", category: "injection" as const, cwe: "CWE-89", severity: "high" as const, severityReasons: [], confidence: "medium" as const, location: { kind: "url" as const, value: one.url, method: "GET", param: "category" }, description: "", remediation: "", references: [] };
    const draft = verdictDraft(stored, one, { verification: "verified", reason: "r", evidence: ["e"] });
    expect(draft).toMatchObject({ tool: "verifier", ruleId: "verifier:conditions", verification: "verified", seenAs: null, title: "SQL Injection" });
  });
});
