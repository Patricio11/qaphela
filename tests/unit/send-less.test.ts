import http from "node:http";
import net, { type AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import { IMAGES } from "@/lib/docker/images";
import { FAMILIES_FOR, NUCLEI_FAMILIES } from "@/lib/runners/nuclei-families";
import { selectTemplates } from "@/lib/runners/nuclei-reviewed";
import { chooseByTechnology, FAMILIES, familyOfTags, type Seen, signOf } from "@/lib/runners/nuclei-technology";
import { BUDGET_MAX, BUDGET_MIN, BUDGET_SKIP, budgetFor, DEFAULT_BUDGET, readBudget, SENDS_NOTHING } from "@/lib/scan/budget";
import { stepsFor } from "@/lib/scan/plan";
import { summariseEgress } from "@/lib/scan/run-scan";
import { refusalKind, refusedSentence } from "@/lib/scan/tool-env";
import { validateTarget } from "@/lib/targets/validate";
import { BUDGET_REFUSED, createBudget, createEgressProxy, createTcpRelay, DENIED_HEADER, type ProxyConfig, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import { testLedger } from "./write-setup";

/** Send less (ROADMAP, Phase 5): nuclei's templates chosen by what the scan saw, and a limit on the requests of one scan. */

const seen = (over: Partial<Seen> = {}): Seen => ({ technologies: [], headers: {}, urls: [], ...over });
const family = (name: string) => FAMILIES.find((one) => one.name === name)!;

describe("the family of a template", () => {
  it("is the product its tags name", () => {
    expect(familyOfTags(["wordpress", "wp-plugin", "exposure"])?.name).toBe("wordpress");
    expect(familyOfTags(["misconfig", "aem", "adobe"])?.name).toBe("aem");
  });
  it("is none for a template about no product of the table", () => {
    expect(familyOfTags(["exposure", "config", "springboot"])).toBeNull();
    expect(familyOfTags([])).toBeNull();
  });
  it("is none for a flaw that is known to be exploited, whatever product it names", () => {
    expect(familyOfTags(["cve", "microsoft", "sharepoint", "kev"])).toBeNull();
  });
  it("is none for a template that fits two products", () => {
    expect(familyOfTags(["wordpress", "drupal"])).toBeNull();
  });
});

describe("the sign of a product", () => {
  it("is a technology that httpx named, with its version or without", () => {
    expect(signOf(family("wordpress"), seen({ technologies: ["PHP", "WordPress:6.2"] }))).toBe("httpx named WordPress 6.2");
    expect(signOf(family("sharepoint"), seen({ technologies: ["Microsoft SharePoint"] }))).toBe("httpx named Microsoft SharePoint");
  });
  it("is a header of the answer", () => {
    expect(signOf(family("wordpress"), seen({ headers: { link: '<http://shop.test/wp-json/>; rel="https://api.w.org/"' } }))).toBe("the header link");
    expect(signOf(family("drupal"), seen({ headers: { "x-generator": "Drupal 10 (https://www.drupal.org)" } }))).toBe("the header x-generator");
  });
  it("is an address the crawl came to", () => {
    expect(signOf(family("wordpress"), seen({ urls: ["http://shop.test/", "http://shop.test/wp-content/themes/a/style.css?ver=2"] }))).toBe("the address /wp-content/themes/a/style.css?ver=2");
    expect(signOf(family("joomla"), seen({ urls: ["http://shop.test/index.php?option=com_content&view=article"] }))).toContain("option=com_content");
    expect(signOf(family("aem"), seen({ urls: ["http://shop.test/etc.clientlibs/site/main.css"] }))).not.toBeNull();
  });
  it("is nothing on an application of another kind, and nothing in a name that only looks alike", () => {
    const express = seen({ technologies: ["Express", "Node.js"], headers: { "x-powered-by": "Express", link: "</style.css>; rel=preload" }, urls: ["http://shop.test/", "http://shop.test/api/products?q=wp", "not an address"] });
    for (const one of FAMILIES) expect(signOf(one, express)).toBeNull();
    expect(signOf(family("drupal"), seen({ technologies: ["Drupalgeddon scanner"] }))).toBeNull();
    expect(signOf(family("wordpress"), seen({ urls: ["http://shop.test/blog/my-wp-content-plan"] }))).toBeNull();
  });
});

describe("the choice of templates", () => {
  const file = (name: string) => ({ path: `/opt/nuclei-templates/http/${name}.yaml` });
  const lists = { wordpress: [file("wp-a").path, file("wp-b").path, file("not-reviewed").path], drupal: [file("drupal-a").path] };
  const all = [file("env-file"), file("wp-a"), file("wp-b"), file("drupal-a")];
  it("leaves out the templates of a product the scan saw no sign of, and says of which", () => {
    const choice = chooseByTechnology(all, seen({ technologies: ["Express"] }), lists);
    expect(choice.run).toEqual([file("env-file")]);
    expect(choice.skipped).toEqual([{ label: "WordPress", templates: 2 }, { label: "Drupal", templates: 1 }]);
    expect(choice.found).toEqual([]);
  });
  it("runs the templates of a product it saw, and says by what sign", () => {
    const choice = chooseByTechnology(all, seen({ technologies: ["WordPress"] }), lists);
    expect(choice.run).toEqual([file("env-file"), file("wp-a"), file("wp-b")]);
    expect(choice.found).toEqual([{ label: "WordPress", templates: 2, sign: "httpx named WordPress" }]);
    expect(choice.skipped).toEqual([{ label: "Drupal", templates: 1 }]);
  });
  it("runs everything when nothing is known of the target", () => {
    expect(chooseByTechnology(all, null, lists)).toEqual({ run: all, skipped: [], found: [] });
  });
  it("runs a template that is in no list", () => {
    expect(chooseByTechnology(all, seen(), {}).run).toEqual(all);
  });
});

describe("the list of families that was written from the image", () => {
  it("is of the image that scans run, and of the families of the table", () => {
    expect(FAMILIES_FOR.image).toBe(IMAGES.nuclei.ref);
    expect(Object.keys(NUCLEI_FAMILIES).sort()).toEqual(FAMILIES.map((one) => one.name).sort());
  });
  it("has each template once", () => {
    const paths = Object.values(NUCLEI_FAMILIES).flat();
    expect(new Set(paths).size).toBe(paths.length);
    expect(paths.every((path) => path.startsWith("/opt/nuclei-templates/http/") && path.endsWith(".yaml"))).toBe(true);
  });
  it("takes templates from a Standard scan of an Express app, and none from a Deep one", () => {
    const scope = { origins: [{ host: "shop.example", port: 443 }], pathPrefixes: ["/"] };
    const standard = selectTemplates("standard", scope).templates;
    const choice = chooseByTechnology(standard, seen({ technologies: ["Express"] }));
    const left = choice.skipped.reduce((sum, one) => sum + one.templates, 0);
    expect(left).toBeGreaterThan(50);
    expect(choice.run.length).toBe(standard.length - left);
    // Nothing known to be exploited is among what was left out.
    const out = new Set(standard.filter((one) => !choice.run.includes(one)).map((one) => one.path));
    expect([...out].filter((path) => path.includes("/http/cves/"))).toEqual([]);
  });
});

const listen = (server: net.Server) => new Promise<number>((resolve) => server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)));
const get = (proxyPort: number, url: string, method = "GET") =>
  new Promise<{ status: number; own: string | undefined; body: string }>((resolve, reject) => {
    const request = http.request({ host: "127.0.0.1", port: proxyPort, method, path: url, agent: false, headers: { host: new URL(url).host } }, (res) => {
      let body = "";
      res.on("data", (chunk) => (body += chunk));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, own: res.headers[DENIED_HEADER] as string | undefined, body }));
    });
    request.on("error", reject);
    request.end();
  });

describe("a budget", () => {
  it("gives out as many as its limit and not one more", () => {
    const budget = createBudget(2)!;
    expect([budget.take(), budget.take(), budget.take(), budget.take()]).toEqual([true, true, false, false]);
    expect([budget.sent(), budget.limit]).toEqual([2, 2]);
  });
  it("is none without a limit, and none for a limit that is no whole number above zero", () => {
    for (const limit of [undefined, 0, -5, 1.5, Number.NaN]) expect(createBudget(limit)).toBeNull();
  });
  it("is the target's own, or else the one of the profile", () => {
    expect(budgetFor("standard", null)).toBe(DEFAULT_BUDGET.standard);
    expect(budgetFor("deep", undefined)).toBe(DEFAULT_BUDGET.deep);
    expect(budgetFor("deep", 500)).toBe(500);
    expect(DEFAULT_BUDGET.recon).toBeLessThan(DEFAULT_BUDGET.standard);
    expect(DEFAULT_BUDGET.standard).toBeLessThan(DEFAULT_BUDGET.deep);
  });
  it("is read from what a person typed", () => {
    expect(readBudget("")).toEqual({ value: null });
    expect(readBudget(undefined)).toEqual({ value: null });
    expect(readBudget(" 5,000 ")).toEqual({ value: 5000 });
    expect(readBudget(String(BUDGET_MIN))).toEqual({ value: BUDGET_MIN });
    expect(readBudget(String(BUDGET_MAX))).toEqual({ value: BUDGET_MAX });
    for (const bad of ["many", "-5", "12.5", "1e4", String(BUDGET_MIN - 1), String(BUDGET_MAX + 1), "99999999999"]) expect(readBudget(bad)).toHaveProperty("error");
  });
  it("is saved with the target, or refused with a message at its field", () => {
    const input = { name: "My app", baseUrl: "http://localhost:3000", pathPrefixes: "", profile: "standard", notes: "" };
    expect(validateTarget(input)).toMatchObject({ ok: true, value: { requestBudget: null } });
    expect(validateTarget({ ...input, requestBudget: "3000" })).toMatchObject({ ok: true, value: { requestBudget: 3000 } });
    expect(validateTarget({ ...input, requestBudget: "5" })).toMatchObject({ ok: false, fieldErrors: { requestBudget: expect.stringContaining("Enter a number") as string } });
  });
});

describe("the proxy with a budget", () => {
  async function setup(limit: number | undefined, extras: { methods?: string[]; gate?: ReturnType<typeof testLedger>["gate"] } = {}) {
    const arrived: string[] = [];
    const port = await listen(http.createServer((req, res) => void (arrived.push(`${req.method} ${req.url}`), res.end("ok"))));
    const log: ProxyLogEntry[] = [];
    const config: ProxyConfig = { allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" }, ...(limit === undefined ? {} : { budget: limit }), ...(extras.methods ? { methods: extras.methods } : {}) };
    const budget = createBudget(limit);
    const proxy = createEgressProxy(config, (entry) => void log.push(entry), undefined, { budget, ...(extras.gate ? { gate: extras.gate } : {}) });
    return { arrived, log, config, budget, proxy, at: await listen(proxy), origin: `http://localhost:${port}` };
  }
  it("sends as many requests as the limit, and refuses every one after it as itself", async () => {
    const { arrived, log, at, origin } = await setup(2);
    const answers = [await get(at, `${origin}/a`), await get(at, `${origin}/b`), await get(at, `${origin}/c`), await get(at, `${origin}/d`)];
    expect(answers.map((one) => one.status)).toEqual([200, 200, 403, 403]);
    expect(answers[2]).toMatchObject({ own: "denied", body: expect.stringContaining("request budget used up") as string });
    expect(arrived).toEqual(["GET /a", "GET /b"]);
    expect(log.map((entry) => entry.decision)).toEqual(["allow", "allow", "deny", "deny"]);
    expect(log[2]?.reason).toBe(`${BUDGET_REFUSED} 2 were sent`);
    expect(refusalKind(log[2]!)).toBe("budget");
  });
  it("has no limit unless it was given one", async () => {
    const { arrived, at, origin } = await setup(undefined);
    for (let n = 0; n < 5; n++) expect((await get(at, `${origin}/${n}`)).status).toBe(200);
    expect(arrived.length).toBe(5);
  });
  it("takes nothing for a request it refuses for what it is", async () => {
    const { arrived, budget, at, origin } = await setup(2, { methods: ["GET"] });
    expect((await get(at, `${origin}/a`, "DELETE")).status).toBe(403);
    expect((await get(at, "http://elsewhere.test/")).status).toBe(403);
    expect(budget?.sent()).toBe(0);
    expect([(await get(at, `${origin}/a`)).status, (await get(at, `${origin}/b`)).status]).toEqual([200, 200]);
    expect(arrived).toEqual(["GET /a", "GET /b"]);
  });
  it("has one budget for every listener of a scan", async () => {
    const first = await setup(3);
    const second = createEgressProxy(first.config, () => {}, undefined, { budget: first.budget });
    const other = await listen(second);
    expect([(await get(first.at, `${first.origin}/a`)).status, (await get(other, `${first.origin}/b`)).status, (await get(other, `${first.origin}/c`)).status]).toEqual([200, 200, 200]);
    expect([(await get(first.at, `${first.origin}/d`)).status, (await get(other, `${first.origin}/e`)).status]).toEqual([403, 403]);
    expect(first.arrived.length).toBe(3);
  });
  it("still reads a test record back and removes it once the budget is used up, and makes or changes none", async () => {
    const ledger = testLedger();
    const { arrived, log, proxy, at, origin } = await setup(1, { gate: ledger.gate });
    expect((await get(at, `${origin}/used`)).status).toBe(200);
    expect((await get(at, `${origin}/over`)).status).toBe(403);

    // The worker's own questions are a scanner's requests. The ledger's look at its record is not.
    expect((await proxy.ask(`${origin}/notes/1`)).status).toBe(403);
    expect((await proxy.ask(`${origin}/notes/1`, {}, true)).status).toBe(200);
    expect((await proxy.change("POST", `${origin}/notes/read`, {}, "id=1", { op: "read", record: "1" })).status).toBe(200);
    expect((await proxy.change("DELETE", `${origin}/notes/1`, {}, undefined, { op: "delete", record: "1" })).status).toBe(200);
    expect((await proxy.change("POST", `${origin}/notes/1/remove`, {}, "x", { op: "update", record: "1", cleanup: true })).status).toBe(200);

    const before = ledger.saved.size;
    const made = await proxy.change("POST", `${origin}/notes`, {}, "text=x", { op: "create" });
    expect(made).toMatchObject({ status: 403, body: expect.stringContaining("request budget used up") as string });
    expect((await proxy.change("POST", `${origin}/notes/1`, {}, "text=y", { op: "update", record: "1" })).status).toBe(403);
    // Refused before it was written down: the ledger holds no change that was never sent.
    expect(ledger.saved.size).toBe(before);
    expect(arrived).toEqual(["GET /used", "GET /notes/1", "POST /notes/read", "DELETE /notes/1", "POST /notes/1/remove"]);
    expect(log.filter((entry) => refusalKind(entry) === "budget").length).toBe(4);
  });
  it("counts a making of a record like any other request", async () => {
    const ledger = testLedger();
    const { budget, proxy, origin } = await setup(5, { gate: ledger.gate });
    expect((await proxy.change("POST", `${origin}/notes`, {}, "text=x", { op: "create" })).status).toBe(200);
    expect((await proxy.change("DELETE", `${origin}/notes/1`, {}, undefined, { op: "delete", record: "1" })).status).toBe(200);
    expect(budget?.sent()).toBe(1);
  });
  it("opens no connection through a relay once the budget is used up", async () => {
    let opened = 0;
    const upstream = net.createServer((socket) => void (opened++, socket.on("error", () => {}).end("hello")));
    const port = await listen(upstream);
    const log: ProxyLogEntry[] = [];
    const relay = createTcpRelay({ allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" }, idleMs: 200 }, { host: "localhost", port }, (entry) => void log.push(entry), undefined, createBudget(1));
    const at = await listen(relay);
    const connect = () =>
      new Promise<string>((resolve) => {
        let got = "";
        const socket = net.connect(at, "127.0.0.1");
        socket.on("data", (chunk) => (got += chunk.toString())).on("error", () => resolve(got)).on("close", () => resolve(got));
      });
    expect([await connect(), await connect()]).toEqual(["hello", ""]);
    expect(opened).toBe(1);
    expect(log.map((entry) => [entry.decision, refusalKind(entry)])).toEqual([["allow", null], ["deny", "budget"]]);
    await relay.shut();
    upstream.close();
  });
});

describe("what the worker says of a budget that was reached", () => {
  const entry = (over: Partial<ProxyLogEntry>): ProxyLogEntry => ({ event: "request", at: "2026-12-19T10:00:00.000Z", kind: "http", method: "GET", host: "localhost", port: 3000, path: "/", decision: "allow", ...over }) as ProxyLogEntry;
  const over = entry({ decision: "deny", reason: `${BUDGET_REFUSED} 100 were sent` });
  it("counts the refusals apart from those for the address", () => {
    expect(summariseEgress([entry({}), over, over], [], 100)).toEqual({ allowed: 1, refused: 0, refusedHosts: [], budget: { limit: 100, refused: 2 } });
    expect(summariseEgress([entry({})], [], 100).budget).toEqual({ limit: 100, refused: 0 });
    expect(summariseEgress([entry({})])).not.toHaveProperty("budget");
  });
  it("says it in the summary of the step that met it", () => {
    expect(refusedSentence([entry({}), over, over])).toBe(" It refused 2 request(s) because the scan had sent as many as it may send to this target.");
    expect(refusedSentence([entry({})])).toBe("");
  });
  it("says why a later step did not run, and that the target was not checked", () => {
    expect(BUDGET_SKIP(12000)).toBe("Not run: the scan had sent the 12,000 requests it may send to this target. The target was not checked for what this step looks for.");
  });
  it("knows only steps of the plan as steps that send nothing", () => {
    const tools = new Set(stepsFor("deep", { traffic: true }).map((step) => step.tool));
    for (const tool of SENDS_NOTHING) expect(tools.has(tool)).toBe(true);
    for (const tool of ["httpx", "katana", "zap", "nuclei", "verify"]) expect(SENDS_NOTHING.has(tool)).toBe(false);
  });
});
