import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { IMAGES } from "@/lib/docker/images";
import { normaliseNuclei } from "@/lib/engine/normalisers/nuclei";
import { normaliseSchemathesis } from "@/lib/engine/normalisers/schemathesis";
import { normaliseTestssl, testsslProblems } from "@/lib/engine/normalisers/testssl";
import { normaliseZap } from "@/lib/engine/normalisers/zap";
import { asWritten } from "@/lib/runners/address";
import { katanaCommand, parseKatanaOutput } from "@/lib/runners/katana";
import { leftOut, needsRawRun, NUCLEI_NEVER_TAGS, nucleiCommand, parseNucleiOutput } from "@/lib/runners/nuclei";
import { LEFT_OUT_FOR, NUCLEI_RAW_POSTS } from "@/lib/runners/nuclei-left-out";
import { addressesOf, heldRequests } from "@/lib/runners/nuclei-templates";
import { parseSchemathesisOutput, schemathesisCommand } from "@/lib/runners/schemathesis";
import { parseTestsslOutput, testsslCommand } from "@/lib/runners/testssl";
import { parseZapReport, ZAP_DISABLED_ACTIVE_RULES, zapCommand, zapEnv, zapIncludePaths, zapPlan } from "@/lib/runners/zap";
import { everyTemplate } from "@/tests/nuclei-all";

// Every fixture is real output, recorded from the pinned tool run in the sandbox against tests/fixtures/planted-app.mjs.
const fixture = (name: string) => readFileSync(`tests/fixtures/${name}`, "utf8");
const scope = { origins: [{ host: "localhost", port: 4393 }], pathPrefixes: ["/"] };
const valueAfter = (args: string[], flag: string) => args[args.indexOf(flag) + 1];

describe("katana runner", () => {
  it("parses crawl lines, forms included, and keeps the proxy's refusals recognisable", () => {
    const results = parseKatanaOutput(fixture("katana.jsonl"));
    expect(results[0]).toMatchObject({ method: "GET", url: "http://localhost:4393/", statusCode: 200, source: null });
    expect(results[0]?.forms).toEqual([{ method: "GET", action: "http://localhost:4393/search", parameters: ["q"] }]);
    const refused = results.find((r) => r.url === "http://localhost:4394/admin");
    expect(refused?.statusCode).toBe(403);
    expect(refused?.headers["x-qaphela-egress"]).toBe("denied");
    expect(results.map((r) => r.url)).toContain("http://localhost:4393/api/items");
  });

  it("finds in the browser pass what the plain pass cannot", () => {
    const urls = parseKatanaOutput(fixture("katana-headless.jsonl")).map((r) => r.url);
    expect(urls).toContain("http://localhost:4393/search?q=");
    expect(urls).toContain("http://localhost:4393/fetch?url=http://localhost:4393/about");
  });

  it("ignores lines that are not JSON", () => {
    expect(parseKatanaOutput("")).toEqual([]);
    expect(parseKatanaOutput("[WRN] something\nnot json\n")).toEqual([]);
  });

  it("reads an address that a script wrote with its escapes as the address it is", () => {
    const line = (endpoint: string, more: object = {}) => JSON.stringify({ request: { method: "GET", endpoint, attribute: "regex" }, response: { status_code: 200, ...more } });
    const read = (endpoint: string) => parseKatanaOutput(line(endpoint)).map((r) => r.url);
    expect(read("http://localhost:4393/people?kind=staff\\u0026Query%5Bteam_id%5D=71\\u0026sort=name")).toEqual(["http://localhost:4393/people?kind=staff&Query%5Bteam_id%5D=71&sort=name"]);
    expect(read("http://localhost:4393\\/people\\/list?a=1\\x26b=2")).toEqual(["http://localhost:4393/people/list?a=1&b=2"]);
    // A space or a control character is no part of an address: such an escape is left as it was found.
    expect(read("http://localhost:4393/people?a=1\\u0020b")).toEqual(["http://localhost:4393/people?a=1\\u0020b"]);
    // The page at the misread address built its links and forms from it: those are no addresses of the target.
    const echoed = "http://localhost:4393/people?kind=staff%5Cu0026Query%5Bteam_id%5D%3D71&page=2";
    expect(read(echoed)).toEqual([]);
    const [page] = parseKatanaOutput(line("http://localhost:4393/people", { forms: [{ method: "GET", action: echoed }, { method: "POST", action: "http://localhost:4393/people/add?kind=staff\\u0026sort=name" }], xhr_requests: [{ method: "GET", endpoint: echoed }] }));
    expect(page?.forms.map((form) => form.action)).toEqual(["http://localhost:4393/people/add?kind=staff&sort=name"]);
    expect(page?.xhr).toEqual([]);
    // The proxy records what the crawler sent with the escapes in it: the access step reads those addresses the same way.
    expect(asWritten("http://localhost:4393/people?kind=staff\\u0026sort=name")).toBe("http://localhost:4393/people?kind=staff&sort=name");
    expect(asWritten(echoed)).toBeNull();
    expect(asWritten("http://localhost:4393/people?sort=name")).toBe("http://localhost:4393/people?sort=name");
  });

  it("goes through the proxy and never submits a form", () => {
    const plain = katanaCommand({ url: "http://localhost:4393/", proxyUrl: "http://egress:8080", headless: false });
    expect(valueAfter(plain, "-proxy")).toBe("http://egress:8080");
    expect(valueAfter(plain, "-field-scope")).toBe("fqdn");
    expect(plain).toContain("-disable-update-check");
    expect(plain).not.toContain("-headless");
    const headless = katanaCommand({ url: "http://localhost:4393/", proxyUrl: "http://egress:8080", headless: true });
    expect(headless).toContain("-headless");
    for (const cmd of [plain, headless]) {
      expect(cmd).not.toContain("-aff");
      expect(cmd).not.toContain("-automatic-form-fill");
    }
  });
});

describe("nuclei runner", () => {
  const results = parseNucleiOutput(fixture("nuclei.jsonl"));

  it("parses matches with the tool's own CWE and CVSS vector", () => {
    expect(results).toHaveLength(20);
    expect(results[0]).toMatchObject({
      templateId: "git-config-nginxoffbyslash",
      severity: "medium",
      cwe: ["CWE-23"],
      cvssVector: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
      matchedAt: "http://localhost:4393//lib../.git/config",
    });
  });

  it("turns matches into findings and folds the missing headers into one", () => {
    const { drafts, dropped } = normaliseNuclei(results, scope);
    expect(dropped).toBe(0);
    expect(drafts).toHaveLength(9);
    const git = drafts.find((d) => d.title === "Git Configuration - Detect");
    expect(git).toMatchObject({ severity: "medium", category: "info_leak", cwe: "CWE-200", location: { kind: "url", value: "http://localhost:4393/.git/config", method: "GET" } });
    expect(drafts.filter((d) => d.title === "Recommended security headers are not set")).toHaveLength(1);
    // Technology detection is context, not a finding.
    expect(drafts.some((d) => d.ruleId.includes("tech-detect"))).toBe(false);
    for (const draft of drafts) for (const ref of draft.references ?? []) expect(ref).toMatch(/^https?:\/\//);
  });

  it("drops a match that is outside the scope", () => {
    const other = { origins: [{ host: "localhost", port: 9999 }], pathPrefixes: ["/"] };
    const { drafts, dropped } = normaliseNuclei(results, other);
    expect(drafts).toEqual([]);
    expect(dropped).toBeGreaterThan(0);
  });

  it("never selects a template class that is destructive, and keeps intrusive ones for Deep", () => {
    const standard = nucleiCommand({ urls: ["http://localhost:4393/"], proxyUrl: "http://egress:8080", intrusive: false, list: everyTemplate(false) });
    const deep = nucleiCommand({ urls: ["http://localhost:4393/"], proxyUrl: "http://egress:8080", intrusive: true, list: everyTemplate(true) });
    for (const cmd of [standard, deep]) {
      const excluded = valueAfter(cmd, "-exclude-tags")?.split(",") ?? [];
      for (const tag of NUCLEI_NEVER_TAGS) expect(excluded).toContain(tag);
      expect(cmd).toContain("-no-interactsh");
      expect(cmd).toContain("-disable-update-check");
      expect(valueAfter(cmd, "-proxy")).toBe("http://egress:8080");
    }
    expect(NUCLEI_NEVER_TAGS).toEqual(expect.arrayContaining(["dos", "fuzz", "bruteforce", "default-login"]));
    expect(valueAfter(standard, "-exclude-tags")?.split(",")).toContain("intrusive");
    expect(valueAfter(deep, "-exclude-tags")?.split(",")).not.toContain("intrusive");
    // The list files are written at image build: Standard holds only GET, HEAD and OPTIONS templates, Deep adds POST, neither holds PUT or DELETE.
    expect(valueAfter(standard, "-templates")).toBe("/opt/nuclei-templates/standard.txt");
    expect(valueAfter(deep, "-templates")).toBe("/opt/nuclei-templates/deep.txt");
    // Or nuclei drops every template that reads a helper file, and says nothing about it.
    for (const cmd of [standard, deep]) expect(valueAfter(cmd, "-update-template-dir")).toBe("/opt/nuclei-templates");
  });

  it("gives the raw templates the port in writing, in a run of their own, and takes the usual one out of the results again", () => {
    const command = (raw: boolean, intrusive = false) => nucleiCommand({ urls: ["https://shop.test/"], proxyUrl: "http://egress:8080", intrusive, raw, list: everyTemplate(intrusive, raw) });
    expect(valueAfter(command(false), "-u")).toBe("https://shop.test/");
    expect(["https://shop.test/", "http://shop.test:80/", "http://localhost:3000/"].map(needsRawRun)).toEqual([true, true, false]);
    const templates = (intrusive: boolean) => valueAfter(command(true, intrusive), "-templates")?.split(",") ?? [];
    expect(templates(false)).toContain("/opt/nuclei-templates/http/cves/2021/CVE-2021-43798.yaml");
    expect(templates(true).length).toBeGreaterThan(templates(false).length);
    // The raw ones that POST are in neither run.
    for (const raw of [true, false]) expect(valueAfter(command(raw, true), "-exclude-id")?.split(",")).toEqual(expect.arrayContaining(NUCLEI_RAW_POSTS));
    expect(NUCLEI_RAW_POSTS).toContain("CVE-2021-30118"); // uploads a file
    expect(valueAfter(command(true), "-exclude-tags")).toBe(valueAfter(command(false), "-exclude-tags"));
    const given = (url: string) => valueAfter(nucleiCommand({ urls: [url], proxyUrl: "http://egress:8080", intrusive: false, raw: true, list: "list.txt" }), "-u");
    expect(given("https://shop.test/app/")).toBe("https://shop.test:443/app/");
    expect(given("http://shop.test/")).toBe("http://shop.test:80/");
    expect(given("http://localhost:4393/")).toBe("http://localhost:4393/");
    expect(given("http://[::1]/")).toBe("http://[::1]:80/");
    const read = (url: string) => parseNucleiOutput(JSON.stringify({ "template-id": "x", "matched-at": `${url}a?to=http://b.test:80/`, url }))[0];
    expect(read("https://shop.test:443/")).toMatchObject({ url: "https://shop.test/", matchedAt: "https://shop.test/a?to=http://b.test:80/" });
    expect(read("http://[::1]:80/")?.url).toBe("http://[::1]/");
    for (const url of ["http://shop.test:443/", "https://shop.test:80/", "http://shop.test:8080/", "http://shop.test:4393/"]) expect(read(url)?.url).toBe(url);
  });

  it("leaves out a template whole when the guard would refuse a part of it", () => {
    const command = (intrusive: boolean) => valueAfter(nucleiCommand({ urls: ["http://localhost:4393/"], proxyUrl: "http://egress:8080", intrusive, list: everyTemplate(intrusive) }), "-exclude-id")?.split(",");
    // Each of these makes something on the target first. Its last request, which takes that away again, is one the guard refuses.
    for (const id of ["CVE-2025-57819", "CVE-2024-3848", "CVE-2026-116692", "gradio-ssrf"]) for (const intrusive of [true, false]) expect(command(intrusive), id).toContain(id);
    expect(leftOut(false).map((one) => one.id)).toContain("CVE-2018-1000861");
    expect(leftOut(false).length).toBeLessThan(leftOut(true).length);
    // Probes that the guard lets through are not on the list.
    for (const id of ["top-xss-params", "yishaadmin-lfi", "wordpress-disable-comments", "CVE-2021-43778", "CVE-2023-1892"]) expect(command(true), id).not.toContain(id);
  });

  it("has a list that belongs to this image and these words of the guard", () => {
    const guard = createHash("sha256").update(readFileSync("scanner-images/egress-proxy/guard.ts", "utf8").replace(/\r/g, "")).digest("hex");
    expect(LEFT_OUT_FOR, "run npm run nuclei:left-out").toEqual({ image: IMAGES.nuclei.ref, guard });
  });

  it("reads the addresses of a template in both forms", () => {
    const template = `id: x
http:
  - method: GET
    path:
      - "{{BaseURL}}/a/delete?x=1"
      - '{{RootURL}}/b'
      - http://{{Hostname}}/c
      - "{{Scheme}}://{{Hostname}}/h"
  - raw:
      - |
        POST /d/remove HTTP/1.1
        Host: {{Hostname}}

        POST is a word, {"name": "/e/delete"}
      - |
        GET {{BaseURL}}/f
    matchers:
      - type: word
        words:
          - "/g/delete"`;
    expect(addressesOf(template)).toEqual(["/a/delete?x=1", "/b", "/c", "/h", "/d/remove", "/f"]);
    expect(heldRequests(template)).toEqual(["/a/delete?x=1", "/d/remove"]);
  });
});

describe("katana with starting addresses", () => {
  const command = (seeds?: string[]) => katanaCommand({ url: "http://a.test/", seeds, proxyUrl: "http://egress:8080", headless: false });
  it("starts from each one, leaves out what katana would split, and then asks for no robots.txt under each", () => {
    const args = command(["http://a.test/b", "http://a.test/c?d=1,2"]);
    expect(args.filter((_, i) => args[i - 1] === "-u")).toEqual(["http://a.test/", "http://a.test/b"]);
    expect(args).not.toContain("-known-files");
    expect(command()).toContain("-known-files");
  });
  it("gives katana the port of a host without a dot, and takes it away again", () => {
    const args = katanaCommand({ url: "http://shop-test/", seeds: ["http://shop-test/a"], proxyUrl: "http://egress:8080", headless: false });
    expect(args.filter((_, i) => args[i - 1] === "-u")).toEqual(["http://shop-test:80/", "http://shop-test:80/a"]);
    const line = { request: { method: "GET", endpoint: "http://shop-test:80/a", source: "http://shop-test:80/" }, response: { status_code: 200, forms: [{ method: "POST", action: "http://shop-test:80/save" }], xhr_requests: [{ method: "GET", endpoint: "http://shop-test:80/api" }] } };
    expect(parseKatanaOutput(JSON.stringify(line))[0]).toMatchObject({ url: "http://shop-test/a", source: "http://shop-test/", forms: [{ action: "http://shop-test/save" }], xhr: [{ url: "http://shop-test/api" }] });
  });
});

describe("ZAP runner", () => {
  const report = parseZapReport(fixture("zap-report.txt"));

  it("reads the report printed after the marker", () => {
    expect(report?.version).toBe("2.17.1");
    expect(report?.alerts).toHaveLength(11);
    expect(report?.alerts[0]).toMatchObject({ pluginId: 40012, name: "Cross Site Scripting (Reflected)", risk: 3 });
    expect(parseZapReport("no marker here")).toBeNull();
  });

  it("normalises the reflected XSS to a High finding on its parameter, with the tool's CWE", () => {
    const { drafts, dropped } = normaliseZap(report?.alerts ?? [], scope);
    expect(dropped).toBe(0);
    const xss = drafts.find((d) => d.title === "Cross Site Scripting (Reflected)");
    expect(xss).toMatchObject({ severity: "high", category: "xss", cwe: "CWE-79" });
    expect(xss?.location).toMatchObject({ kind: "url", method: "GET", param: "q" });
  });

  it("lowers a High that rests only on a version banner", () => {
    const { drafts } = normaliseZap(report?.alerts ?? [], scope);
    const banner = drafts.find((d) => d.title === "nginx Version with Known Vulnerabilities");
    expect(banner?.severity).toBe("medium");
    expect(banner?.severityReasons.join(" ")).toMatch(/banner|version/i);
  });

  it("never puts the session cookie's value in evidence", () => {
    const { drafts } = normaliseZap(report?.alerts ?? [], scope);
    expect(JSON.stringify(drafts)).not.toContain("PLANTEDSESSION123");
  });

  it("builds a passive plan with no active scan, and an active plan without the harmful rules", () => {
    const passive = zapPlan({ baseUrl: "http://localhost:4393/", scope, active: false });
    const active = zapPlan({ baseUrl: "http://localhost:4393/", scope, active: true });
    const types = (plan: Record<string, unknown>) => (plan.jobs as { type: string }[]).map((job) => job.type);
    expect(types(passive)).not.toContain("activeScan");
    expect(types(passive)).not.toContain("openapi");
    expect(types(active)).toContain("activeScan");
    const spider = (passive.jobs as { type: string; parameters: Record<string, unknown> }[]).find((job) => job.type === "spider");
    expect(spider?.parameters.postForm).toBe(false);
    // Only level 2 sends the POST forms that the spider finds, and an active plan alone does not.
    const forms = (plan: Record<string, unknown>) => (plan.jobs as { type: string; parameters: Record<string, unknown> }[]).find((job) => job.type === "spider")?.parameters.postForm;
    expect(forms(active)).toBe(false);
    expect(forms(zapPlan({ baseUrl: "http://localhost:4393/", scope, active: true, postForms: true }))).toBe(true);
    const scan = (active.jobs as { type: string; policyDefinition?: { rules: { id: number; threshold: string }[] } }[]).find((job) => job.type === "activeScan");
    expect(scan?.policyDefinition?.rules).toEqual(ZAP_DISABLED_ACTIVE_RULES.map((rule) => ({ id: rule.id, threshold: "off" })));
    expect(ZAP_DISABLED_ACTIVE_RULES.map((rule) => rule.id)).toEqual(expect.arrayContaining([30001, 30002, 40044]));
  });

  it("limits ZAP to the registered origin and path prefixes", () => {
    const [root] = zapIncludePaths("http://localhost:4393/", scope);
    expect(new RegExp(`^${root}$`).test("http://localhost:4393/search?q=1")).toBe(true);
    expect(new RegExp(`^${root}$`).test("http://localhost:43930/")).toBe(false);
    expect(new RegExp(`^${root}$`).test("http://localhost:4393.evil.test/")).toBe(false);
    const [api] = zapIncludePaths("http://localhost:4393/", { ...scope, pathPrefixes: ["/api"] });
    expect(new RegExp(`^${api}$`).test("http://localhost:4393/api/items")).toBe(true);
    expect(new RegExp(`^${api}$`).test("http://localhost:4393/apix")).toBe(false);
  });

  it("sends ZAP through the proxy and drops URL lines that could break the list", () => {
    expect(zapCommand("http://egress:8080").cmd[0]).toContain("network.connection.httpProxy.host=egress");
    const env = zapEnv({ jobs: [] }, ["http://localhost:4393/a", "http://localhost:4393/b\nhttp://evil.test/"]);
    expect(env.QAPHELA_ZAP_URLS).toBe("http://localhost:4393/a");
    // The report's bodies are cut to the part around the evidence inside the container; if that fails the whole report is printed.
    expect(env.QAPHELA_ZAP_TRIM).toContain("json.dump(d, sys.stdout)");
    expect(zapCommand("http://egress:8080").cmd[0]).toContain('python3 -c "$QAPHELA_ZAP_TRIM" 2>/dev/null || cat /tmp/zap-out/report.json');
  });
});

describe("testssl runner", () => {
  const entries = parseTestsslOutput(fixture("testssl.txt"));

  it("reads the JSON report printed after the marker", () => {
    expect(entries).toHaveLength(181);
    expect(entries?.[1]).toEqual({ id: "service", severity: "INFO", finding: "HTTP", cve: null, cwe: null });
    expect(parseTestsslOutput("nothing")).toBeNull();
  });

  it("reports weak protocols, and marks certificate trust as Info on a local host", () => {
    const drafts = normaliseTestssl(entries ?? [], { host: "localhost", port: 4397 });
    const titles = drafts.map((d) => d.title);
    expect(titles).toContain("TLS 1.0 is offered");
    expect(titles).toContain("Strict-Transport-Security is not sent");
    expect(drafts.find((d) => d.title === "The certificate chain is not trusted")?.severity).toBe("info");
    expect(drafts.every((d) => d.category === "tls" && d.location.kind === "host")).toBe(true);
    // The same untrusted chain on a public name is a real problem, not a development habit.
    const live = normaliseTestssl(entries ?? [], { host: "shop.example.test", port: 443 });
    expect(live.find((d) => d.title === "The certificate chain is not trusted")?.severity).not.toBe("info");
    expect(testsslProblems(entries ?? [])).toEqual({ fatal: [], warnings: [] });
  });

  it("only tests an https URL, at the relay's address, with no DNS", () => {
    const { cmd } = testsslCommand({ url: "https://localhost:4397/", relayIp: "172.20.0.2" });
    expect(cmd[0]).toContain("--ip 172.20.0.2");
    expect(cmd[0]).toContain("--nodns none");
    expect(cmd[0]).toContain("'https://localhost:4397/'");
    expect(() => testsslCommand({ url: "http://localhost:4397/", relayIp: "172.20.0.2" })).toThrow();
    expect(() => testsslCommand({ url: "https://localhost:4397/", relayIp: "1.2.3.4; rm -rf /" })).toThrow();
  });
});

describe("schemathesis runner", () => {
  const report = parseSchemathesisOutput(fixture("schemathesis.txt"));

  it("reads the failures and where they happened", () => {
    expect(report).toMatchObject({ operationsTested: 2, casesGenerated: 549, errors: [] });
    expect(report?.failures).toHaveLength(1);
    expect(report?.failures[0]).toMatchObject({ operation: "GET /api/items/{id}", codes: ["ST101", "ST103"] });
    expect(parseSchemathesisOutput("nothing")).toBeNull();
  });

  it("reports a server error as Low and an undocumented status as Info, with no invented CWE", () => {
    const drafts = normaliseSchemathesis(report!, "http://localhost:4393");
    expect(drafts.map((d) => [d.severity, d.cwe])).toEqual([
      ["low", null],
      ["info", null],
    ]);
    expect(drafts[0]?.location).toMatchObject({ kind: "url", value: "http://localhost:4393/api/items/{id}", method: "GET" });
  });

  it("sends only GET, to the registered origin, through the proxy", () => {
    const { cmd } = schemathesisCommand({ specUrl: "http://localhost:4393/openapi.json", origin: "http://localhost:4393", proxyUrl: "http://egress:8080" });
    expect(cmd[0]).toContain("--include-method GET");
    // The coverage phase sends PUT, POST and DELETE whatever methods are included.
    expect(cmd[0]).toContain("--phases examples,fuzzing");
    expect(cmd[0]).not.toContain("coverage");
    expect(cmd[0]).toContain("--origin 'http://localhost:4393'");
    expect(cmd[0]).toContain("--proxy 'http://egress:8080'");
    expect(() => schemathesisCommand({ specUrl: "http://localhost:4393/o.json'; id; '", origin: "http://localhost:4393", proxyUrl: "http://egress:8080" })).toThrow();
  });
});

describe("nuclei finding identity", () => {
  it("does not change when a template happens to match on a different path", () => {
    const [first] = parseNucleiOutput(fixture("nuclei.jsonl"));
    const again = { ...first!, matchedAt: "http://localhost:4393//events../.git/config" };
    const a = normaliseNuclei([first!], scope).drafts[0];
    const b = normaliseNuclei([again], scope).drafts[0];
    expect(a?.fingerprint).toBe(b?.fingerprint);
    expect(b?.location.value).toBe("http://localhost:4393//events../.git/config");
  });
});

describe("ZAP's session id rule on socket.io", () => {
  const alert = (uri: string, param: string) => ({
    pluginId: 3,
    alertRef: "3-1",
    name: "Session ID in URL Rewrite",
    risk: 2,
    confidence: 3,
    description: "URL rewrite is used to track user session ID.",
    solution: "",
    references: [],
    cwe: 598,
    count: 1,
    instances: [{ uri, method: "GET", param, attack: "", evidence: "abc", otherInfo: "", requestHeader: `GET ${uri} HTTP/1.1\r\n\r\n`, requestBody: "", responseHeader: "HTTP/1.1 200 OK\r\n\r\n", responseBody: "" }],
  });

  it("is Info for the transport's connection id, with the reason, and unchanged anywhere else", () => {
    const [polling] = normaliseZap([alert("http://localhost:4393/socket.io/?EIO=4&transport=polling&sid=AVF2Bv5c", "sid")], scope).drafts;
    expect(polling?.severity).toBe("info");
    expect(polling?.toolSeverity).toBe("Medium");
    expect(polling?.severityReasons.join(" ")).toContain("socket.io");
    const [login] = normaliseZap([alert("http://localhost:4393/account;jsessionid=AVF2Bv5c", "jsessionid")], scope).drafts;
    expect(login?.severity).toBe("medium");
    const [other] = normaliseZap([alert("http://localhost:4393/shop?sid=AVF2Bv5c", "sid")], scope).drafts;
    expect(other?.severity).toBe("medium");
  });
});
