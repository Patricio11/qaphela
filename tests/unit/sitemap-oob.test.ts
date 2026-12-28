import { describe, expect, it } from "vitest";
import { normaliseOob } from "@/lib/engine/normalisers/oob";
import { redactHttpMessage } from "@/lib/engine/redact";
import { buildSiteMap, classifyUrl, MAX_SITE_MAP_ENTRIES, scanSeeds, siteMapTree } from "@/lib/engine/sitemap";
import type { SiteMapEntry } from "@/lib/engine/types";
import { matchOobCallbacks, oobCandidates, oobProbes, parseOobCallback } from "@/lib/runners/oob";
import { stepsFor, TOOLS, toolsFor } from "@/lib/scan/plan";
import { targetWentQuiet, upstreamAnswered } from "@/lib/scan/tool-env";
import { DEEP_CONFIRMATION, validateTarget } from "@/lib/targets/validate";
import type { ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";

const scope = { origins: [{ host: "localhost", port: 4393 }], pathPrefixes: ["/"] };
const entry = (over: Partial<SiteMapEntry>): SiteMapEntry => ({ method: "GET", url: "http://localhost:4393/", kind: "page", source: "katana", statusCode: 200, params: [], ...over });

describe("site map", () => {
  it("marks what an identity reached and nobody did before it", () => {
    const scope = { origins: [{ host: "a.test", port: 80 }], pathPrefixes: ["/"] };
    const at = (path: string, statusCode: number) => ({ method: "GET", url: `http://a.test${path}`, source: "katana", statusCode });
    const before = buildSiteMap(scope, [at("/", 200), at("/account", 302)]).entries;
    const asA = buildSiteMap(scope, [at("/", 200), at("/account", 200), at("/orders", 200)], before, "user A").entries;
    const asB = buildSiteMap(scope, [at("/account", 200), at("/orders", 403)], asA, "user B").entries;
    expect(asB.map((e) => [new URL(e.url).pathname, e.statusCode, e.identity ?? null])).toEqual([["/", 200, null], ["/account", 200, "user A"], ["/orders", 200, "user A"]]);
  });
  it("keeps only in-scope URLs the target itself answered, once each", () => {
    const result = buildSiteMap(scope, [
      { method: "get", url: "http://localhost:4393/products?id=1#top", source: "katana", statusCode: 200, headers: { "content-type": "text/html" } },
      { method: "GET", url: "http://localhost:4393/products?id=1", source: "katana-headless", statusCode: 200 },
      { method: "GET", url: "http://off-scope.example/elsewhere", source: "katana" },
      { method: "GET", url: "http://localhost:4394/admin", source: "katana" },
      { method: "GET", url: "http://localhost:4393/refused", source: "katana", statusCode: 403, headers: { "x-qaphela-egress": "denied" } },
      { method: "GET", url: "not a url", source: "katana" },
      { method: "GET", url: "http://localhost:4393/search", source: "katana", params: ["q"], kind: "form" },
    ]);
    expect(result.entries).toEqual([
      { method: "GET", url: "http://localhost:4393/products?id=1", kind: "page", source: "katana", statusCode: 200, params: ["id"] },
      { method: "GET", url: "http://localhost:4393/search", kind: "form", source: "katana", statusCode: null, params: ["q"] },
    ]);
    expect(result).toMatchObject({ offScope: 3, proxyAnswered: 1, truncated: false });
  });

  it("lists a URL once however many values its parameters were seen with", () => {
    const poll = (t: string, method = "GET") => ({ method, url: `http://localhost:4393/socket.io/?EIO=4&t=${t}`, source: "katana", statusCode: 200 });
    const result = buildSiteMap(scope, [poll("a1"), poll("b2"), poll("c3", "POST"), poll("d4", "POST"), { method: "GET", url: "http://localhost:4393/socket.io/?EIO=4", source: "katana" }]);
    expect(result.entries.map((e) => `${e.method} ${e.url}`)).toEqual([
      "GET http://localhost:4393/socket.io/?EIO=4&t=a1",
      "POST http://localhost:4393/socket.io/?EIO=4&t=c3",
      "GET http://localhost:4393/socket.io/?EIO=4",
    ]);
  });

  it("keeps real links over guesses and missing pages when there are too many URLs", () => {
    const missing = Array.from({ length: MAX_SITE_MAP_ENTRIES }, (_, i) => ({ method: "GET", url: `http://localhost:4393/missing/${i}`, source: "katana", statusCode: 404, guessed: true }));
    const guess = { method: "GET", url: "http://localhost:4393/r.dom.offsetHeight", source: "katana", guessed: true };
    const promoted = { method: "GET", url: "http://localhost:4393/orders", source: "katana", guessed: true };
    const result = buildSiteMap(scope, [...missing, guess, promoted, { method: "GET", url: "http://localhost:4393/targets", source: "katana" }, { ...promoted, guessed: false }]);
    expect(result.truncated).toBe(true);
    expect(result.entries).toHaveLength(MAX_SITE_MAP_ENTRIES);
    expect(result.entries.slice(0, 4).map((e) => new URL(e.url).pathname)).toEqual(["/orders", "/targets", "/r.dom.offsetHeight", "/missing/0"]);
  });

  it("classifies by path and content type", () => {
    expect(classifyUrl("/app.js")).toBe("script");
    expect(classifyUrl("/logo.png")).toBe("asset");
    expect(classifyUrl("/api/items")).toBe("api");
    expect(classifyUrl("/data", "application/json")).toBe("api");
    expect(classifyUrl("/about", "text/html; charset=utf-8")).toBe("page");
    expect(classifyUrl("/download", "application/octet-stream")).toBe("other");
  });

  it("hands an active scanner one URL per route and parameter set, and no scripts", () => {
    const seeds = scanSeeds(
      [
        entry({ url: "http://localhost:4393/products?id=1", params: ["id"] }),
        entry({ url: "http://localhost:4393/products?id=2", params: ["id"] }),
        entry({ url: "http://localhost:4393/app.js", kind: "script" }),
        entry({ url: "http://localhost:4393/gone", statusCode: 404 }),
        entry({ url: "http://localhost:4393/form", method: "POST" }),
        entry({ url: "http://localhost:4393/about" }),
      ],
      10,
    );
    expect(seeds.map((s) => s.url)).toEqual(["http://localhost:4393/products?id=1", "http://localhost:4393/about"]);
  });

  it("builds a tree per origin and counts findings on the deepest matching node", () => {
    const [root] = siteMapTree([entry({}), entry({ url: "http://localhost:4393/api/items", kind: "api" }), entry({ url: "http://localhost:4393/api/items/1", kind: "api" })], ["http://localhost:4393/api/items/1"]);
    expect(root).toMatchObject({ name: "http://localhost:4393", total: 3, findings: 1 });
    const api = root?.children.find((c) => c.name === "api");
    expect(api).toMatchObject({ total: 2, findings: 1 });
    expect(api?.children[0]?.children[0]).toMatchObject({ name: "1", path: "/api/items/1", findings: 1 });
  });
});

describe("out-of-band probe", () => {
  const entries = [
    entry({ url: "http://localhost:4393/fetch?url=http://localhost:4393/about", params: ["url"] }),
    entry({ url: "http://localhost:4393/fetch?url=other", params: ["url"] }),
    entry({ url: "http://localhost:4393/search?q=shoes", params: ["q"] }),
    entry({ url: "http://localhost:4393/go?x=https://a.example/", params: ["x"] }),
    entry({ url: "http://localhost:4393/hook?callback=1", params: ["callback"], method: "POST" }),
  ];

  it("picks parameters that are named like a URL or hold one, GET only, once per route", () => {
    expect(oobCandidates(entries)).toEqual([
      { url: "http://localhost:4393/fetch?url=http://localhost:4393/about", param: "url" },
      { url: "http://localhost:4393/go?x=https://a.example/", param: "x" },
    ]);
  });

  it("writes a token into the parameter and matches the callback that carries it", () => {
    let n = 0;
    const probes = oobProbes(oobCandidates(entries).slice(0, 1), ["http://localhost:5000/", "http://host.docker.internal:5000"], () => `tok${++n}`);
    expect(probes.map((p) => p.callback)).toEqual(["http://localhost:5000/tok1", "http://host.docker.internal:5000/tok2"]);
    expect(new URL(probes[0]!.url).searchParams.get("url")).toBe("http://localhost:5000/tok1");

    const callback = parseOobCallback(JSON.stringify({ event: "callback", at: "2026-12-15T06:00:00.000Z", method: "GET", path: "/tok2", remote: "172.17.0.1", userAgent: "node" }));
    expect(parseOobCallback("listening")).toBeNull();
    expect(parseOobCallback(JSON.stringify({ event: "probe" }))).toBeNull();
    const stray = { at: "", method: "GET", path: "/favicon.ico", remote: "", userAgent: "" };
    const hits = matchOobCallbacks(probes, [stray, callback!, { ...callback!, path: "/tok1" }]);
    expect(hits).toHaveLength(1);
    expect(hits[0]?.probe.id).toBe("tok2");

    const [draft] = normaliseOob(hits);
    expect(draft).toMatchObject({ category: "ssrf", cwe: "CWE-918", severity: "high", confidence: "high", location: { kind: "url", method: "GET", param: "url" } });
    expect(normaliseOob([])).toEqual([]);
  });
});

describe("redactHttpMessage", () => {
  it("redacts cookies and tokens and keeps the part of the body that proves the finding", () => {
    const body = "a".repeat(3000) + "<script>alert(1)</script>" + "b".repeat(3000);
    const out = redactHttpMessage(`HTTP/1.1 200 OK\r\nSet-Cookie: sid=PLANTEDSESSION123; Path=/\r\nAuthorization: Bearer abcdefghijklmnop\r\nContent-Type: text/html\r\n\r\n${body}`, { maxBody: 200, around: "<script>alert(1)</script>" });
    expect(out).not.toContain("PLANTEDSESSION123");
    expect(out).not.toContain("abcdefghijklmnop");
    expect(out).toContain("Content-Type: text/html");
    expect(out).toContain("<script>alert(1)</script>");
    expect(out).toMatch(/characters before\]/);
    expect(out).toMatch(/more characters\]/);
    expect(out.length).toBeLessThan(600);
  });

  it("leaves a message with no body as its head", () => {
    expect(redactHttpMessage("GET /a HTTP/1.1\r\nHost: localhost\r\n\r\n")).toBe("GET /a HTTP/1.1\nHost: localhost");
  });
});

describe("scan plan", () => {
  const names = (profile: "recon" | "standard" | "deep") => toolsFor(profile).map((t) => t.tool);

  it("runs intrusive steps on Deep only, and starts every scan with the proxy", () => {
    expect(names("recon")).toEqual(["httpx", "katana", "testssl"]);
    expect(names("standard")).toEqual(["httpx", "katana", "testssl", "network", "trivy-image", "syft", "trivy", "osv-scanner", "gitleaks", "opengrep", "routes", "gitleaks-scripts", "zap", "nuclei", "schemathesis"]);
    expect(names("deep")).toEqual(["httpx", "katana", "testssl", "network", "trivy-image", "syft", "trivy", "osv-scanner", "gitleaks", "opengrep", "routes", "gitleaks-scripts", "zap", "nuclei", "schemathesis", "oob"]);
    for (const tool of TOOLS.filter((t) => t.intrusive)) expect(tool.profiles).toEqual(["deep"]);
    for (const profile of ["recon", "standard", "deep"] as const) expect(stepsFor(profile)[0]?.tool).toBe("egress-proxy");
    expect(stepsFor("standard").find((s) => s.tool === "zap")?.title).toContain("passive only");
    // Every image is pinned: by digest when pulled, by version tag when built here.
    for (const step of stepsFor("deep")) expect(step.imageRef).toMatch(/@sha256:[0-9a-f]{64}$|^qaphela\/[a-z-]+:[0-9][\w.-]*$/);
  });

  it("needs the confirmation before a target can be saved on Deep", () => {
    const input = { name: "App", baseUrl: "http://localhost:3000", pathPrefixes: "", profile: "deep", notes: "" };
    expect(validateTarget(input).ok).toBe(false);
    expect(validateTarget({ ...input, deepConfirmed: false }).ok).toBe(false);
    expect(validateTarget({ ...input, deepConfirmed: true }).ok).toBe(true);
    expect(validateTarget({ ...input, profile: "standard" }).ok).toBe(true);
    expect(DEEP_CONFIRMATION.length).toBeGreaterThan(20);
  });
});

describe("target health", () => {
  const log = (over: Partial<ProxyLogEntry>): ProxyLogEntry => ({ event: "request", at: "2026-12-15T06:00:00.000Z", kind: "http", method: "GET", host: "localhost", port: 4393, decision: "allow", status: 200, ...over }) as ProxyLogEntry;

  it("stops only when the last forwarded requests all failed to connect", () => {
    const ok = Array.from({ length: 10 }, () => log({}));
    const down = Array.from({ length: 10 }, () => log({ status: 502, reason: "upstream error: connect ECONNREFUSED" }));
    const slow = Array.from({ length: 10 }, () => log({ status: 504, reason: "upstream timeout: 30000 ms" }));
    const denied = Array.from({ length: 20 }, () => log({ decision: "deny", status: 403, reason: "host not in scope" }));
    expect(targetWentQuiet(ok)).toBe(false);
    expect(targetWentQuiet([...ok, ...down])).toBe(true);
    expect(targetWentQuiet([...ok, ...slow])).toBe(false);
    expect(targetWentQuiet([...down, ...denied])).toBe(true);
    expect(targetWentQuiet(down.slice(0, 5))).toBe(false);
    expect(upstreamAnswered(denied)).toBe(false);
    expect(upstreamAnswered([...denied, log({})])).toBe(true);
  });
});
