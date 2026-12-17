import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { normaliseHttpx } from "@/lib/engine/normalisers/httpx";
import { withPort } from "@/lib/runners/address";
import { httpxCommand, type HttpxResult, parseHttpxOutput } from "@/lib/runners/httpx";

// Real httpx v1.7.1 output: one probe that followed a same-host redirect, one proxy refusal, two junk lines.
const fixture = readFileSync("tests/fixtures/httpx.jsonl", "utf8");

describe("httpx runner", () => {
  it("parses JSON lines and ignores anything else", () => {
    const results = parseHttpxOutput(fixture);
    expect(results).toHaveLength(2);
    expect(results[0]).toEqual({
      input: "http://host.docker.internal:4390/old",
      url: "http://host.docker.internal:4390/old",
      finalUrl: "http://host.docker.internal:4390/",
      statusCode: 200,
      title: "Fixture shop",
      webServer: "nginx/1.18.0",
      technologies: ["Express", "Nginx:1.18.0", "Node.js"],
      headers: {
        "content-type": "text/html",
        date: "Mon, 14 Dec 2026 23:47:23 GMT",
        server: "nginx/1.18.0",
        "set-cookie": "sid=SECRETVALUE123; Path=/",
        "x-powered-by": "Express",
      },
      failed: false,
    });
    expect(results[1]).toMatchObject({ url: "http://example.com/", statusCode: 403, title: null, technologies: [], headers: {} });
  });

  it("returns nothing for empty output", () => {
    expect(parseHttpxOutput("")).toEqual([]);
  });

  it("builds a command that goes through the proxy, stays on the host, and never updates itself", () => {
    const cmd = httpxCommand({ urls: ["http://localhost:3000/", "http://localhost:3000/api"], proxyUrl: "http://egress:8080" });
    expect(cmd).toContain("-json");
    expect(cmd).toContain("-disable-update-check");
    expect(cmd).toContain("-follow-host-redirects");
    expect(cmd).not.toContain("-follow-redirects");
    expect(cmd.join(" ")).toContain("-http-proxy http://egress:8080");
    expect(cmd.join(" ")).toContain("-u http://localhost:3000/ -u http://localhost:3000/api");
    expect(httpxCommand({ urls: ["http://x.test/"] })).not.toContain("-http-proxy");
  });
});

describe("httpx normaliser", () => {
  const [probe] = parseHttpxOutput(fixture) as [HttpxResult, HttpxResult];
  const drafts = normaliseHttpx([probe]);
  const byRule = (ruleId: string) => drafts.find((d) => d.ruleId === ruleId);

  it("reports the stack, the Server version and X-Powered-By, at the URL the redirect ended on", () => {
    expect(drafts.map((d) => d.ruleId)).toEqual(["httpx:tech-detect", "httpx:server-header", "httpx:x-powered-by"]);
    for (const draft of drafts) {
      expect(draft.location).toMatchObject({ kind: "url", value: "http://host.docker.internal:4390/" });
      expect(draft.fingerprint).toMatch(/^[0-9a-f]{64}$/);
      expect(draft.severityReasons.length).toBeGreaterThan(0);
      expect(draft.remediation.length).toBeGreaterThan(0);
    }
    expect(new Set(drafts.map((d) => d.fingerprint)).size).toBe(3);
  });

  it("keeps severity modest and says why", () => {
    expect(byRule("httpx:tech-detect")).toMatchObject({ severity: "info", confidence: "medium", category: "info_leak", cwe: null });
    expect(byRule("httpx:server-header")).toMatchObject({ severity: "low", confidence: "high", cwe: "CWE-200" });
    // "Express" carries no version, so it is hardening, not a flaw.
    expect(byRule("httpx:x-powered-by")).toMatchObject({ severity: "info", title: "X-Powered-By header names the framework" });
    expect(normaliseHttpx([{ ...probe, headers: { "x-powered-by": "PHP/8.1.2" } }]).find((d) => d.ruleId === "httpx:x-powered-by")).toMatchObject({ severity: "low" });
  });

  it("never puts a cookie value in the evidence (Rule 9), and marks the line that proves the finding", () => {
    const evidence = byRule("httpx:server-header")?.evidence;
    expect(evidence).toMatchObject({ kind: "http", request: "GET http://host.docker.internal:4390/", highlight: "server: nginx/1.18.0" });
    expect(JSON.stringify(drafts)).not.toContain("SECRETVALUE123");
    expect(JSON.stringify(evidence)).toContain("set-cookie: sid=****; Path=/");
  });

  it("does not report a Server header without a version, or a result with no response", () => {
    expect(normaliseHttpx([{ ...probe, technologies: [], headers: { server: "cloudflare" } }])).toEqual([]);
    expect(normaliseHttpx([{ ...probe, failed: true }])).toEqual([]);
    expect(normaliseHttpx([{ ...probe, statusCode: null }])).toEqual([]);
  });

  it("flags plain HTTP on a real host, once per origin, and never on this machine", () => {
    const remote = (path: string): HttpxResult => ({ ...probe, technologies: [], headers: {}, url: `http://shop.example.test${path}`, finalUrl: null });
    const flagged = normaliseHttpx([remote("/"), remote("/login")]);
    expect(flagged.map((d) => d.ruleId)).toEqual(["httpx:plain-http", "httpx:plain-http"]);
    expect(flagged[0]).toMatchObject({ severity: "medium", category: "tls", cwe: "CWE-319", location: { kind: "host", value: "shop.example.test", port: 80, protocol: "http" } });
    expect(flagged[0]?.fingerprint).toBe(flagged[1]?.fingerprint);
    for (const local of ["http://localhost:3000/", "http://127.0.0.1:8080/", "http://host.docker.internal:4390/"]) {
      expect(normaliseHttpx([{ ...probe, technologies: [], headers: {}, url: local, finalUrl: null }])).toEqual([]);
    }
    expect(normaliseHttpx([{ ...probe, technologies: [], headers: {}, url: "https://shop.example.test/", finalUrl: null }])).toEqual([]);
  });

  it("does not flag plain HTTP to a container, which crosses no real network", () => {
    const shop = { ...probe, technologies: [], headers: {}, url: "http://shop-test/", finalUrl: null };
    expect(normaliseHttpx([shop], ["shop-test"])).toEqual([]);
    expect(normaliseHttpx([shop]).map((d) => d.ruleId)).toEqual(["httpx:plain-http"]);
  });

  it("gives httpx the port of a host without a dot, which it cannot read otherwise, and takes it away again", () => {
    expect(["http://shop-test/", "http://shop-test", "https://shop-test/a?b=1", "http://shop-test:3000/", "http://example.com/", "http://127.0.0.1/", "http://[::1]/"].map(withPort)).toEqual(["http://shop-test:80/", "http://shop-test:80", "https://shop-test:443/a?b=1", "http://shop-test:3000/", "http://example.com/", "http://127.0.0.1/", "http://[::1]/"]);
    expect(httpxCommand({ urls: ["http://shop-test/"] })).toContain("http://shop-test:80/");
    const read = (url: string) => parseHttpxOutput(JSON.stringify({ url, input: url, final_url: `${url}login`, status_code: 200 }))[0];
    expect(read("http://shop-test:80/")).toMatchObject({ input: "http://shop-test/", url: "http://shop-test/", finalUrl: "http://shop-test/login" });
    expect(read("http://shop-test:8080/")).toMatchObject({ url: "http://shop-test:8080/" });
  });

  it("gives the same fingerprints when the same app is scanned at another address", () => {
    const moved = normaliseHttpx([{ ...probe, url: "http://localhost:3000/old", finalUrl: "http://localhost:3000/" }]);
    expect(moved.map((d) => d.fingerprint)).toEqual(drafts.map((d) => d.fingerprint));
  });
});
