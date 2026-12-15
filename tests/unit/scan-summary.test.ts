import { describe, expect, it } from "vitest";
import { summariseEgress, upstreamAnswered } from "@/lib/scan/run-scan";
import type { ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";

const entry = (over: Partial<ProxyLogEntry>): ProxyLogEntry => ({ event: "request", at: "2026-12-15T00:00:00.000Z", kind: "http", method: "GET", host: "localhost", port: 3000, decision: "allow", ...over });

describe("summariseEgress", () => {
  it("counts allowed and refused requests and lists each refused host once", () => {
    expect(
      summariseEgress([
        entry({}),
        entry({ kind: "connect" }),
        entry({ decision: "deny", host: "example.com", port: 443 }),
        entry({ decision: "deny", host: "example.com", port: 443 }),
        entry({ decision: "deny", host: "cdn.example.net", port: 80 }),
      ]),
    ).toEqual({ allowed: 2, refused: 3, refusedHosts: ["cdn.example.net:80", "example.com:443"] });
  });
  it("counts a refusal for the method apart from a refusal for the address", () => {
    const method = (m: string) => entry({ decision: "deny", method: m, reason: `method not allowed on this profile: ${m}` });
    expect(summariseEgress([entry({}), method("POST"), method("POST"), method("DELETE"), entry({ decision: "deny", host: "example.com", port: 443, reason: "host and port not in scope" })])).toEqual({
      allowed: 1,
      refused: 1,
      refusedHosts: ["example.com:443"],
      refusedMethods: { POST: 2, DELETE: 1 },
    });
  });
  it("is all zeroes for a scan that made no request", () => {
    expect(summariseEgress([])).toEqual({ allowed: 0, refused: 0, refusedHosts: [] });
  });
});

describe("upstreamAnswered", () => {
  it("is false when the proxy answered for a target that is down, or refused everything", () => {
    expect(upstreamAnswered([])).toBe(false);
    expect(upstreamAnswered([entry({ status: 502, reason: "upstream error: connect ECONNREFUSED" })])).toBe(false);
    expect(upstreamAnswered([entry({ decision: "deny", reason: "host and port not in scope" })])).toBe(false);
  });
  it("is true once the target itself has answered, whatever the status", () => {
    expect(upstreamAnswered([entry({ status: 502, reason: "upstream error: reset" }), entry({ status: 500 })])).toBe(true);
  });
});
