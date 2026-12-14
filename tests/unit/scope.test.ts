import { describe, expect, it } from "vitest";
import { egressAllowlist, inScope, pathUnder, type Scope, scopeFromBaseUrl } from "@/lib/scope";

const scope: Scope = { origins: [{ host: "localhost", port: 3000 }], pathPrefixes: ["/"] };
const allowed = (s: Scope, url: string) => inScope(s, url).allowed;

describe("scopeFromBaseUrl", () => {
  it("takes the origin and the base path", () => {
    expect(scopeFromBaseUrl("http://localhost:3000")).toEqual({ origins: [{ host: "localhost", port: 3000 }], pathPrefixes: ["/"] });
    expect(scopeFromBaseUrl("https://App.Example.test/shop")).toEqual({ origins: [{ host: "app.example.test", port: 443 }], pathPrefixes: ["/shop"] });
  });
  it("refuses anything that is not http or https", () => {
    expect(() => scopeFromBaseUrl("ftp://localhost")).toThrow();
    expect(() => scopeFromBaseUrl("localhost:3000")).toThrow();
  });
});

describe("inScope", () => {
  it("allows the registered origin", () => {
    expect(allowed(scope, "http://localhost:3000/")).toBe(true);
    expect(allowed(scope, "http://LOCALHOST:3000/a/b?c=d")).toBe(true);
    expect(allowed(scope, "http://localhost.:3000/")).toBe(true);
  });

  it.each([
    ["another host", "http://example.com/"],
    ["another port", "http://localhost:3001/"],
    ["the default port when a port was registered", "http://localhost/"],
    ["a subdomain", "http://api.localhost:3000/"],
    ["a host that only starts with the registered one", "http://localhost.evil.test:3000/"],
    ["the registered host as userinfo", "http://localhost:3000@evil.test/"],
    ["any credentials at all", "http://user:pass@localhost:3000/"],
    ["a different address for the same machine", "http://127.0.0.1:3000/"],
    ["a non-http scheme", "file:///etc/passwd"],
    ["javascript", "javascript:alert(1)"],
    ["a relative path", "/admin"],
    ["nonsense", "not a url"],
  ])("refuses %s", (_name, url) => {
    expect(allowed(scope, url)).toBe(false);
  });

  it("normalises exotic spellings of an address before comparing", () => {
    const loopback: Scope = { origins: [{ host: "127.0.0.1", port: 80 }], pathPrefixes: ["/"] };
    expect(allowed(loopback, "http://0x7f.0.0.1/")).toBe(true); // the URL parser canonicalises it
    expect(allowed(scope, "http://0x7f.0.0.1:3000/")).toBe(false); // and it is still not "localhost"
  });

  it("matches IPv6 literals", () => {
    const v6: Scope = { origins: [{ host: "::1", port: 8080 }], pathPrefixes: ["/"] };
    expect(allowed(v6, "http://[::1]:8080/x")).toBe(true);
    expect(allowed(v6, "http://[::2]:8080/x")).toBe(false);
  });

  describe("path prefixes", () => {
    const api: Scope = { origins: [{ host: "localhost", port: 3000 }], pathPrefixes: ["/api", "/health/"] };
    it("allows paths under a prefix, on a segment boundary", () => {
      expect(allowed(api, "http://localhost:3000/api")).toBe(true);
      expect(allowed(api, "http://localhost:3000/api/users/1")).toBe(true);
      expect(allowed(api, "http://localhost:3000/health")).toBe(true);
    });
    it.each([
      ["a sibling that shares the prefix text", "http://localhost:3000/apix"],
      ["the root", "http://localhost:3000/"],
      ["dot segments that climb out", "http://localhost:3000/api/../admin"],
      ["encoded dot segments", "http://localhost:3000/api/%2e%2e/admin"],
      ["an encoded slash", "http://localhost:3000/api%2f..%2fadmin"],
      ["an encoded backslash", "http://localhost:3000/api/..%5cadmin"],
      ["a malformed escape", "http://localhost:3000/api/%zz"],
    ])("refuses %s", (_name, url) => {
      expect(allowed(api, url)).toBe(false);
    });
    it("gives a reason a person can read", () => {
      const decision = inScope(api, "http://example.com/api");
      expect(decision).toEqual({ allowed: false, reason: "host example.com:80 is not registered" });
    });
  });
});

describe("pathUnder", () => {
  it("treats / as everything", () => {
    expect(pathUnder("/", "/anything")).toBe(true);
  });
});

describe("egressAllowlist", () => {
  it("is the unique, sorted, normalised host and port pairs", () => {
    expect(
      egressAllowlist({
        origins: [
          { host: "b.test", port: 443 },
          { host: "A.test.", port: 80 },
          { host: "a.test", port: 80 },
        ],
        pathPrefixes: ["/"],
      }),
    ).toEqual([
      { host: "a.test", port: 80 },
      { host: "b.test", port: 443 },
    ]);
  });
});
