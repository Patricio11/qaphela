import { describe, expect, it } from "vitest";
import { describeScope, type TargetInput, validateTarget } from "@/lib/targets/validate";

const input = (over: Partial<TargetInput> = {}): TargetInput => ({ name: "My app", baseUrl: "http://localhost:3000", pathPrefixes: "", profile: "standard", notes: "", ...over });

describe("validateTarget", () => {
  it("derives the scope from the base URL: that host and port, under its path", () => {
    const result = validateTarget(input());
    expect(result).toEqual({
      ok: true,
      value: { name: "My app", baseUrl: "http://localhost:3000/", scope: { origins: [{ host: "localhost", port: 3000 }], pathPrefixes: ["/"] }, profile: "standard", notes: null, requestBudget: null, disposable: false, containerName: null },
    });
    const shop = validateTarget(input({ baseUrl: "https://Example.test/shop" }));
    expect(shop.ok && shop.value.scope).toEqual({ origins: [{ host: "example.test", port: 443 }], pathPrefixes: ["/shop"] });
  });

  it("accepts path prefixes one per line or comma separated", () => {
    const result = validateTarget(input({ pathPrefixes: "/\n/api, /api" }));
    expect(result.ok && result.value.scope.pathPrefixes).toEqual(["/", "/api"]);
  });

  it("keeps the application's own routing names with the scope, once each, and nothing when there are none", () => {
    const result = validateTarget(input({ overrideNames: " X-Acme-Do\n_go, X-Acme-Do\n" }));
    expect(result.ok && result.value.scope).toEqual({ origins: [{ host: "localhost", port: 3000 }], pathPrefixes: ["/"], overrideNames: ["X-Acme-Do", "_go"] });
  });

  it.each([
    ["no name", { name: "  " }, "name"],
    ["not a URL", { baseUrl: "localhost:3000" }, "baseUrl"],
    ["a non-http scheme", { baseUrl: "ftp://localhost" }, "baseUrl"],
    ["credentials in the URL", { baseUrl: "http://admin:pw@localhost:3000" }, "baseUrl"],
    ["a query string", { baseUrl: "http://localhost:3000/?a=1" }, "baseUrl"],
    ["a prefix without a slash", { pathPrefixes: "api" }, "pathPrefixes"],
    ["a prefix that climbs out", { pathPrefixes: "/api/../admin" }, "pathPrefixes"],
    ["prefixes that exclude the base URL itself", { baseUrl: "http://localhost:3000/shop", pathPrefixes: "/api" }, "pathPrefixes"],
    ["a routing name with its value", { overrideNames: "X-Acme-Do: delete" }, "overrideNames"],
    ["a routing name that every request has", { overrideNames: "Host" }, "overrideNames"],
    ["an unknown profile", { profile: "aggressive" }, "profile"],
    ["the Deep profile without its confirmation", { profile: "deep" }, "deepConfirmed"],
    ["notes that are too long", { notes: "x".repeat(2001) }, "notes"],
  ])("refuses %s", (_name, over, field) => {
    const result = validateTarget(input(over));
    expect(result.ok).toBe(false);
    expect(!result.ok && Object.keys(result.fieldErrors)).toContain(field);
  });

  it("describes a scope in one line", () => {
    expect(describeScope({ origins: [{ host: "localhost", port: 3000 }], pathPrefixes: ["/", "/api"] })).toBe("localhost:3000 under /, /api");
    expect(describeScope({ origins: [{ host: "::1", port: 8080 }], pathPrefixes: ["/"] })).toBe("[::1]:8080 under /");
  });
});
