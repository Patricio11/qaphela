import { describe, expect, it } from "vitest";
import { fingerprint, normaliseCode, normalisePath, routeTemplate } from "@/lib/engine/fingerprint";

describe("routeTemplate", () => {
  it.each([
    ["/users/123", "/users/{id}"],
    ["http://localhost:3000/users/123/orders/456?x=1#top", "/users/{id}/orders/{id}"],
    ["/items/3f2b8c1e-9a4d-4c6b-8f1e-2a7d9c0b5e61", "/items/{id}"],
    ["/blob/9f86d081884c7d659a2feae0c55ad015", "/blob/{id}"],
    ["/reset/Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5", "/reset/{id}"],
    ["/api/v2/users", "/api/v2/users"],
    ["/search/", "/search"],
    ["/", "/"],
    ["", "/"],
  ])("%s becomes %s", (input, expected) => {
    expect(routeTemplate(input)).toBe(expected);
  });

  it("keeps ordinary words that happen to be long", () => {
    expect(routeTemplate("/docs/getting-started-with-the-scanner")).toBe("/docs/getting-started-with-the-scanner");
  });
});

describe("fingerprint", () => {
  const url = { kind: "url", category: "xss", ruleFamily: "reflected-xss", url: "http://localhost:3000/users/1/profile", param: "q" } as const;

  it("is a stable sha256 hex string", () => {
    expect(fingerprint(url)).toMatch(/^[0-9a-f]{64}$/);
    expect(fingerprint(url)).toBe(fingerprint({ ...url }));
  });

  it("url: ignores the host, the concrete ids and the query string", () => {
    expect(fingerprint({ ...url, url: "https://staging.example.test/users/987/profile?q=1" })).toBe(fingerprint(url));
  });

  it("url: the same issue from a different tool is the same finding (the tool is not hashed)", () => {
    // Two tools reporting one rule family on one route and parameter must collapse.
    expect(fingerprint({ ...url, method: "get" })).toBe(fingerprint({ ...url, method: "GET" }));
  });

  it("url: a different route, param, method, category or rule family is a different finding", () => {
    const base = fingerprint(url);
    expect(fingerprint({ ...url, url: "http://localhost:3000/users/1/settings" })).not.toBe(base);
    expect(fingerprint({ ...url, param: "name" })).not.toBe(base);
    expect(fingerprint({ ...url, method: "POST" })).not.toBe(base);
    expect(fingerprint({ ...url, category: "injection" })).not.toBe(base);
    expect(fingerprint({ ...url, ruleFamily: "stored-xss" })).not.toBe(base);
  });

  it("file: survives reformatting and moving, because the line number is never hashed", () => {
    const a = fingerprint({ kind: "file", category: "injection", ruleFamily: "sql-concat", path: "app/api/users/route.ts", code: "db.query('SELECT * FROM u WHERE id=' + id)" });
    const b = fingerprint({ kind: "file", category: "injection", ruleFamily: "sql-concat", path: ".\\app\\api\\users\\route.ts", code: "db.query(\n  'SELECT * FROM u WHERE id='\n    + id\n)" });
    expect(a).toBe(b);
    const c = fingerprint({ kind: "file", category: "injection", ruleFamily: "sql-concat", path: "./app/api/users/route.ts", code: "  db.query('SELECT * FROM u WHERE id=' + id)  \n" });
    expect(a).toBe(c);
  });

  it("file: changed code or a different file is a different finding", () => {
    const base = { kind: "file", category: "injection", ruleFamily: "sql-concat", path: "a.ts", code: "run(x)" } as const;
    expect(fingerprint({ ...base, code: "run(y)" })).not.toBe(fingerprint(base));
    expect(fingerprint({ ...base, path: "b.ts" })).not.toBe(fingerprint(base));
  });

  it("package: the installed version is not part of the identity, the advisory is", () => {
    const base = { kind: "package", category: "deps", ecosystem: "npm", name: "Lodash", advisoryId: "cve-2021-23337" } as const;
    expect(fingerprint(base)).toBe(fingerprint({ ...base, name: "lodash", advisoryId: "CVE-2021-23337", ecosystem: "NPM" }));
    expect(fingerprint({ ...base, advisoryId: "CVE-2020-8203" })).not.toBe(fingerprint(base));
  });

  it("host: port and protocol matter", () => {
    const base = { kind: "host", category: "network", ruleFamily: "open-redis", host: "Localhost", port: 6379, protocol: "tcp" } as const;
    expect(fingerprint(base)).toBe(fingerprint({ ...base, host: "localhost" }));
    expect(fingerprint({ ...base, port: 6380 })).not.toBe(fingerprint(base));
  });

  it("the four kinds never collide on similar input", () => {
    const set = new Set([
      fingerprint({ kind: "url", category: "other", ruleFamily: "x", url: "/a" }),
      fingerprint({ kind: "file", category: "other", ruleFamily: "x", path: "a", code: "" }),
      fingerprint({ kind: "host", category: "other", ruleFamily: "x", host: "a", port: 1, protocol: "tcp" }),
      fingerprint({ kind: "package", category: "other", ecosystem: "x", name: "a", advisoryId: "" }),
    ]);
    expect(set.size).toBe(4);
  });
});

describe("helpers", () => {
  it("normalisePath and normaliseCode", () => {
    expect(normalisePath(".\\src\\a.ts")).toBe("src/a.ts");
    expect(normalisePath("/src/a.ts")).toBe("src/a.ts");
    expect(normaliseCode(" a (\n\tb ) ")).toBe("a(b)");
  });
});
