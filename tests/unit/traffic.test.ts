import { describe, expect, it } from "vitest";
import { cleanBody, cleanRequestHeaders, cleanResponseHeaders, cleanUrl, MAX_BODY } from "@/lib/traffic/clean";
import { MAX_IMPORT_REQUESTS, readTraffic } from "@/lib/traffic/import";

const scope = { origins: [{ host: "app.test", port: 443 }], pathPrefixes: ["/"] };
const SECRET = "s3cr3t-value-98765";

describe("what a recording loses before it is stored", () => {
  it("removes credentials from request headers instead of masking them", () => {
    expect(
      cleanRequestHeaders({ Host: "app.test", Accept: "text/html", Cookie: `sid=${SECRET}`, Authorization: `Bearer ${SECRET}`, "X-CSRF-Token": SECRET, "X-Api-Key": SECRET, ":authority": "app.test", Referer: `https://app.test/a?token=${SECRET}` }),
    ).toEqual({ accept: "text/html", referer: "https://app.test/a?token=****" });
  });
  it("masks secrets in an address and keeps the parameter names", () => {
    expect(cleanUrl(`https://u:p@app.test/cb?code=${SECRET}&page=2&session_id=${SECRET}#${SECRET}`)).toBe("https://app.test/cb?code=****&page=2&session_id=****");
  });
  it("masks cookies, secret headers and tokens in a redirect, relative or not", () => {
    expect(cleanResponseHeaders({ "Set-Cookie": [`sid=${SECRET}; Path=/; HttpOnly`], Location: `/cb?code=${SECRET}`, "X-Auth-Token": SECRET, "Content-Type": "text/html" })).toEqual({
      "set-cookie": ["sid=****; Path=/; HttpOnly"],
      location: "/cb?code=****",
      "x-auth-token": "****",
      "content-type": "text/html",
    });
  });
  it("masks secret fields in JSON and in a form, and leaves the others", () => {
    expect(cleanBody(`{"user":{"name":"Ann","token": "${SECRET}","pin":1234},"author":"Bo"}`, "application/json")).toBe('{"user":{"name":"Ann","token": "****","pin":"****"},"author":"Bo"}');
    expect(cleanBody(`email=a%40b.c&pass=${SECRET}&csrf=${SECRET}`, "application/x-www-form-urlencoded")).toBe("email=a%40b.c&pass=****&csrf=****");
    // A file of settings that a target hands out: no value is kept, also where the name does not say "secret".
    expect(cleanBody(`# settings\nAPP_ENV=production\nAPP_KEY=base64:${SECRET}\nexport MAIL_HOST = "smtp.${SECRET}.test"\n`, "text/plain")).toBe("# settings\nAPP_ENV=****\nAPP_KEY=****\nexport MAIL_HOST =****\n");
    // One line with an equals sign is no such file.
    expect(cleanBody("total=5 of the items", "text/plain")).toBe("total=5 of the items");
  });
  it("masks a secret that the length limit cuts in half", () => {
    const body = `${" ".repeat(MAX_BODY - 20)}"password":"${SECRET}"`;
    expect(cleanBody(body, "application/json")).not.toContain("s3cr");
  });
});

const harEntry = (url: string, over: Record<string, unknown> = {}) => ({
  request: { method: "GET", url, headers: [{ name: "Cookie", value: `sid=${SECRET}` }, { name: "Accept", value: "*/*" }], ...over },
  response: { status: 200, content: { mimeType: "text/html", text: `private page ${SECRET}` } },
});
const har = (entries: unknown[]) => JSON.stringify({ log: { entries } });

describe("HAR import", () => {
  it("keeps the shape of requests in scope and drops the rest, credentials and answers included", () => {
    const result = readTraffic(
      har([
        harEntry("https://app.test/orders?id=1"),
        harEntry("https://app.test/orders?id=2"),
        harEntry("https://cdn.example/x.js"),
        harEntry("http://app.test/plain"),
        harEntry("https://app.test/login", { method: "POST", headers: [{ name: "content-type", value: "application/json" }], postData: { text: `{"email":"a@b.c","password":"${SECRET}"}` } }),
        { request: {} },
      ]),
      scope,
    );
    expect(result).toMatchObject({ format: "har", offScope: 2, duplicates: 1, unreadable: 1, truncated: false });
    expect(result.kept.map((r) => `${r.method} ${r.url}`)).toEqual(["GET https://app.test/orders?id=1", "POST https://app.test/login"]);
    expect(result.kept[1]?.requestBody).toBe('{"email":"a@b.c","password":"****"}');
    expect(JSON.stringify(result)).not.toContain(SECRET);
    expect(JSON.stringify(result)).not.toContain("private page");
  });
  it("stops at the limit and says so", () => {
    const result = readTraffic(har(Array.from({ length: MAX_IMPORT_REQUESTS + 5 }, (_, i) => harEntry(`https://app.test/p/${i}`))), scope);
    expect(result.kept).toHaveLength(MAX_IMPORT_REQUESTS);
    expect(result.truncated).toBe(true);
  });
  it("says what is wrong with a file that is neither", () => {
    expect(() => readTraffic("{oops", scope)).toThrow(/not valid JSON/);
    expect(() => readTraffic('{"a":1}', scope)).toThrow(/no list of entries/);
    expect(() => readTraffic("hello", scope)).toThrow(/neither/);
    expect(() => readTraffic("<html></html>", scope)).toThrow(/not a list of items/);
  });
});

describe("Burp import", () => {
  const b64 = (text: string) => `base64="true"><![CDATA[${Buffer.from(text).toString("base64")}]]>`;
  it("reads base64 and plain items, and strips the same things", () => {
    const xml = `<?xml version="1.0"?><!DOCTYPE items [<!ELEMENT items (item*)>]><items burpVersion="2025.1">
      <item><url><![CDATA[https://app.test/api/orders]]></url><status>201</status>
        <request ${b64(`POST /api/orders HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/json\r\nAuthorization: Bearer ${SECRET}\r\n\r\n{"qty":2}`)}</request>
        <response ${b64(`HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n\r\n{"private":"${SECRET}"}`)}</response></item>
      <item><url>https://app.test/a?x=1&amp;y=2</url><request base64="false"><![CDATA[GET /a?x=1&y=2 HTTP/1.1
Host: app.test

]]></request><status></status></item>
      <item><url><![CDATA[https://other.example/]]></url><request ${b64("GET / HTTP/1.1\r\nHost: other.example\r\n\r\n")}</request></item></items>`;
    const result = readTraffic(xml, scope);
    expect(result).toMatchObject({ format: "burp", offScope: 1, unreadable: 0 });
    expect(result.kept).toEqual([
      { method: "POST", url: "https://app.test/api/orders", requestHeaders: { "content-type": "application/json" }, requestBody: '{"qty":2}', status: 201, responseHeaders: { "content-type": "application/json" } },
      { method: "GET", url: "https://app.test/a?x=1&y=2", requestHeaders: {}, requestBody: null, status: null, responseHeaders: {} },
    ]);
    expect(JSON.stringify(result)).not.toContain(SECRET);
  });
});
