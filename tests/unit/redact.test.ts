import { describe, expect, it } from "vitest";
import { redactHeaderValue, redactSecrets } from "@/lib/engine/redact";

describe("redactHeaderValue", () => {
  it("masks a cookie's value and keeps its name and attributes, which are the evidence", () => {
    expect(redactHeaderValue("Set-Cookie", "sid=abc123def; Path=/; HttpOnly; SameSite=Lax")).toBe("sid=****; Path=/; HttpOnly; SameSite=Lax");
    expect(redactHeaderValue("set-cookie", "novalue")).toBe("****");
  });
  it("masks credentials and keeps the scheme", () => {
    expect(redactHeaderValue("Authorization", "Bearer abc.def.ghi")).toBe("Bearer ****");
    expect(redactHeaderValue("authorization", "Basic dXNlcjpwYXNz")).toBe("Basic ****");
    expect(redactHeaderValue("Cookie", "sid=abc; theme=dark")).toBe("****");
    expect(redactHeaderValue("X-Api-Key", "k-123456")).toBe("****");
  });
  it("leaves ordinary headers alone", () => {
    expect(redactHeaderValue("Server", "nginx/1.18.0")).toBe("nginx/1.18.0");
    expect(redactHeaderValue("Content-Type", "text/html; charset=utf-8")).toBe("text/html; charset=utf-8");
  });
});

describe("redactSecrets", () => {
  it.each([
    ["a JWT", "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U end", "token eyJ**** end"],
    ["an AWS key id", "key AKIAIOSFODNN7EXAMPLE here", "key AKIA**** here"],
    ["a bearer token in text", "Authorization: Bearer abcdef1234567890", "Authorization: Bearer ****"],
    ["a cookie in httpx JSON", '"set_cookie":"sid=SECRETVALUE123; Path=/"', '"set_cookie":"sid=****; Path=/"'],
    ["a cookie in a header line", "Set-Cookie: session=deadbeef; HttpOnly", "Set-Cookie: session=****; HttpOnly"],
    ["a password in a query string", "POST /login?user=a&password=hunter2secret&x=1", "POST /login?user=a&password=****&x=1"],
    ["a JSON api key", '{"api_key":"sk_live_abcdef"}', '{"api_key":"****"}'],
  ])("masks %s", (_name, input, expected) => {
    expect(redactSecrets(input)).toBe(expected);
  });

  it("masks a key by its form, whatever it is called, and keeps the start that says which kind it is", () => {
    // Put together here, so that no text in the form of a key lies in this repository.
    const tail = "a1B2c3D4".repeat(5);
    const forms: [string, string][] = [
      [`const k = "sk_${"live"}_${tail}";`, 'const k = "sk_live_****";'],
      [`x: 'rk_${"test"}_${tail}'`, "x: 'rk_test_****'"],
      [`t=gh${"p"}_${tail}`, "t=ghp_****"],
      [`github${"_pat"}_${tail}_${tail}`, "github_pat_****"],
      [`slack xox${"b"}-1234567890-${tail}`, "slack xoxb-****"],
      [`-----BEGIN RSA ${"PRIVATE"} KEY-----\nMIIEow${tail}\n${tail}\n-----END RSA PRIVATE KEY-----\nafter`, "-----BEGIN RSA PRIVATE KEY-----****\nafter"],
      [`-----BEGIN ${"PRIVATE"} KEY-----\nMIIEow${tail}`, "-----BEGIN PRIVATE KEY-----****"],
    ];
    for (const [input, expected] of forms) {
      expect(redactSecrets(input), expected).toBe(expected);
      expect(redactSecrets(expected)).toBe(expected);
    }
    // What a browser may have, and what only looks alike, stays.
    for (const plain of [`pk_live_${tail}`, "sk_live_short", "task_live_updatesareenablednow", "ghp_short", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"]) expect(redactSecrets(plain)).toBe(plain);
  });

  it("is safe to run twice and leaves ordinary text alone", () => {
    const once = redactSecrets('"set_cookie":"sid=SECRETVALUE123; Path=/" password=hunter2secret');
    expect(redactSecrets(once)).toBe(once);
    const plain = '{"url":"http://localhost:3000/","status_code":200,"title":"Password reset"}';
    expect(redactSecrets(plain)).toBe(plain);
  });
});

describe("cookies a scanner prints", () => {
  // Each line is the shape a real tool wrote to its log in a scan of the planted app.
  it.each([
    ["katana's request headers", '"Accept":"*/*","Cookie":"sid=PLANTEDSESSION123; theme=dark","Referer":"http://localhost:4393/"', '"Accept":"*/*","Cookie":"sid=****; theme=****","Referer":"http://localhost:4393/"'],
    ["a raw request inside ZAP's JSON", "cache-control: no-cache\\r\\nCookie: sid=PLANTEDSESSION123\\r\\n\\r\\n", "cache-control: no-cache\\r\\nCookie: sid=****\\r\\n\\r\\n"],
    ["a cookie nuclei extracted", '"extracted-results":["sid=PLANTEDSESSION123; Path=/"]', '"extracted-results":["sid=****; Path=/"]'],
    ["a cookie quoted in a description", "Extracted: sid=PLANTEDSESSION123; Path=/; HttpOnly", "Extracted: sid=****; Path=/; HttpOnly"],
  ])("masks %s", (_name, input, expected) => {
    const once = redactSecrets(input);
    expect(once).toBe(expected);
    expect(redactSecrets(once)).toBe(once);
  });

  it("leaves text that only mentions cookies alone", () => {
    for (const plain of ["Cookie No HttpOnly Flag", "The cookie sid has no SameSite attribute.", "/search?q=shoes; then Path=/ is shown", '"title":"Cookie policy"']) {
      expect(redactSecrets(plain)).toBe(plain);
    }
  });
});
