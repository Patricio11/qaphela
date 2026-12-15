import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { type IdentityInput, sendsInClear, validateIdentity } from "@/lib/identities/validate";
import { planFor, stepsFor } from "@/lib/scan/plan";
import { decryptSecret, encryptSecret, identityContext, vaultReady } from "@/lib/vault";

const KEY = randomBytes(32).toString("base64");

describe("the credential vault", () => {
  const context = identityContext("id-1", "https://app.test");
  const stored = encryptSecret("pässword 1", context, KEY);

  it("gives back what was stored, and stores nothing readable", () => {
    expect(decryptSecret(stored, context, KEY)).toBe("pässword 1");
    expect(stored).toMatch(/^v1:/);
    expect(Buffer.from(stored.slice(3), "base64").toString("latin1")).not.toContain("word 1");
    expect(encryptSecret("pässword 1", context, KEY)).not.toBe(stored);
  });
  it("refuses another key, another identity, another origin and a changed ciphertext, without saying the secret", () => {
    const flipped = Buffer.from(stored.slice(3), "base64");
    flipped[flipped.length - 1] = (flipped.at(-1) ?? 0) ^ 1;
    const attempts = [
      () => decryptSecret(stored, context, randomBytes(32).toString("base64")),
      () => decryptSecret(stored, identityContext("id-2", "https://app.test"), KEY),
      () => decryptSecret(stored, identityContext("id-1", "https://other.test"), KEY),
      () => decryptSecret(`v1:${flipped.toString("base64")}`, context, KEY),
      () => decryptSecret("v1:AAAA", context, KEY),
    ];
    for (const attempt of attempts) expect(attempt).toThrow(/cannot be read with this QAPHELA_SECRET_KEY/);
  });
  it("will not work without a proper key", () => {
    expect(() => encryptSecret("x", context, "")).toThrow(/QAPHELA_SECRET_KEY is not set/);
    expect(() => encryptSecret("x", context, "c2hvcnQ=")).toThrow(/32 bytes/);
    expect(vaultReady(KEY)).toBe(true);
    expect(vaultReady("")).toBe(false);
  });
});

describe("validateIdentity", () => {
  const target = { baseUrl: "https://app.test/app", scope: { origins: [{ host: "app.test", port: 443 }], pathPrefixes: ["/app"] } };
  const form: IdentityInput = {
    label: " user A ", role: "user", kind: "form", username: "a@app.test", secret: " spaced pass ", headerName: "", loginPath: "/app/login", usernameField: "email", passwordField: "pass", tokenField: "", checkPath: "/app/me", checkText: "", avoidPaths: "/app/billing\n", enabled: true, testAccount: true,
  };
  const errorsOf = (input: Partial<IdentityInput>, saved: Parameters<typeof validateIdentity>[2] = null) => {
    const result = validateIdentity({ ...form, ...input }, target, saved);
    return result.ok ? {} : result.fieldErrors;
  };

  it("keeps a password exactly as typed and tidies the rest", () => {
    expect(validateIdentity(form, target, null)).toEqual({
      ok: true,
      value: { label: "user A", role: "user", kind: "form", secret: " spaced pass ", enabled: true, settings: { loginPath: "/app/login", usernameField: "email", passwordField: "pass", username: "a@app.test", checkPath: "/app/me", avoidPaths: ["/app/billing"] } },
    });
  });
  it("refuses an account nobody confirmed is a test account", () => {
    expect(errorsOf({ testAccount: false })).toHaveProperty("testAccount");
  });
  it("refuses addresses outside the scope or on another host", () => {
    expect(errorsOf({ checkPath: "/admin" }).checkPath).toMatch(/outside the target's scope/);
    expect(errorsOf({ loginPath: "//evil.test/login" })).toHaveProperty("loginPath");
    expect(errorsOf({ loginPath: "https://evil.test/login" })).toHaveProperty("loginPath");
  });
  it("keeps a saved credential only for the same kind and the same origin", () => {
    expect(errorsOf({ secret: "" })).toHaveProperty("secret");
    expect(errorsOf({ secret: "" }, { kind: "form", origin: "https://app.test" })).toEqual({});
    expect(errorsOf({ secret: "" }, { kind: "json", origin: "https://app.test" })).toHaveProperty("secret");
    expect(errorsOf({ secret: "" }, { kind: "form", origin: "https://old.test" })).toHaveProperty("secret");
  });
  it("refuses a header or cookie that would break the request or redirect it", () => {
    expect(errorsOf({ kind: "header", headerName: "Host", secret: "x" })).toHaveProperty("headerName");
    expect(errorsOf({ kind: "header", headerName: "", secret: "eyJabc" }).secret).toMatch(/Include the scheme/);
    expect(errorsOf({ kind: "header", headerName: "X-Api-Key", secret: "a\r\nHost: evil" })).toHaveProperty("secret");
    expect(errorsOf({ kind: "cookie", secret: "abc123" })).toHaveProperty("secret");
    expect(errorsOf({ kind: "cookie", secret: "sid=abc123; theme=dark" })).toEqual({});
  });
  it("knows when a credential crosses a network unencrypted", () => {
    expect([sendsInClear("http://app.test/"), sendsInClear("https://app.test/"), sendsInClear("http://localhost:3000/"), sendsInClear("http://[::1]:3000/")]).toEqual([true, false, false, false]);
  });
});

describe("the plan with identities", () => {
  const a = { id: "1", label: "user A", role: "user" };
  it("signs in after the anonymous tools, and lists the same steps it runs", () => {
    for (const profile of ["recon", "standard", "deep"] as const) {
      const plan = planFor(profile, [a]);
      const first = plan.findIndex((step) => step.identity);
      expect(plan.slice(first).every((step) => step.identity === a)).toBe(true);
      expect(plan[first]?.tool).toBe("sign-in");
      expect(stepsFor(profile, [a]).slice(1).map((step) => step.title)).toEqual(plan.map((step) => step.title));
    }
  });
  it("only crawls and reads while signed in, on Deep too", () => {
    expect(planFor("deep", [a]).filter((step) => step.identity).map((step) => step.tool)).toEqual(["sign-in", "katana", "zap"]);
    expect(planFor("recon", [a]).filter((step) => step.identity).map((step) => step.tool)).toEqual(["sign-in", "katana"]);
  });
});
