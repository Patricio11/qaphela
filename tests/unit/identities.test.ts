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
    label: " user A ", role: "user", kind: "form", username: "a@app.test", secret: " spaced pass ", headerName: "", loginPath: "/app/login", usernameField: "email", passwordField: "pass", tokenField: "", otp: false, otpSecret: "", otpField: "code", otpPath: "", checkPath: "/app/me", checkText: "", avoidPaths: "/app/billing\n", logoutPath: "", logoutMethod: "GET", markers: "", enabled: true, testAccount: true,
  };
  const errorsOf = (input: Partial<IdentityInput>, saved: Parameters<typeof validateIdentity>[2] = null) => {
    const result = validateIdentity({ ...form, ...input }, target, saved);
    return result.ok ? {} : result.fieldErrors;
  };

  it("keeps a password exactly as typed and tidies the rest", () => {
    expect(validateIdentity(form, target, null)).toEqual({
      ok: true,
      value: { label: "user A", role: "user", kind: "form", secret: " spaced pass ", otpSecret: null, enabled: true, settings: { loginPath: "/app/login", usernameField: "email", passwordField: "pass", username: "a@app.test", checkPath: "/app/me", avoidPaths: ["/app/billing"] } },
    });
  });
  it("takes private texts that can prove something, and never a credential", () => {
    const markers = (text: string) => validateIdentity({ ...form, markers: text }, target, null);
    expect(markers(" Marlin Quay 4471 \n\nMarlin Quay 4471\nTern Harbour")).toMatchObject({ ok: true, value: { settings: { markers: ["Marlin Quay 4471", "Tern Harbour"] } } });
    expect(errorsOf({ markers: "short" }).markers).toMatch(/at least 8/);
    expect(errorsOf({ markers: "a@app.test" }).markers).toMatch(/sign-in name/);
    expect(errorsOf({ secret: "spaced-pass-1", markers: "my spaced-pass-1 note" }).markers).toMatch(/Never a credential/);
    expect(errorsOf({ markers: Array.from({ length: 6 }, (_, i) => `text number ${i}`).join("\n") }).markers).toMatch(/at most 5/);
  });
  it("refuses an account nobody confirmed is a test account", () => {
    expect(errorsOf({ testAccount: false })).toHaveProperty("testAccount");
  });
  it("refuses addresses outside the scope or on another host", () => {
    expect(errorsOf({ checkPath: "/admin" }).checkPath).toMatch(/outside the target's scope/);
    expect(errorsOf({ loginPath: "//evil.test/login" })).toHaveProperty("loginPath");
    expect(errorsOf({ loginPath: "https://evil.test/login" })).toHaveProperty("loginPath");
  });
  it("takes a sign-out address for a sign-in it can repeat, and not the signed-in check", () => {
    const value = (input: Partial<IdentityInput>) => {
      const result = validateIdentity({ ...form, ...input }, target, null);
      return result.ok ? result.value.settings : result.fieldErrors;
    };
    expect(value({ logoutPath: "/app/leave", logoutMethod: "POST" })).toMatchObject({ logoutPath: "/app/leave", logoutMethod: "POST" });
    expect(value({ logoutPath: "/app/leave", logoutMethod: "DELETE" })).toMatchObject({ logoutMethod: "GET" });
    expect(value({ logoutPath: "/elsewhere" })).toHaveProperty("logoutPath", "This path is outside the target's scope, so the scan may not open it.");
    expect(value({ logoutPath: "/app/me" }).logoutPath).toMatch(/signed-in check/);
    expect(value({ kind: "cookie", secret: "sid=1", logoutPath: "/app/leave" })).not.toHaveProperty("logoutPath");
  });
  it("keeps a saved credential only for the same kind and the same origin", () => {
    expect(errorsOf({ secret: "" })).toHaveProperty("secret");
    expect(errorsOf({ secret: "" }, { kind: "form", origin: "https://app.test" })).toEqual({});
    expect(errorsOf({ secret: "" }, { kind: "json", origin: "https://app.test" })).toHaveProperty("secret");
    expect(errorsOf({ secret: "" }, { kind: "form", origin: "https://old.test" })).toHaveProperty("secret");
  });
  it("takes a setup key for two-factor codes, keeps a saved one, and drops it when the box is cleared", () => {
    const otp = (input: Partial<IdentityInput>, saved: Parameters<typeof validateIdentity>[2] = null) => validateIdentity({ ...form, otp: true, ...input }, target, saved);
    const saved = { kind: "form" as const, origin: "https://app.test", otpSecret: "v1:x" };
    expect(otp({ otpSecret: " JBSW Y3DP " })).toMatchObject({ ok: true, value: { otpSecret: "JBSW Y3DP", settings: { otpField: "code" } } });
    expect(otp({}, saved)).toMatchObject({ ok: true, value: { otpSecret: "keep" } });
    expect(otp({ otp: false }, saved)).toMatchObject({ ok: true, value: { otpSecret: null } });
    expect(errorsOf({ otp: true })).toHaveProperty("otpSecret");
    expect(errorsOf({ otp: true }, { ...saved, origin: "https://old.test" })).toHaveProperty("otpSecret");
    expect(errorsOf({ otp: true, otpSecret: "123456" }).otpSecret).toMatch(/valid for seconds/);
    expect(errorsOf({ otp: true, otpSecret: "JBSWY3DP", kind: "json", otpPath: "/verify" }).otpPath).toMatch(/outside the target's scope/);
  });
  it("asks for no credential when a person signs in by hand, and never carries a session to another address", () => {
    const hand = (saved: Parameters<typeof validateIdentity>[2]) => validateIdentity({ ...form, kind: "browser", secret: "" }, target, saved);
    expect(hand(null)).toMatchObject({ ok: true, value: { secret: "{}", settings: { loginPath: "/app/login" } } });
    expect(hand({ kind: "browser", origin: "https://app.test" })).toMatchObject({ ok: true, value: { secret: null } });
    expect(hand({ kind: "browser", origin: "https://old.test" })).toMatchObject({ ok: true, value: { secret: "{}" } });
  });
  it("refuses a header or cookie that would break the request or redirect it", () => {
    expect(errorsOf({ kind: "header", headerName: "Host", secret: "x" })).toHaveProperty("headerName");
    for (const headerName of ["X-Forwarded-Host", "X-Original-URL", "X-HTTP-Method-Override", "Forwarded"]) expect(errorsOf({ kind: "header", headerName, secret: "x" }), headerName).toHaveProperty("headerName");
    expect(errorsOf({ kind: "header", headerName: "X-Api-Key", secret: "x" })).not.toHaveProperty("headerName");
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
  it("signs in after the visitor's crawl and before the tools that load the target, and lists the same steps it runs", () => {
    for (const profile of ["recon", "standard", "deep"] as const) {
      const plan = planFor(profile, { identities: [a] });
      const first = plan.findIndex((step) => step.identity);
      expect(plan.slice(0, first).map((step) => step.tool)).toEqual(["httpx", "katana", "testssl", ...(profile === "recon" ? [] : ["network", "trivy-image", "syft", "trivy", "osv-scanner", "gitleaks", "opengrep", "routes", "gitleaks-scripts"])]);
      expect(plan.slice(first).filter((step) => step.identity !== a).map((step) => step.tool)).toEqual({ recon: ["headers"], standard: ["access", "exposure", "headers", "config", "payment-pages", "route-visitor", "zap", "nuclei", "schemathesis", "verify"], deep: ["access", "exposure", "headers", "config", "payment-pages", "route-visitor", "zap", "nuclei", "schemathesis", "oob", "verify"] }[profile]);
      expect(plan[first]?.tool).toBe("sign-in");
      expect(stepsFor(profile, { identities: [a] }).slice(1).map((step) => step.title)).toEqual(plan.map((step) => step.title));
    }
  });
  it("only crawls and reads while signed in, on Deep too", () => {
    expect(planFor("deep", { identities: [a] }).filter((step) => step.identity).map((step) => step.tool)).toEqual(["sign-in", "katana", "zap", "session"]);
    expect(planFor("recon", { identities: [a] }).some((step) => step.tool === "access")).toBe(false);
    // Level 2: the title of the signed-in ZAP step says what it will do, on Deep only and only with the yes.
    const zapTitle = (profile: "standard" | "deep", activeSignedIn?: true) => planFor(profile, { identities: [a], ...(activeSignedIn ? { activeSignedIn } : {}) }).find((step) => step.tool === "zap" && step.identity)?.title;
    expect(zapTitle("deep")).toContain("passive only");
    expect(zapTitle("deep", true)).toContain("passive, then active as this identity");
    expect(zapTitle("standard", true)).toContain("passive only");
    expect(planFor("standard").some((step) => step.tool === "access")).toBe(false);
    expect(planFor("recon", { identities: [a] }).filter((step) => step.identity).map((step) => step.tool)).toEqual(["sign-in", "katana"]);
  });
});
