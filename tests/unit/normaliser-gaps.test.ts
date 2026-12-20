import { describe, expect, it } from "vitest";
import { checkOf, normaliseTestssl } from "@/lib/engine/normalisers/testssl";
import { zapCategory, zapShownCategory } from "@/lib/engine/normalisers/zap";
import type { TestsslEntry } from "@/lib/runners/testssl";

/**
 * The gaps of the normalisers that stored scans showed (Phase 5). Every line here is as a real scan
 * stored it: a target over TLS with a chain of two certificates, and Juice Shop for ZAP.
 */

const line = (id: string, severity: string, finding: string): TestsslEntry => ({ id, severity, finding, cve: null, cwe: null });
const CHAIN = [
  line("intermediate_cert_expiration <#1>", "HIGH", "expires <= 20 days"),
  line("intermediate_cert_notAfter <#1>", "HIGH", "2026-12-17 11:01"),
  line("intermediate_cert_notBefore <#1>", "LOW", "2026-12-15 11:01"),
  line("cert_trust_wildcard", "LOW", "trust is via wildcard"),
  line("intermediate_cert_expiration <#2>", "MEDIUM", "expires < 60 days"),
];

describe("testssl: a line about one certificate of several", () => {
  it("the check is the name without the number", () => {
    expect(checkOf("intermediate_cert_expiration <#1>")).toEqual({ check: "intermediate_cert_expiration", number: 1 });
    expect(checkOf("cert_trust <cert#2>")).toEqual({ check: "cert_trust", number: 2 });
    expect(checkOf("cert_trust")).toEqual({ check: "cert_trust", number: null });
    expect(checkOf("LOGJAM-common_primes")).toEqual({ check: "LOGJAM-common_primes", number: null });
  });

  it("has a title in words, and its dates are not findings of their own", () => {
    const drafts = normaliseTestssl(CHAIN, { host: "shop.example.test", port: 443 });
    expect(drafts.map((one) => [one.ruleId, one.title, one.severity])).toEqual([
      ["testssl:intermediate_cert_expiration <#1>", "A certificate of the chain is expired or close to expiry", "high"],
      ["testssl:cert_trust_wildcard", "The certificate matches the host name only through a wildcard", "low"],
      ["testssl:intermediate_cert_expiration <#2>", "A certificate of the chain is expired or close to expiry (certificate 2)", "medium"],
    ]);
    // What testssl said is still on the finding, word for word.
    expect(drafts[0]?.evidence).toEqual({ kind: "text", text: "intermediate_cert_expiration <#1>: expires <= 20 days" });
    expect(drafts[0]?.remediation).toContain("chain");
    // Two certificates are two findings.
    expect(new Set(drafts.map((one) => one.fingerprint)).size).toBe(3);
  });

  it("keeps the identity it had before, so a stored finding is the same finding", () => {
    const [before] = normaliseTestssl([line("intermediate_cert_expiration <#1>", "HIGH", "expires <= 20 days")], { host: "localhost", port: 4398 });
    // As the finding of the scans before this change was stored.
    expect(before?.ruleId).toBe("testssl:intermediate_cert_expiration <#1>");
    expect(before?.fingerprint).toBe(normaliseTestssl([line("intermediate_cert_expiration <#1>", "HIGH", "another text")], { host: "localhost", port: 4398 })[0]?.fingerprint);
  });

  it("on a local address a certificate of the chain is Info, as the certificate of the server is", () => {
    const local = normaliseTestssl(CHAIN, { host: "localhost", port: 4398 });
    expect(local.map((one) => one.severity)).toEqual(["info", "info", "info"]);
    expect(local[0]?.severityReasons.join(" ")).toContain("local address");
    expect(local[0]?.toolSeverity).toBe("HIGH");
  });

  it("a check that is not known gets a title without a date in it", () => {
    const [draft] = normaliseTestssl([line("some_new_check <#1>", "LOW", "renew before 2027-01-04 09:30, or 2027-02-01")], { host: "shop.example.test", port: 443 });
    expect(draft?.title).toBe("TLS check some_new_check: renew before a date, or a date");
  });
});

describe("ZAP: weaknesses that were shown under \"other\"", () => {
  it("are shown under what they are", () => {
    // Application Error Disclosure (90022), Debug Error Messages (10023), Session ID in URL Rewrite (3), Content-Type Header Missing (10019).
    expect([550, 1295, 598, 345].map(zapShownCategory)).toEqual(["info_leak", "info_leak", "auth", "headers"]);
  });

  it("and keep the category of their identity, so a stored finding is the same finding", () => {
    expect([550, 1295, 598, 345].map(zapCategory)).toEqual(["other", "other", "other", "other"]);
  });

  it("a weakness the first table knows is shown as it says, and one that no table knows stays \"other\"", () => {
    for (const cwe of [79, 89, 918, 352, 639, 693, 319, 1395, 798, 200, 16]) expect(zapShownCategory(cwe), String(cwe)).toBe(zapCategory(cwe));
    // User Controllable HTML Element Attribute (10031) names CWE-20, which says nothing of the kind of flaw.
    expect(zapShownCategory(20)).toBe("other");
    expect(zapShownCategory(null)).toBe("other");
  });
});
