import { describe, expect, it } from "vitest";
import { checkOf, normaliseTestssl } from "@/lib/engine/normalisers/testssl";
import { normaliseZap, zapCategory, zapShownCategory } from "@/lib/engine/normalisers/zap";
import { isSaId, luhn } from "@/lib/engine/sensitive";
import type { ZapAlert } from "@/lib/runners/zap";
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

describe("ZAP: a number that looks like a time", () => {
  it("is no finding, and the alert beside it still is", () => {
    const alert = (pluginId: number, name: string): ZapAlert => ({ pluginId, alertRef: String(pluginId), name, risk: 1, confidence: 1, description: "", solution: "", references: [], cwe: 497, count: 1, instances: [{ uri: "https://shop.example.test/api/customers", method: "GET", param: "", attack: "", evidence: "1674130131", otherInfo: "", requestHeader: "", requestBody: "", responseHeader: "HTTP/1.1 200 OK", responseBody: "" }] });
    const { drafts } = normaliseZap([alert(10096, "Timestamp Disclosure"), alert(2, "Private IP Disclosure")], { origins: [{ host: "shop.example.test", port: 443 }], pathPrefixes: ["/"] });
    expect(drafts.map((draft) => draft.title)).toEqual(["Private IP Disclosure"]);
  });
});

describe("ZAP: a card number that is an identity number", () => {
  const seen = (...evidence: string[]): ZapAlert => ({ pluginId: 10062, alertRef: "10062", name: "PII Disclosure", risk: 3, confidence: 3, description: "", solution: "", references: [], cwe: 359, count: evidence.length, instances: evidence.map((one) => ({ uri: "https://shop.example.test/api/customers", method: "GET", param: "", attack: "", evidence: one, otherInfo: "", requestHeader: "", requestBody: "", responseHeader: "HTTP/1.1 200 OK", responseBody: "" })) });
  const found = (alert: ZapAlert) => normaliseZap([alert], { origins: [{ host: "shop.example.test", port: 443 }], pathPrefixes: ["/"] }).drafts.length;
  // Made up: 18 August 1967, and the public test number of a card scheme.
  const start = "670818500008";
  const id = [...Array(10).keys()].map((digit) => `${start}${digit}`).find(luhn) ?? "";

  it("is not reported as a leaked card", () => {
    expect(isSaId(id)).toBe(true);
    expect(found(seen(id))).toBe(0);
  });

  it("does not hide a real card, alone or beside it", () => {
    expect(found(seen("4111111111111111"))).toBe(1);
    expect(found(seen(id, "4111111111111111"))).toBe(1);
    // Thirteen digits that start the same way and hold no date.
    expect(found(seen("6799990139001"))).toBe(1);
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
