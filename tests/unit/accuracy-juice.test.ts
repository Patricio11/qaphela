import { describe, expect, it } from "vitest";
import { JUICE, juiceOutside, juiceWithSource, LEFT_OUT } from "../accuracy/juice-shop";
import { JUDGED, verdictOf } from "../accuracy/juice-judged";
import { report } from "../accuracy/report";
import { type Alarm, score, type Reported } from "../accuracy/score";

const seen = (more: Partial<Reported>): Reported => ({ rules: ["zap:40018"], at: "/", title: "x", category: "injection", severity: "high", verification: "unverified", ...more });

describe("the answer key of Juice Shop", () => {
  it("has every one of the published challenges once, as a weakness or left out with a reason", () => {
    const all = [...JUICE.flatMap((one) => one.challenges), ...Object.keys(LEFT_OUT)];
    expect(all.filter((key, i) => all.indexOf(key) !== i)).toEqual([]);
    // As many as data/static/challenges.yml of v20.5.0 holds.
    expect(all).toHaveLength(118);
  });
  it("names each weakness once, and each can be found somewhere", () => {
    expect(new Set(JUICE.map((one) => one.what)).size).toBe(JUICE.length);
    for (const one of JUICE) expect(one.outside ?? one.source, one.what).toBeDefined();
    expect(juiceWithSource()).toHaveLength(JUICE.length);
    expect(juiceOutside().length).toBeLessThan(JUICE.length);
  });
  it("takes a finding only at its place and only of its kind", () => {
    const found = (one: Reported) => score({ planted: juiceWithSource() }, [one]).found.map((f) => f.what);
    expect(found(seen({ at: "/rest/products/search?q=1" }))).toEqual(["SQL injection in the product search"]);
    expect(found(seen({ at: "routes/search.ts:22", rules: ["opengrep:js-sql-from-request"] }))).toEqual(["SQL injection in the product search"]);
    expect(found(seen({ at: "routes/search.ts:60" }))).toEqual([]);
    expect(found(seen({ at: "/rest/products/search?q=1", category: "headers" }))).toEqual([]);
  });
  it("judges what is beside the key, and leaves open what nobody looked at", () => {
    const alarm = (key: string, more: Partial<Alarm> = {}): Alarm => ({ key, title: "x", at: "/", category: "secrets", severity: "low", ...more });
    expect(verdictOf(alarm("gitleaks:jwt test/api/user.test.ts:280"))).toBe("test-data");
    expect(verdictOf(alarm("gitleaks:generic-api-key data/static/users.yml:88"))).toBe("right");
    expect(verdictOf(alarm("opengrep:js-html-from-request routes/chat.ts:219"))).toBe("wrong");
    expect(verdictOf(alarm("opengrep:js-html-from-request routes/other.ts:1"))).toBe("open");
    expect(verdictOf(alarm("trivy:CVE-1 tar", { category: "deps" }))).toBe("open");
    for (const one of JUDGED) expect(one.why.length, String(one.key)).toBeGreaterThan(20);
  });
  it("has a section of its own in the report and leaves the headline alone", () => {
    const apart = { day: "2026-12-30", targets: [{ id: "juice-outside", about: "the shop" }], results: { "juice-outside": { score: score({ planted: juiceOutside() }, [seen({ at: "/rest/products/search?q=1" }), seen({ rules: ["zap:3-1"], at: "/socket.io/?sid=1" })]), problems: [], seconds: 1 } } };
    const page = report({}, [], [], "2026-12-29", apart);
    expect(page).toContain("**0 of 0 planted mistakes were found");
    expect(page).toContain("| juice-outside | the shop | 44 | 1 | 2.2% | 1 | 1 |");
    expect(page).toContain("| Wrong | 1 |");
  });
});
