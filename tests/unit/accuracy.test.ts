import { describe, expect, it } from "vitest";
import { KNOWN, NOT_MEASURED } from "../accuracy/known-answers";
import { report } from "../accuracy/report";
import { type Answers, byCategory, percent, precision, recall, type Reported, type Results, score, total, worse } from "../accuracy/score";

const one = (rule: string, at: string, more: Partial<Reported> = {}): Reported => ({ rules: [rule], at, title: rule, category: "config", severity: "high", verification: "unverified", ...more });
const answers: Answers = {
  planted: [
    { what: "The .git folder", category: "config", rule: /^config:git$/ },
    { what: "A script", category: "xss", rule: /^zap:40012$/, at: /^\/search/ },
  ],
  background: [{ what: "No policy", category: "headers", rule: /^headers:csp$/ }],
  asked: [{ what: "The staff", category: "info_leak", rule: /^exposure:/, at: /^\/staff/ }],
};

describe("the accuracy scorecard counts", () => {
  it("each finding in one place, and what nobody explained as a false alarm", () => {
    const got = score(answers, [one("config:git", "/.git/HEAD"), one("headers:csp", "/"), one("exposure:x", "/staff"), one("zap:40012", "/notes?q=1", { category: "xss" })]);
    expect(got.found.map((f) => f.what)).toEqual(["The .git folder"]);
    expect(got.missed.map((m) => m.what)).toEqual(["A script"]);
    expect(got.falseAlarms.map((a) => a.key)).toEqual(["zap:40012 /notes"]);
    expect([got.background, got.asked.length, got.refuted]).toEqual([1, 1, 0]);
  });

  it("a finding that the second method took back as neither found nor a false alarm", () => {
    const got = score(answers, [one("zap:40012", "/search?q=1", { verification: "refuted" }), one("zap:40012", "/notes?q=1", { verification: "refuted" })]);
    expect(got.missed.map((m) => m.what)).toContain("A script");
    expect([got.found.length, got.falseAlarms.length, got.refuted]).toEqual([0, 0, 2]);
  });

  it("the same false alarm with two payloads once", () => {
    expect(score(answers, [one("zap:1", "/a?q=1"), one("zap:1", "/a?q=2")]).falseAlarms).toHaveLength(1);
  });

  it("shares that are never rounded up to a whole and never made up", () => {
    expect(percent(recall({ planted: 1000, found: 999, falseAlarms: 0 }))).toBe("99.9%");
    expect(percent(0.99999)).toBe("99.9%");
    expect(percent(recall({ planted: 100, found: 29, falseAlarms: 0 }))).toBe("29%");
    expect(recall({ planted: 0, found: 0, falseAlarms: 3 })).toBeNull();
    expect(precision({ planted: 2, found: 0, falseAlarms: 0 })).toBeNull();
    expect(percent(precision({ planted: 4, found: 3, falseAlarms: 1 }))).toBe("75%");
  });

  it("the sums by kind", () => {
    const lines = byCategory([score(answers, [one("config:git", "/.git/HEAD"), one("zap:1", "/")]), score({ planted: [] }, [one("zap:1", "/")])]);
    expect(lines.get("config")).toEqual({ planted: 1, found: 1, falseAlarms: 2 });
    expect(total(lines.values())).toEqual({ planted: 2, found: 1, falseAlarms: 2 });
  });
});

describe("a run is compared with the accepted one", () => {
  const result = (reported: Reported[], problems: string[] = []): Results => ({ site: { score: score(answers, reported), problems, seconds: 1 } });
  const good = [one("config:git", "/.git/HEAD"), one("zap:40012", "/search?q=1", { category: "xss" })];

  it("the same or better is no complaint", () => {
    expect(worse(result(good), result(good))).toEqual([]);
    expect(worse(result([]), result(good))).toEqual([]);
    expect(worse(result([...good, one("zap:1", "/a?q=1")]), result([...good, one("zap:1", "/a?q=2")]))).toEqual([]);
  });

  it("a mistake that is no longer found, a new false alarm and a step that failed are", () => {
    expect(worse(result(good), result([good[0]!, one("zap:1", "/a")], ["the step failed"]))).toEqual(["site: the step failed", "site: not found: A script", "site: false alarm: zap:1 (/a)"]);
  });

  it("what was never accepted is said too", () => {
    expect(worse({}, result([]))).toHaveLength(2);
  });
});

describe("the known answers", () => {
  const targets = KNOWN.flatMap((group) => group.targets);

  it("name each target and each mistake once, so that none hides another", () => {
    expect(new Set(targets.map((target) => target.id)).size).toBe(targets.length);
    // Juice Shop is scanned twice on one address, one after the other.
    const beside = KNOWN.filter((group) => !group.apart).flatMap((group) => group.targets);
    expect(new Set(beside.map((target) => target.baseUrl)).size).toBe(beside.length);
    for (const target of targets) expect(new Set(target.planted.map((answer) => answer.what)).size, target.id).toBe(target.planted.length);
  });

  it("have copies without a mistake, which measure the false alarms", () => {
    expect(targets.filter((target) => target.planted.length === 0).length).toBeGreaterThanOrEqual(8);
  });

  it("make a report that says what was missed, what was wrong and what was not measured", () => {
    const results: Results = Object.fromEntries(targets.map((target) => [target.id, { score: score(target, [one("zap:1", "/odd|place")]), problems: [], seconds: 2 }]));
    const page = report(results, targets, NOT_MEASURED, "2026-12-29");
    const planted = targets.reduce((sum, target) => sum + target.planted.length, 0);
    expect(page).toContain(`**0 of ${planted} planted mistakes were found (0%). ${targets.length} things were reported that are not so.**`);
    expect(page).toContain("- shop-weak: SQL injection in a number");
    expect(page).toContain("- shop-safe: zap:1, high (`/odd|place`)");
    for (const item of NOT_MEASURED) expect(page).toContain(item);
  });
});
