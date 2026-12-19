import { describe, expect, it } from "vitest";
import { sayNotKept, trendCount, trendShape } from "@/lib/findings/trend";

describe("the line of counts on the Dashboard", () => {
  it("starts at zero at the bottom, so the highest count is at the top and half of it in the middle", () => {
    const shape = trendShape([0, 5, 10], 240, 64, 8);
    expect(shape.top).toBe(10);
    expect(shape.points).toEqual([
      { x: 8, y: 56, value: 0 },
      { x: 120, y: 32, value: 5 },
      { x: 232, y: 8, value: 10 },
    ]);
    expect(shape.line).toBe("8,56 120,32 232,8");
  });

  it("a small change stays small: 40 and 41 are almost level, not bottom and top", () => {
    const [a, b] = trendShape([40, 41], 240, 64, 8).points;
    expect(Math.abs((a?.y ?? 0) - (b?.y ?? 0))).toBeLessThan(2);
    expect(a?.y).toBeLessThan(12);
  });

  it("one count stands in the middle, and no count draws nothing", () => {
    expect(trendShape([7], 240, 64, 8).points).toEqual([{ x: 120, y: 8, value: 7 }]);
    expect(trendShape([], 240, 64, 8)).toEqual({ points: [], line: "", top: 1 });
  });

  it("scans that saw nothing lie on the bottom line, and nothing is divided by zero", () => {
    expect(trendShape([0, 0, 0], 240, 64, 8).points.map((point) => point.y)).toEqual([56, 56, 56]);
    expect(trendShape([0], 240, 64, 8).top).toBe(1);
  });

  it("a count that is no count is drawn as none, never below the line or outside the box", () => {
    const shape = trendShape([3, -2, Number.NaN, Number.POSITIVE_INFINITY, 6], 240, 64, 8);
    expect(shape.points.map((point) => point.value)).toEqual([3, 0, 0, 0, 6]);
    for (const point of shape.points) {
      expect(point.y).toBeGreaterThanOrEqual(8);
      expect(point.y).toBeLessThanOrEqual(56);
      expect(point.x).toBeGreaterThanOrEqual(8);
      expect(point.x).toBeLessThanOrEqual(232);
    }
  });
});

describe("the counts of one scan in the line", () => {
  const today = { info: 1, low: 1, medium: 1, high: 5, critical: 2 };

  it("are the ones the scan kept when it ended, whatever its findings are rated today", () => {
    expect(trendCount({ info: 4, low: 3, medium: 2, high: 1, critical: 0 }, today)).toEqual({ seen: 10, high: 1, asOf: "then" });
    expect(trendCount({ info: 0, low: 0, medium: 0, high: 2, critical: 3 }, {})).toEqual({ seen: 5, high: 5, asOf: "then" });
  });

  it("a scan that kept that it saw nothing saw nothing: it is not counted again", () => {
    expect(trendCount({ info: 0, low: 0, medium: 0, high: 0, critical: 0 }, today)).toEqual({ seen: 0, high: 0, asOf: "then" });
    expect(trendCount({}, today)).toEqual({ seen: 0, high: 0, asOf: "then" });
  });

  it("only a scan that kept nothing is counted as of today, and says so", () => {
    expect(trendCount(undefined, today)).toEqual({ seen: 10, high: 7, asOf: "today" });
    expect(trendCount(null, today)).toEqual({ seen: 10, high: 7, asOf: "today" });
    expect(trendCount(null, {})).toEqual({ seen: 0, high: 0, asOf: "today" });
  });

  it("High or above is high and critical, and nothing else", () => {
    expect(trendCount({ high: 1 }, {}).high).toBe(1);
    expect(trendCount({ critical: 1 }, {}).high).toBe(1);
    expect(trendCount({ medium: 9, low: 9, info: 9 }, {})).toEqual({ seen: 27, high: 0, asOf: "then" });
  });

  it("a count that is no count is nothing, and a severity nobody knows is not added", () => {
    expect(trendCount({ high: -2, low: Number.NaN, medium: 2.9, unknown: 50 }, {})).toEqual({ seen: 2, high: 0, asOf: "then" });
  });
});

describe("the sentence for scans that kept no counts", () => {
  it("is not there when every scan kept them", () => {
    expect(sayNotKept(0, 5)).toBe("");
  });

  it("says how many, in the singular and the plural", () => {
    expect(sayNotKept(1, 5)).toBe("One of these scans ended before the counts of a scan were kept. It is counted as the findings are rated today, and marked with a star in the numbers.");
    expect(sayNotKept(3, 5)).toBe("3 of these scans ended before the counts of a scan were kept. They are counted as the findings are rated today, and marked with a star in the numbers.");
    expect(sayNotKept(5, 5)).toBe("These scans ended before the counts of a scan were kept. They are counted as the findings are rated today, and marked with a star in the numbers.");
    expect(sayNotKept(1, 1)).toBe("This scan ended before the counts of a scan were kept. It is counted as the findings are rated today, and marked with a star in the numbers.");
  });
});
