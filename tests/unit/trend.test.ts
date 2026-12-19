import { describe, expect, it } from "vitest";
import { trendShape } from "@/lib/findings/trend";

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
