/**
 * The geometry of the small line of counts on the Dashboard. Pure.
 *
 * The line starts at zero at the bottom, so a small change never looks like a large one, and it shows
 * counts as they are: no score is worked out of them.
 */

/** What one scan saw, for the line and its table. */
export interface TrendCount {
  /** How many findings the scan saw. */
  seen: number;
  /** How many of them were rated High or Critical. */
  high: number;
  /** "then": as the scan kept it when it ended. "today": the scan kept nothing, so this is how its findings are rated and joined today. */
  asOf: "then" | "today";
}

type BySeverity = Partial<Record<string, number>>;

/**
 * The counts of one scan. What the scan kept when it ended is used as it is, and is never worked out
 * again: a finding that was rated up or down since, or joined to another, does not change the past.
 * Only a scan that kept nothing (it ended before the counts were kept) is counted as of today, and says so.
 */
export function trendCount(kept: BySeverity | null | undefined, today: BySeverity): TrendCount {
  const from = kept ?? today;
  const at = (severity: string): number => {
    const value = from[severity];
    return typeof value === "number" && Number.isFinite(value) && value > 0 ? Math.floor(value) : 0;
  };
  const high = at("high") + at("critical");
  return { seen: high + at("medium") + at("low") + at("info"), high, asOf: kept ? "then" : "today" };
}

/** The sentence under a line in which `today` of `all` scans kept no counts. Empty when every scan kept them. */
export function sayNotKept(today: number, all: number): string {
  if (today <= 0) return "";
  const [who, they] = today >= all ? [all === 1 ? "This scan" : "These scans", all === 1] : [today === 1 ? "One of these scans" : `${today} of these scans`, today === 1];
  return `${who} ended before the counts of a scan were kept. ${they ? "It is" : "They are"} counted as the findings are rated today, and marked with a star in the numbers.`;
}

export interface TrendPoint {
  x: number;
  y: number;
  value: number;
}

export interface TrendShape {
  points: TrendPoint[];
  /** The points as the `points` of an SVG polyline. */
  line: string;
  /** The highest count, which the top of the drawing stands for. At least 1. */
  top: number;
}

const round = (value: number): number => Math.round(value * 10) / 10;

/** Lay the counts out from left to right in a box of this size, with `pad` kept free on every side. */
export function trendShape(values: number[], width: number, height: number, pad: number): TrendShape {
  const counts = values.map((value) => (Number.isFinite(value) && value > 0 ? value : 0));
  const top = Math.max(1, ...counts);
  const [innerWidth, innerHeight] = [width - 2 * pad, height - 2 * pad];
  const points = counts.map((value, index) => ({
    // One count stands in the middle. More are spread over the whole width.
    x: round(counts.length === 1 ? width / 2 : pad + (innerWidth * index) / (counts.length - 1)),
    y: round(pad + innerHeight * (1 - value / top)),
    value,
  }));
  return { points, line: points.map((point) => `${point.x},${point.y}`).join(" "), top };
}
