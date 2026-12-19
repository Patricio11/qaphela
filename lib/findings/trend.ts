/**
 * The geometry of the small line of counts on the Dashboard. Pure.
 *
 * The line starts at zero at the bottom, so a small change never looks like a large one, and it shows
 * counts as they are: no score is worked out of them.
 */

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
