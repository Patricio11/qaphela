import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

/**
 * Reads both palettes out of app/globals.css and fails the build if a text pairing drops under
 * WCAG AA (4.5:1) or two neighbouring layers become too close to tell apart (DESIGN.md section 2).
 */

type Rgba = [number, number, number, number];

function block(css: string, selector: string): Record<string, string> {
  const start = css.indexOf(selector + " {");
  if (start < 0) throw new Error(`No ${selector} block in globals.css`);
  const body = css.slice(css.indexOf("{", start) + 1, css.indexOf("}", start));
  const tokens: Record<string, string> = {};
  for (const match of body.matchAll(/--([a-z0-9-]+):\s*([^;]+);/g)) tokens[match[1] ?? ""] = (match[2] ?? "").trim();
  return tokens;
}

function parse(value: string): Rgba {
  const hex = /^#([0-9a-f]{6})$/i.exec(value);
  if (hex?.[1]) {
    const n = parseInt(hex[1], 16);
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255, 1];
  }
  const rgba = /^rgba?\(([^)]+)\)$/.exec(value);
  if (rgba?.[1]) {
    const [r = 0, g = 0, b = 0, a = 1] = rgba[1].split(",").map((part) => Number(part.trim()));
    return [r, g, b, a];
  }
  throw new Error(`Cannot parse colour: ${value}`);
}

/** Flatten a possibly translucent colour onto an opaque one. */
function over(top: Rgba, under: Rgba): Rgba {
  const a = top[3];
  return [0, 1, 2].map((i) => (top[i] ?? 0) * a + (under[i] ?? 0) * (1 - a)).concat(1) as Rgba;
}

function luminance([r, g, b]: Rgba): number {
  const channel = (v: number) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
}

function contrast(a: Rgba, b: Rgba): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

const css = readFileSync("app/globals.css", "utf8");
const light = block(css, ":root");
const dark = { ...light, ...block(css, '[data-theme="dark"]') };
const SEVERITIES = ["critical", "high", "medium", "low", "info"];

describe.each([
  ["light", light],
  ["dark", dark],
])("%s theme", (_name, tokens) => {
  const colour = (name: string): Rgba => {
    const value = tokens[name];
    if (!value) throw new Error(`Missing token --${name}`);
    return parse(value);
  };
  const panel = colour("panel");
  // Text on a surface: [text token, surface token]. Translucent surfaces are flattened onto the panel.
  const pairs: [string, string][] = [
    ...["ink", "ink-2", "ink-3"].flatMap((ink) => ["bg", "panel", "panel-2"].map((surface): [string, string] => [ink, surface])),
    ["blue", "panel"],
    ["blue", "bg"],
    ["blue", "blue-soft"],
    ["on-action", "action"],
    ["on-action", "action-press"],
    ["ink", "sev-medium-soft"],
    ...SEVERITIES.flatMap((s): [string, string][] => [
      [`sev-${s}`, "panel"],
      [`sev-${s}`, `sev-${s}-soft`],
      ["panel", `sev-${s}`], // the glyph inside the severity mark
    ]),
  ];

  it.each(pairs)("--%s on --%s meets AA", (text, surface) => {
    const background = over(colour(surface), panel);
    const ratio = contrast(over(colour(text), background), background);
    expect(ratio, `${text} on ${surface} is ${ratio.toFixed(2)}:1`).toBeGreaterThanOrEqual(4.5);
  });

  it("layers stay distinguishable", () => {
    expect(contrast(colour("bg"), colour("panel"))).toBeGreaterThan(1.04);
    expect(contrast(colour("panel"), colour("panel-2"))).toBeGreaterThan(1.08);
    expect(contrast(colour("rule-strong"), colour("panel"))).toBeGreaterThan(1.4);
  });
});
