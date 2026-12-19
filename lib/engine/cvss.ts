import type { Severity } from "./types";

/**
 * The base score of a CVSS 3.0 or 3.1 vector, worked out as the specification of FIRST says
 * (https://www.first.org/cvss/v3.1/specification-document, section 7), and the word the specification
 * gives that score (section 5). Pure.
 *
 * Only the base metrics are read. A vector of another version is not worked out here: version 4.0
 * needs the table of FIRST, and version 2 has no "critical". For those the answer is null, and the
 * severity stays what the tool said.
 */

export interface CvssScore {
  version: "3.0" | "3.1";
  score: number;
  /** The word of the specification. A score of 0.0 is "None" there, and Info here. */
  severity: Severity;
}

const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC: Record<string, number> = { L: 0.77, H: 0.44 };
const UI: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };
/** Privileges required weigh more when the scope changes. */
const PR: Record<"U" | "C", Record<string, number>> = { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } };
const BASE = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];
/** The temporal and environmental metrics. They may stand in a vector, and the base score does not read them. */
const OTHER = /^(?:E|RL|RC|CR|IR|AR|MAV|MAC|MPR|MUI|MS|MC|MI|MA)$/;

/** Round up to one decimal, as the 3.1 specification writes it, so that 4.0 does not become 4.1 by a fault of floating point. */
function roundUp(value: number): number {
  const whole = Math.round(value * 100_000);
  return whole % 10_000 === 0 ? whole / 100_000 : (Math.floor(whole / 10_000) + 1) / 10;
}

/** The word for a base score (section 5 of the specification). */
function band(score: number): Severity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "info";
}

/** The base score of the vector, or null when it is not a whole CVSS 3.0 or 3.1 vector. */
export function scoreCvss(vector: string | null | undefined): CvssScore | null {
  const parts = (vector ?? "").trim().split("/");
  const version = /^CVSS:(3\.[01])$/.exec(parts[0] ?? "")?.[1] as CvssScore["version"] | undefined;
  if (!version) return null;
  const metrics = new Map<string, string>();
  for (const part of parts.slice(1)) {
    const [name, value, more] = part.split(":");
    if (!name || !value || more !== undefined || metrics.has(name)) return null;
    if (!BASE.includes(name) && !OTHER.test(name)) return null;
    metrics.set(name, value);
  }
  const scope = metrics.get("S");
  if (scope !== "U" && scope !== "C") return null;
  const weights = [AV[metrics.get("AV") ?? ""], AC[metrics.get("AC") ?? ""], PR[scope][metrics.get("PR") ?? ""], UI[metrics.get("UI") ?? ""], CIA[metrics.get("C") ?? ""], CIA[metrics.get("I") ?? ""], CIA[metrics.get("A") ?? ""]];
  if (weights.some((one) => one === undefined)) return null;
  const [av, ac, pr, ui, c, i, a] = weights as number[];

  const iss = 1 - (1 - (c as number)) * (1 - (i as number)) * (1 - (a as number));
  const impact = scope === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15;
  const exploitability = 8.22 * (av as number) * (ac as number) * (pr as number) * (ui as number);
  const score = impact <= 0 ? 0 : roundUp(Math.min(scope === "U" ? impact + exploitability : 1.08 * (impact + exploitability), 10));
  return { version, score, severity: band(score) };
}
