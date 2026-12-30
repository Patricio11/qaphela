import type { Category, Severity, Verification } from "@/lib/engine/types";

/**
 * The accuracy scorecard, the part that counts (ROADMAP.md, Phase 10: "Accuracy as a tracked number").
 * Pure: no clock, no database, no network. The answers are in known-answers.ts, the scans in run.ts.
 *
 * Every finding of a scan ends in exactly one place:
 *   found        it is one of the mistakes that were planted
 *   background   it is true of the application, though nobody planted it to be found
 *   asked        it puts a question that only a person can answer, and claims nothing
 *   refuted      Qaphela itself did not find it again with its second method, and says so
 *   false alarm  none of these. What nobody explained counts against Qaphela until a person looks.
 */

/** One right answer. `rule`, `at` and `title` must all fit one finding. */
export interface Answer {
  /** In the words of the report. Unique in its target. */
  what: string;
  category: Category;
  rule: RegExp;
  /** Fits the place: for an address its path and query, for a file `path:line`, for a host its name. */
  at?: RegExp;
  title?: RegExp;
  /** One of these must fit too. For a weakness that can be found in more than one place, each with the kinds of finding that say it. */
  any?: { at: RegExp; as: Category[]; rule?: RegExp; title?: RegExp }[];
}

export interface Reported {
  rules: string[];
  /** As `Answer.at` reads it. */
  at: string;
  title: string;
  category: Category;
  severity: Severity;
  verification: Verification;
}

export interface Answers {
  planted: Answer[];
  background?: Answer[];
  asked?: Answer[];
}

export interface Alarm {
  /** The same from one run to the next, so that a known one can be told from a new one. */
  key: string;
  title: string;
  at: string;
  category: Category;
  severity: Severity;
}

export interface TargetScore {
  found: { what: string; category: Category }[];
  missed: { what: string; category: Category }[];
  falseAlarms: Alarm[];
  asked: string[];
  background: number;
  refuted: number;
}

const fits = (answer: Answer, one: Reported) =>
  one.rules.some((rule) => answer.rule.test(rule)) &&
  (!answer.at || answer.at.test(one.at)) &&
  (!answer.title || answer.title.test(one.title)) &&
  (!answer.any || answer.any.some((place) => place.at.test(one.at) && place.as.includes(one.category) && (!place.rule || one.rules.some((rule) => place.rule!.test(rule))) && (!place.title || place.title.test(one.title))));

/** Numbers that differ from run to run (the payload of a scanner, an identifier) are taken out of the key. */
const keyOf = (one: Reported) => `${[...one.rules].sort()[0] ?? "?"} ${one.at.replace(/\?.*$/, "")}`;

export function score(answers: Answers, reported: Reported[]): TargetScore {
  // A finding that the second method took back is not a hit: a planted mistake that Qaphela refuted is missed.
  const standing = reported.filter((one) => one.verification !== "refuted");
  const hit = (answer: Answer) => standing.some((one) => fits(answer, one));
  const plain = ({ what, category }: Answer) => ({ what, category });
  const rest = standing.filter((one) => !answers.planted.some((answer) => fits(answer, one)));
  const asked = rest.filter((one) => answers.asked?.some((answer) => fits(answer, one)));
  const background = rest.filter((one) => !asked.includes(one) && answers.background?.some((answer) => fits(answer, one)));
  const alarms = new Map<string, Alarm>();
  for (const one of rest) {
    if (asked.includes(one) || background.includes(one)) continue;
    const key = keyOf(one);
    if (!alarms.has(key)) alarms.set(key, { key, title: one.title, at: one.at, category: one.category, severity: one.severity });
  }
  return {
    found: answers.planted.filter(hit).map(plain),
    missed: answers.planted.filter((answer) => !hit(answer)).map(plain),
    falseAlarms: [...alarms.values()].sort((a, b) => (a.key < b.key ? -1 : 1)),
    asked: asked.map((one) => `${one.title} (${one.at})`),
    background: background.length,
    refuted: reported.length - standing.length,
  };
}

export interface Line {
  planted: number;
  found: number;
  falseAlarms: number;
}
/** Null when there is nothing to divide by: no number is better than a made-up one. */
export const recall = (line: Line) => (line.planted === 0 ? null : line.found / line.planted);
/** Of what was reported and is not background: how much of it was right. */
export const precision = (line: Line) => (line.found + line.falseAlarms === 0 ? null : line.found / (line.found + line.falseAlarms));
/** Rounded down, so that 99.6% is never shown as 100%. */
export const percent = (value: number | null) => (value === null ? "-" : `${Math.floor(value * 1000 + 1e-9) / 10}%`);

export function byCategory(scores: TargetScore[]): Map<Category, Line> {
  const lines = new Map<Category, Line>();
  const at = (category: Category) => {
    const line = lines.get(category) ?? { planted: 0, found: 0, falseAlarms: 0 };
    lines.set(category, line);
    return line;
  };
  for (const one of scores) {
    for (const { category } of one.found) Object.assign(at(category), { planted: at(category).planted + 1, found: at(category).found + 1 });
    for (const { category } of one.missed) at(category).planted++;
    for (const { category } of one.falseAlarms) at(category).falseAlarms++;
  }
  return new Map([...lines].sort(([a], [b]) => (a < b ? -1 : 1)));
}

export const total = (lines: Iterable<Line>): Line => [...lines].reduce((sum, one) => ({ planted: sum.planted + one.planted, found: sum.found + one.found, falseAlarms: sum.falseAlarms + one.falseAlarms }), { planted: 0, found: 0, falseAlarms: 0 });

/** What a target gave, or why it gave nothing that may be counted. */
export type Result = { score: TargetScore; problems: string[]; seconds: number };
export type Results = Record<string, Result>;

/**
 * What got worse since the accepted results. A step that did not finish is worse too: a scan that did
 * not look finds nothing wrong, and that must never read as a good result.
 */
export function worse(accepted: Results, now: Results): string[] {
  const out: string[] = [];
  for (const [id, { score: one, problems }] of Object.entries(now)) {
    for (const problem of problems) out.push(`${id}: ${problem}`);
    const before = accepted[id]?.score;
    // A target or an answer that is new has nothing to be compared with, so whatever is wrong with it is said.
    const knownMissed = new Set(before?.missed.map((m) => m.what));
    for (const { what } of one.missed) if (!knownMissed.has(what)) out.push(`${id}: not found: ${what}`);
    const knownAlarms = new Set(before?.falseAlarms.map((a) => a.key));
    for (const alarm of one.falseAlarms) if (!knownAlarms.has(alarm.key)) out.push(`${id}: false alarm: ${alarm.title} (${alarm.at})`);
  }
  return out;
}
