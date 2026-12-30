import type { Category } from "@/lib/engine/types";
import { VERDICTS, type Verdict, verdictOf } from "./juice-judged";
import { byCategory, percent, precision, recall, type Results, total } from "./score";

/** The accuracy report as Markdown, for docs/ACCURACY.md. Pure. */

const NAMES: Record<Category, string> = {
  injection: "Injection and unsafe code",
  xss: "Scripts in a page",
  access_control: "Who may see and do what",
  auth: "Signing in and sessions",
  ssrf: "Requests the server can be made to send",
  config: "How the server is set up",
  headers: "Headers and cookies",
  tls: "Encryption on the way",
  deps: "Packages with known weaknesses",
  secrets: "Secrets in the source",
  info_leak: "Information handed out",
  network: "Services beside the application",
  other: "Other",
};
const cell = (text: string) => text.replace(/\|/g, "\\|").replace(/\s+/g, " ");
const list = (items: string[], none: string) => (items.length > 0 ? items.map((item) => `- ${item}`) : [none]);

/** Real applications of others: never in the headline, and what is not on their list is judged and not called a false alarm. */
function apartSection(apart: Apart): string[] {
  const scored = apart.targets.flatMap((target) => (apart.results[target.id] ? [{ ...target, ...apart.results[target.id]! }] : []));
  if (scored.length === 0) return [];
  return [
    "## A real application: OWASP Juice Shop",
    "",
    `Measured on ${apart.day} with \`npm run accuracy -- --only juice,juice-code\`. These numbers are not in the ones above. Juice Shop is a web shop full of known weaknesses, made by others. The list of right answers was written from its published challenges and its source before the first of these scans, and has weaknesses on it that Qaphela has no check for.`,
    "",
    "| Scan | What it is | On the list | Found | Share found | Reported beside the list | Seconds |",
    "|---|---|---|---|---|---|---|",
    ...scored.map(({ id, about, score: one, seconds }) => {
      const planted = one.found.length + one.missed.length;
      return `| ${id} | ${cell(about)} | ${planted} | ${one.found.length} | ${percent(planted === 0 ? null : one.found.length / planted)} | ${one.falseAlarms.length} | ${seconds} |`;
    }),
    "",
    "What was reported beside the list, judged against the source by the AI assistant that also wrote the list. It was judged in groups, not every one was opened, and no person has checked it yet:",
    "",
    `| Judged as | ${scored.map((one) => one.id).join(" | ")} |`,
    `|---|${scored.map(() => "---|").join("")}`,
    ...(Object.keys(VERDICTS) as Verdict[]).map((verdict) => `| ${VERDICTS[verdict]} | ${scored.map((one) => one.score.falseAlarms.filter((alarm) => verdictOf(alarm) === verdict).length).join(" | ")} |`),
    "",
    ...scored.flatMap((one) => [
      `### ${one.id}`,
      "",
      ...one.problems.map((problem) => `- Did not finish as it should: ${problem}`),
      `Found: ${one.score.found.map((f) => f.what).join("; ") || "nothing"}.`,
      "",
      "Missed:",
      "",
      ...list(one.score.missed.map((m) => m.what), "Nothing."),
      "",
    ]),
  ];
}

export interface Apart {
  results: Results;
  targets: { id: string; about: string }[];
  day: string;
}

export function report(results: Results, targets: { id: string; about: string }[], notMeasured: string[], day: string, apart?: Apart): string {
  const scored = targets.flatMap((target) => (results[target.id] ? [{ ...target, ...results[target.id]! }] : []));
  const lines = byCategory(scored.map((one) => one.score));
  const all = total(lines.values());
  const row = (name: string, line: typeof all) => `| ${name} | ${line.planted} | ${line.found} | ${line.planted - line.found} | ${line.falseAlarms} | ${percent(recall(line))} | ${percent(precision(line))} |`;
  return [
    "# How accurate Qaphela is",
    "",
    `Measured on ${day} with \`npm run accuracy\`: ${scored.length} whole scans of applications that were built with known mistakes, and of copies of them without. This file is written by that command. Do not edit it by hand.`,
    "",
    `**${all.found} of ${all.planted} planted mistakes were found (${percent(recall(all))}). ${all.falseAlarms} ${all.falseAlarms === 1 ? "thing was" : "things were"} reported that ${all.falseAlarms === 1 ? "is" : "are"} not so.**`,
    "",
    "These numbers are about mistakes that we planted ourselves, and Qaphela was built with them at hand. They show that nothing got worse and where a check fails. They do not say that the same share of the mistakes in an unknown application is found.",
    "",
    "## By kind of weakness",
    "",
    "| Kind | Planted | Found | Missed | False alarms | Share found | Share of reports that is right |",
    "|---|---|---|---|---|---|---|",
    ...[...lines].map(([category, line]) => row(NAMES[category], line)),
    row("**All**", all),
    "",
    "What is true of a target but was not planted, such as a missing header, is counted neither as found nor as a false alarm, so it cannot make the numbers look better.",
    "",
    "## By target",
    "",
    "| Target | What it is | Planted | Found | False alarms | Asked a person | Seconds |",
    "|---|---|---|---|---|---|---|",
    ...scored.map((one) => `| ${one.id} | ${cell(one.about)} | ${one.score.found.length + one.score.missed.length} | ${one.score.found.length} | ${one.score.falseAlarms.length} | ${one.score.asked.length} | ${one.seconds} |`),
    "",
    "## Missed",
    "",
    ...list(scored.flatMap((one) => one.score.missed.map((m) => `${one.id}: ${m.what}`)), "Nothing."),
    "",
    "## False alarms",
    "",
    ...list(scored.flatMap((one) => one.score.falseAlarms.map((a) => `${one.id}: ${a.title}, ${a.severity} (\`${a.at}\`)`)), "None."),
    "",
    ...(scored.some((one) => one.problems.length > 0) ? ["## Scans that did not finish as they should", "", ...scored.flatMap((one) => one.problems.map((problem) => `- ${one.id}: ${problem}`)), ""] : []),
    ...(apart ? apartSection(apart) : []),
    "## Not measured",
    "",
    ...notMeasured.map((item) => `- ${item}`),
    "",
  ].join("\n");
}
