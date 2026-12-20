import type { SourceMatch } from "@/lib/runners/opengrep";
import { fingerprint } from "../fingerprint";
import { CATEGORIES, type Category, type ObservationDraft, type Severity } from "../types";

/**
 * What Opengrep found with our own rules to observations. Pure: no clock, no database, no network.
 *
 * One finding is one rule on one piece of code in one file. The fingerprint is made of the code
 * without its spaces, so the finding stays the same one when lines are added above it or the file is
 * formatted again, and becomes another when the code itself is changed.
 *
 * A rule read the source as text and followed a value inside one file. So a finding says what the
 * code does, with medium confidence, and never that it can be used: nothing asked the running target.
 */

const TOOL = "opengrep";
const NOT_ASKED = "A rule read the source and followed the value inside this one file. Nothing was asked of the running target, so it is not known whether the code can be reached, or whether something outside this file checks the value first.";

/** ERROR: what the request supplies is run, as code, as a command or as a query. WARNING: it is opened, fetched, shown or sent on. */
const RATED: Record<string, { severity: Severity; why: string }> = {
  ERROR: { severity: "high", why: "The rule is about a value from a request that is run: as a query, a command or code. Such a mistake is rated High." },
  WARNING: { severity: "medium", why: "The rule is about a value from a request that names what is opened, fetched, shown or sent on. Such a mistake is rated Medium." },
};

/** A rule of a framework pack reads one file and follows nothing. */
const ONE_FILE = "A rule read this one file of the source as text. Nothing was asked of the running target, and what stands in other files is not known to the rule.";

const categoryOf = (name: string): Category => ((CATEGORIES as readonly string[]).includes(name) ? (name as Category) : "other");

export function normaliseOpengrep(matches: SourceMatch[]): ObservationDraft[] {
  const seen = new Set<string>();
  const drafts: ObservationDraft[] = [];
  for (const one of matches) {
    const rated = RATED[one.level];
    // A rule that says nothing of how bad it is, or of what it is, is a fault in the rule. It is not guessed here.
    if (!rated || one.code.trim().length === 0 || one.message.length === 0) continue;
    const ruleId = `${TOOL}:${one.rule}`;
    const category = categoryOf(one.category);
    const print = fingerprint({ kind: "file", category, ruleFamily: ruleId, path: one.file, code: one.code });
    if (seen.has(print)) continue;
    seen.add(print);
    const said = one.pack ? ONE_FILE : NOT_ASKED;
    const from = one.sourceLine !== null && one.sourceLine !== one.startLine ? ` The value comes from the request on line ${one.sourceLine}.` : "";
    drafts.push({
      tool: TOOL,
      ruleId,
      toolSeverity: one.level,
      fingerprint: print,
      title: `${one.message.replace(/\.$/, "")}: ${one.file}`,
      category,
      // No CWE is invented: only the one that the rule names, and only when it has the form of one.
      cwe: /^CWE-\d{1,5}$/.test(one.cwe) ? one.cwe : null,
      severity: rated.severity,
      severityReasons: [one.rated ?? rated.why, said],
      // A rule may say that it is less sure, and never that it is more.
      confidence: one.confidence === "low" ? "low" : "medium",
      location: { kind: "file", value: one.file, line: one.startLine },
      description: [`${one.message} It is in ${one.file}, ${one.endLine > one.startLine ? `lines ${one.startLine} to ${one.endLine}` : `line ${one.startLine}`}.${from}`, said].join("\n\n"),
      remediation: one.fix || "Check the value before it is used, against what is allowed there.",
      references: [],
      evidence: { kind: "code", path: one.file, startLine: one.startLine, snippet: one.code, flaggedLine: one.startLine },
    });
  }
  return drafts;
}
