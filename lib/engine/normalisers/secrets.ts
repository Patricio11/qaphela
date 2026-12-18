import type { Leak } from "@/lib/runners/gitleaks";
import { fingerprint } from "../fingerprint";
import type { ObservationDraft, Severity } from "../types";

/**
 * What gitleaks found to observations. Pure: no clock, no database, no network.
 *
 * The value of a secret is never here: gitleaks redacts it before it prints. A finding says which kind
 * of secret, in which file and line, and since which commit. Qaphela never tries a key, so it does not
 * know whether one still works. That is said on every finding.
 *
 * One finding is:
 *   - in the source: one rule in one file, written by one commit on one line. A commit does not change,
 *     so the finding is the same one in every later scan, whatever is done to the file afterwards.
 *   - in a folder without a history: one rule in one file.
 *   - in a script the target sends: one rule in one script.
 */

const TOOL = "gitleaks";

/** Rules that match on a name like `api_key` and on how random the value looks. They are often wrong. */
const GUESSING = new Set(["generic-api-key", "generic-password", "hashicorp-tf-password", "curl-auth-user", "curl-auth-header"]);

const NOT_TRIED = "Qaphela did not try the value, and never does. So it is not known whether it still works.";
const VALUE_NOT_KEPT = "The value itself was never read by Qaphela: gitleaks hides it before it reports.";

function rate(rule: string): { severity: Severity; confidence: "medium" | "low"; reasons: string[] } {
  if (GUESSING.has(rule)) {
    return {
      severity: "medium",
      confidence: "low",
      reasons: [`gitleaks' rule \`${rule}\` goes by the name of a setting and by how random its value looks, not by the form of a known kind of key. It is often wrong, so this is Medium with low confidence.`, NOT_TRIED],
    };
  }
  return { severity: "high", confidence: "medium", reasons: [`gitleaks' rule \`${rule}\` matches the form of one kind of secret. A secret that others can read is rated High.`, NOT_TRIED] };
}

const kindOf = (leak: Leak) => leak.description.replace(/[.,;:]\s.*$/, "").replace(/\.$/, "") || `A secret (${leak.rule})`;
const lines = (all: number[]) => [...new Set(all.filter((one) => one > 0))].sort((a, b) => a - b);
const sayLines = (all: number[]) => (all.length === 0 ? "" : all.length === 1 ? `line ${all[0]}` : `lines ${all.slice(0, 8).join(", ")}${all.length > 8 ? `, and ${all.length - 8} more` : ""}`);

/** Secrets in the source folder. `history`: they were read from the commits, not from the files as they lie. */
export function normaliseSourceLeaks(leaks: Leak[], history: boolean): ObservationDraft[] {
  const groups = new Map<string, Leak[]>();
  for (const leak of leaks) {
    const key = history ? `${leak.rule} ${leak.file} ${leak.commit ?? ""} ${leak.line}` : `${leak.rule} ${leak.file}`;
    groups.set(key, [...(groups.get(key) ?? []), leak]);
  }
  return [...groups.values()].map((group) => {
    const first = group[0] as Leak;
    const { severity, confidence, reasons } = rate(first.rule);
    const at = lines(group.map((one) => one.line));
    const since = first.commit ? `commit ${first.commit.slice(0, 12)}${first.date ? ` of ${first.date}` : ""}` : null;
    return {
      tool: TOOL,
      ruleId: `gitleaks:${first.rule}`,
      toolSeverity: null,
      fingerprint: fingerprint({ kind: "file", category: "secrets", ruleFamily: `gitleaks:${first.rule}`, path: first.file, code: first.commit ? `${first.commit}:${first.line}` : "" }),
      title: `Secret in the source: ${first.rule} in ${first.file}`,
      category: "secrets",
      cwe: "CWE-798",
      severity,
      severityReasons: [...reasons, ...(since ? ["It is in the history of the source. Everybody who has a copy of the repository has it, also after the line is removed."] : [])],
      confidence,
      location: { kind: "file", value: first.file, ...(at[0] ? { line: at[0] } : {}) },
      description: [
        `${kindOf(first)}.`,
        since ? `It was written into ${first.file}, ${sayLines(at)}, by ${since}. The file may look different today, or be gone: the commit still has it.` : `It is in ${first.file}${at.length > 0 ? `, ${sayLines(at)}` : ""}. The folder has no history, so the file was read as it lies.`,
        VALUE_NOT_KEPT,
      ].join("\n\n"),
      remediation: since
        ? "Treat the secret as known to others: make a new one where it was issued and end the old one. Then keep it out of the source, in the environment or a secrets store. Removing the line, or rewriting the history, does not make the old value safe again."
        : "If this is a real secret, make a new one where it was issued and end the old one. Keep it out of the source, in the environment or a secrets store.",
      references: ["https://cwe.mitre.org/data/definitions/798.html", "https://github.com/gitleaks/gitleaks"],
      evidence: { kind: "text", text: [`Rule: ${first.rule}`, `File: ${first.file}`, ...(at.length > 0 ? [`${at.length === 1 ? "Line" : "Lines"}: ${at.join(", ")}`] : []), ...(first.commit ? [`Commit: ${first.commit}`] : []), ...(first.date ? [`Day: ${first.date}`] : []), "Value: not kept"].join("\n") },
    };
  });
}

/**
 * Secrets in the scripts the target sent to a browser. `urlOf` gives the address a file of the report
 * was fetched from. What cannot be traced back to an address is left out.
 */
export function normaliseScriptLeaks(leaks: Leak[], urlOf: (file: string) => string | undefined): ObservationDraft[] {
  const groups = new Map<string, { url: string; leaks: Leak[] }>();
  for (const leak of leaks) {
    const url = urlOf(leak.file);
    if (!url) continue;
    const key = `${leak.rule} ${url}`;
    groups.set(key, { url, leaks: [...(groups.get(key)?.leaks ?? []), leak] });
  }
  return [...groups.values()].map(({ url, leaks: group }) => {
    const first = group[0] as Leak;
    const { severity, confidence, reasons } = rate(first.rule);
    const at = lines(group.map((one) => one.line));
    return {
      tool: TOOL,
      ruleId: `gitleaks:${first.rule}`,
      toolSeverity: null,
      fingerprint: fingerprint({ kind: "url", category: "secrets", ruleFamily: `gitleaks:${first.rule}`, url, method: "GET" }),
      title: `Secret in a script sent to the browser: ${first.rule}`,
      category: "secrets",
      cwe: "CWE-798",
      severity,
      severityReasons: [...reasons, "The target sends this script to every visitor, so every visitor can read what is in it."],
      confidence,
      location: { kind: "url", value: url, method: "GET" },
      description: [`${kindOf(first)}.`, `It is in the script at ${url}${at.length > 0 ? `, ${sayLines(at)}` : ""}${group.length > 1 ? `, ${group.length} times` : ""}. A script that a browser loads is public. A key that only the server may have, such as the secret key of a payment provider, must never be in one.`, VALUE_NOT_KEPT].join("\n\n"),
      remediation: "Treat the secret as known to everybody: make a new one where it was issued and end the old one. Use it on the server only. In the browser, use only what the provider calls a publishable or public key.",
      references: ["https://cwe.mitre.org/data/definitions/798.html", "https://github.com/gitleaks/gitleaks"],
      evidence: { kind: "text", text: [`Rule: ${first.rule}`, `Script: ${url}`, ...(at.length > 0 ? [`${at.length === 1 ? "Line" : "Lines"}: ${at.join(", ")}`] : []), "Value: not kept"].join("\n") },
    };
  });
}
