import type { ScanReport } from "./scan-report";

/**
 * The findings of a scan as CSV, for a spreadsheet. Pure.
 *
 * A title or an address can hold text that the target chose. A spreadsheet runs a cell that starts with
 * `=`, `+`, `-` or `@` as a formula, so such a cell is written with an apostrophe before it: the text is
 * then shown and never run.
 */

export const CSV_COLUMNS = ["Severity", "Title", "Category", "CWE", "Confidence", "Verification", "Status", "New in this scan", "Where", "Tools", "Reaches", "How to fix it", "Finding id", "Fingerprint"] as const;

export function csvCell(value: string): string {
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return /[",\r\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}

/** One row for a finding. What was not tested is a table of its own (`notTestedCsv`): two tables in one file read badly. */
export function toCsv(report: ScanReport): string {
  const rows = report.findings.map((one) => [one.severity, one.title, one.category, one.cwe ?? "", one.confidence, one.verification, one.status, one.isNew ? "yes" : "no", one.where, one.tools.join(" "), one.reaches.join(" "), one.remediation, one.id, one.fingerprint]);
  // A byte order mark first: without it a spreadsheet reads UTF-8 as the code page of the machine.
  return `\uFEFF${[[...CSV_COLUMNS], ...rows].map((row) => row.map(csvCell).join(",")).join("\r\n")}\r\n`;
}

export const NOT_TESTED_COLUMNS = ["Group", "Why", "Count", "Item"] as const;

/** The not-tested section as CSV: one row for each item that is shown, and one for a group without items. */
export function notTestedCsv(report: ScanReport): string {
  const rows = report.notTested.flatMap((group) => {
    const count = group.count === null ? "" : String(group.count);
    const items = group.items.length > 0 ? group.items : [""];
    return [...items.map((item) => [group.title, group.why, count, item]), ...(group.more > 0 ? [[group.title, group.why, count, `and ${group.more} more`]] : [])];
  });
  return `\uFEFF${[[...NOT_TESTED_COLUMNS], ...rows].map((row) => row.map(csvCell).join(",")).join("\r\n")}\r\n`;
}
