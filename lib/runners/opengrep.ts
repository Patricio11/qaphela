import { type Pack, PACKS } from "@/lib/engine/stack";
import { REPO_DIR, SKIPPED_DIRS } from "./trivy";

/**
 * Opengrep reads the source for the mistakes that Qaphela's own rules describe. Pure: the command, and
 * the reading of what it prints.
 *
 * The rules are in the image (scanner-images/opengrep/rules) and nowhere else: no rule is fetched, and
 * the container has no network to fetch one with. Nothing of the source is run. A rule follows a value
 * inside one file, so a result says "this line builds a query from a request", and never that the flaw
 * can be used.
 */

/** Where the rules lie in the image. Opengrep names a rule by this path and its id, with dots. */
export const RULES_DIR = "/opt/qaphela-rules";
/** Where the rules of the framework packs lie, one file for each pack (lib/engine/stack.ts). */
export const PACKS_DIR = "/opt/qaphela-packs";
/** The rules of each pack, by name. A test holds this list to the files of the image. */
export const PACK_RULES: Record<Pack, readonly string[]> = {
  nextjs: ["next-public-secret", "next-html-not-cleaned", "next-fetch-from-request", "next-action-without-check", "next-handler-without-check"],
  laravel: ["laravel-model-unguarded", "laravel-request-into-model", "laravel-raw-query-joined", "laravel-blade-not-escaped", "laravel-csrf-off", "laravel-debug-on-by-default"],
};
const dotted = (folder: string) => `${folder.slice(1).replace(/\//g, ".")}.`;
const RULE_PREFIX = dotted(RULES_DIR);
const PACK_PREFIX = dotted(PACKS_DIR);
/** Of one result, no more lines than this are printed. */
export const MOST_LINES = 12;
/** A file that is larger than this is not read: it is almost never written by a person. */
const MOST_FILE_BYTES = 1_000_000;

/**
 * `--no-git-ignore`: a file that git ignores is still a file of the application when it lies there.
 * The source's own `.semgrepignore` and a `nosemgrep` comment are followed: the step says so.
 */
export function opengrepCommand(packs: readonly Pack[] = []): string[] {
  return [
    "scan",
    "--config",
    RULES_DIR,
    // A pack is one file of the image, named by a list that is ours: nothing of the source or of the target is in this path.
    ...PACKS.filter((pack) => packs.includes(pack)).flatMap((pack) => ["--config", `${PACKS_DIR}/${pack}.yaml`]),
    "--json",
    "--quiet",
    "--disable-version-check",
    "--no-git-ignore",
    "--max-lines-per-finding",
    String(MOST_LINES),
    "--max-target-bytes",
    String(MOST_FILE_BYTES),
    "--timeout",
    "20",
    ...SKIPPED_DIRS.flatMap((one) => ["--exclude", one]),
    REPO_DIR,
  ];
}

export interface SourceMatch {
  /** The id of our rule: `js-sql-from-request`. */
  rule: string;
  /** Relative to the source folder, with forward slashes. */
  file: string;
  startLine: number;
  endLine: number;
  /** The lines of the match, as they are in the file. */
  code: string;
  /** What the rule says of it, and how to repair it. Both are our own words, from the rule. */
  message: string;
  fix: string;
  /** As the rule names them. They are checked by the normaliser, not here. */
  category: string;
  cwe: string;
  /** ERROR or WARNING, as the rule says. */
  level: string;
  /** A rule of a framework pack: it is not about a value that is followed. */
  pack?: boolean;
  /** Why the finding has its severity and how sure the rule is, where the rule says so itself. */
  rated?: string;
  confidence?: string;
  /** The line where the value comes from the request, when Opengrep followed it. */
  sourceLine: number | null;
}

export interface OpengrepReport {
  version: string;
  matches: SourceMatch[];
  /** How many files it read, and what it could not read: a file with a fault in its syntax, or one that took too long. */
  scanned: number;
  errors: string[];
}

const text = (value: unknown, most: number): string => (typeof value === "string" ? value.slice(0, most) : "");
const line = (value: unknown): number => (typeof value === "number" && Number.isInteger(value) && value > 0 ? value : 0);
const record = (value: unknown): Record<string, unknown> => (value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {});

/** A path of the report as a path of the source. Null: it is not inside the folder that was read. */
function inRepo(value: unknown): string | null {
  const raw = text(value, 500).replace(/\\/g, "/");
  if (!raw.startsWith(`${REPO_DIR}/`)) return null;
  const file = raw.slice(REPO_DIR.length + 1);
  return file.length === 0 || file.split("/").some((part) => part === ".." || part === "") ? null : file;
}

/** Read the report. Null when it is not one. Only the fields above are taken. */
export function parseOpengrep(stdout: string): OpengrepReport | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return null;
  }
  const report = record(parsed);
  if (!Array.isArray(report.results)) return null;
  const matches: SourceMatch[] = [];
  for (const raw of report.results) {
    const one = record(raw);
    const extra = record(one.extra);
    const metadata = record(extra.metadata);
    const id = text(one.check_id, 200);
    // Only a rule of our own, by its place in the image. Anything else did not come from there.
    const pack = id.startsWith(PACK_PREFIX);
    if (!id.startsWith(RULE_PREFIX) && !pack) continue;
    const rule = id.slice((pack ? PACK_PREFIX : RULE_PREFIX).length);
    const file = inRepo(one.path);
    const startLine = line(record(one.start).line);
    if (!/^[a-z][a-z0-9-]*$/.test(rule) || file === null || startLine === 0) continue;
    const trace = Array.isArray(extra.dataflow_trace) ? extra.dataflow_trace.map(record) : [];
    const source = record(trace.find((step) => step.kind === "source")?.location);
    matches.push({
      rule,
      file,
      startLine,
      endLine: Math.max(startLine, line(record(one.end).line)),
      code: text(extra.lines, 4000),
      message: text(extra.message, 400).trim(),
      fix: text(metadata.fix, 400).trim(),
      category: text(metadata.category, 40),
      cwe: text(metadata.cwe, 20),
      level: text(extra.severity, 20).toUpperCase(),
      ...(pack ? { pack } : {}),
      ...(text(metadata.rated, 600).trim() ? { rated: text(metadata.rated, 600).trim() } : {}),
      ...(text(metadata.confidence, 10) ? { confidence: text(metadata.confidence, 10) } : {}),
      sourceLine: inRepo(source.path) === file ? line(record(source.start).line) || null : null,
    });
  }
  const errors = (Array.isArray(report.errors) ? report.errors : []).map((raw) => {
    const one = record(raw);
    const at = inRepo(one.path) ?? inRepo(record(record(one.location).path).value);
    return `${text(one.type, 80) || "An error"}${at ? ` in ${at}` : ""}: ${text(one.message, 300).split("\n")[0]?.trim() ?? ""}`;
  });
  const scanned = record(report.paths).scanned;
  return { version: text(report.version, 20), matches, scanned: Array.isArray(scanned) ? scanned.length : 0, errors };
}
