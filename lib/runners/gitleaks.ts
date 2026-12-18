import { REPO_DIR } from "./trivy";

/**
 * gitleaks looks for secrets: keys, tokens and passwords that were written into a file. Pure: the
 * commands, and the reading of what it prints.
 *
 * It is always told to redact (`--redact=100`). So the secret itself never leaves the container: the
 * report has the rule, the file, the line and the commit, and the word REDACTED where the value was.
 * Qaphela never has the value, so it cannot store it, log it, or try it.
 */

/** Where the scripts that the target sent are kept while they are read: in memory, inside the container. */
export const SCRIPTS_DIR = "/tmp/scripts";
/** Of one script, no more than this is read. */
export const MOST_SCRIPT_BYTES = 4 * 1024 * 1024;
export const MOST_SCRIPTS = 50;
export const REDACTED = "REDACTED";

/** The source is another user's folder for git, which then refuses to read it. It is told that this one may be read. */
export const GITLEAKS_ENV = { GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "safe.directory", GIT_CONFIG_VALUE_0: "*" };

const COMMON = ["--report-format", "json", "--report-path", "/dev/stdout", "--redact=100", "--no-banner", "--no-color", "--log-level", "warn", "--exit-code", "0", "--max-target-megabytes", "5"];

/** Every commit of the source's history. `history` false: the folder has none, and its files are read as they lie. */
export function gitleaksSourceCommand(history: boolean): string[] {
  return [history ? "git" : "dir", REPO_DIR, ...COMMON];
}

/**
 * Fetch the scripts and read them, in one container. The fetch goes through the scan's proxy like every
 * other request, and the scripts are never on this computer's disk. The addresses are arguments, never
 * a part of the script's text: `1.js` is the first one.
 *
 * The certificate is not checked here, on purpose: this connection ends at the scan's own proxy, which
 * is the one that speaks to the target.
 */
export function gitleaksScriptsCommand(urls: string[]): { entrypoint: string[]; cmd: string[] } {
  if (urls.length > MOST_SCRIPTS) throw new Error("Too many scripts for one run.");
  for (const url of urls) if (!/^https?:\/\/[^\s"'`$\\]+$/.test(url)) throw new Error("A script's address cannot be passed to the fetch.");
  const script = [
    `mkdir -p ${SCRIPTS_DIR}`,
    "n=0",
    `for u in "$@"; do n=$((n+1)); wget -q -T 20 --no-check-certificate -U Qaphela -O - "$u" 2>/dev/null | head -c ${MOST_SCRIPT_BYTES} > ${SCRIPTS_DIR}/$n.js; done`,
    `exec gitleaks dir ${SCRIPTS_DIR} ${COMMON.join(" ")}`,
  ].join("\n");
  return { entrypoint: ["sh", "-c"], cmd: [script, "sh", ...urls] };
}

export interface Leak {
  /** gitleaks' name of the rule: `stripe-access-token`. */
  rule: string;
  /** What the rule looks for, in gitleaks' words. */
  description: string;
  /** Relative to the folder that was read. */
  file: string;
  line: number;
  /** The commit that wrote the line, and its day. Null: the file was read as it lies. */
  commit: string | null;
  date: string | null;
}

const text = (value: unknown, most: number): string => (typeof value === "string" ? value.trim().slice(0, most) : "");

/**
 * Read the report. Null when it is not one. Only the fields above are taken: the value, the line it is
 * in, the author and the commit message are never read, redacted or not. A report whose values are not
 * redacted is refused whole, because then something is wrong with how gitleaks was run.
 */
export function parseGitleaks(stdout: string, root: string): Leak[] | null {
  // The report is all of stdout. What gitleaks says about itself goes to stderr.
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return null;
  }
  if (!Array.isArray(parsed)) return null;
  const leaks: Leak[] = [];
  for (const one of parsed as Record<string, unknown>[]) {
    if (!one || typeof one !== "object") return null;
    // `Match` is the value with what stands around it on the line, such as a quote: the value in it is hidden too.
    if (one.Secret !== REDACTED || typeof one.Match !== "string" || !one.Match.includes(REDACTED)) return null;
    const rule = text(one.RuleID, 100);
    let file = text(one.File, 500).replace(/\\/g, "/");
    if (file.startsWith(`${root}/`)) file = file.slice(root.length + 1);
    file = file.replace(/^\/+/, "");
    const line = typeof one.StartLine === "number" && Number.isInteger(one.StartLine) && one.StartLine > 0 ? one.StartLine : 0;
    if (!/^[a-z0-9][a-z0-9._-]*$/i.test(rule) || file.length === 0 || file.split("/").includes("..")) continue;
    const commit = text(one.Commit, 64).toLowerCase();
    const date = text(one.Date, 40);
    leaks.push({ rule, description: text(one.Description, 300), file, line, commit: /^[0-9a-f]{7,64}$/.test(commit) ? commit : null, date: /^\d{4}-\d{2}-\d{2}/.test(date) ? date.slice(0, 10) : null });
  }
  return leaks;
}
