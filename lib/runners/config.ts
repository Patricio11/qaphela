import { fingerprint } from "@/lib/engine/fingerprint";
import type { Category, Confidence, ObservationDraft, Severity } from "@/lib/engine/types";

/**
 * Our own checks of how the target is set up (ROADMAP.md, Phase 4A): files and folders that a web
 * server should never hand out, and answers that say too much. A short list, and only reads.
 *
 * Every check asks for an address with GET and looks at the answer. An answer counts only when it has
 * the form of the thing itself: many applications answer 200 with their front page for any address,
 * and that is not a `.env` file. Of a file with secrets only the names of its settings are kept, never
 * a value. Nothing that is found is used: no file of a `.git` folder beyond `HEAD` is fetched.
 *
 * No database and no network of its own: the caller passes `ask`.
 */

const TOOL = "config";

export interface ConfigAnswer {
  status: number;
  headers: Record<string, string | string[]>;
  body: string;
  /** The body was longer than what is read of one. */
  truncated?: boolean;
  /** Why nothing was sent, or why the answer is not the target's. */
  blocked?: string;
}

export interface ConfigInput {
  baseUrl: string;
  /** Scripts the crawl found, as a visitor. */
  scripts: string[];
  /** Every address the crawl found, for the folders they lie in. */
  seen: string[];
  /** Addresses that answered the crawl with a server error. */
  failed: string[];
  /**
   * For a retest: addresses where an earlier scan found something. A source map among them is asked
   * for by itself when no script names it any more. A file that is still handed out is still handed out.
   */
  again?: string[];
  ask: (url: string) => Promise<ConfigAnswer>;
  /** A word that is on no page. Different every time. */
  random: () => string;
  /** The target is on this computer or a local name: a development copy. */
  local: boolean;
}

export interface ConfigResult {
  drafts: ObservationDraft[];
  requests: number;
  notes: string[];
}

export const MOST_FOLDERS = 10;
export const MOST_SCRIPTS = 20;
export const MOST_FAILED = 5;
/** Where a file of settings is left by mistake. */
export const ENV_FILES = [".env", ".env.local", ".env.production", ".env.bak"];
/** Logs that tools and frameworks write beside the application, by the names they give them. */
export const LOG_FILES = ["debug.log", "error.log", "error_log", "php_errors.log", "npm-debug.log", "yarn-error.log", "geckodriver.log", "chromedriver.log", "storage/logs/laravel.log", "runtime/logs/app.log"];

const ok = (answer: ConfigAnswer) => !answer.blocked && answer.status >= 200 && answer.status < 300;
const header = (answer: ConfigAnswer, name: string): string => {
  const value = answer.headers[name];
  return Array.isArray(value) ? value.join(", ") : (value ?? "");
};
const isHtml = (answer: ConfigAnswer) => /html/i.test(header(answer, "content-type")) || /^\s*<(?:!doctype|html)\b/i.test(answer.body);

/** `ref: refs/heads/main`, or the name of a commit: what `.git/HEAD` holds, and nothing else does. */
export function looksLikeGitHead(body: string): boolean {
  return /^(?:ref: refs\/[\w./-]{1,200}|[0-9a-f]{40})\s*$/.test(body);
}

/** A section and a setting under it, as git writes them into `.git/config`. The word `[core]` alone can stand in any page. */
export function looksLikeGitConfig(body: string): boolean {
  return /^\s*\[(?:core|remote\s+"[^"]*"|branch\s+"[^"]*")\]\s*$/m.test(body) && /^\s*(?:repositoryformatversion|filemode|bare|logallrefupdates|url|fetch|remote|merge)\s*=\s*\S/m.test(body) && !/^\s*</.test(body);
}

/** The names of the settings in a file of the form `NAME=value`, or null when the text is not one. Values are never returned. */
export function envNames(body: string): string[] | null {
  if (/^\s*</.test(body)) return null;
  const lines = body.split(/\r?\n/).map((line) => line.trim()).filter((line) => line.length > 0 && !line.startsWith("#"));
  const names = lines.flatMap((line) => /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]{0,80})\s*=/.exec(line)?.[1] ?? []);
  // Mostly settings, and at least two of them: one line with `=` in it proves nothing.
  return names.length >= 2 && names.length >= lines.length * 0.8 ? [...new Set(names)] : null;
}

/** How a line of a log begins: a time, a level, or the number that npm puts there. */
const LOG_LINE = /^\s*(?:\[?\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}|\[?\d{2}[-/ ][A-Za-z]{3}[-/ ]\d{4}[ :]\d{2}:\d{2}|\[(?:[A-Z][a-z]{2} ){2}\s?\d{1,2} \d{2}:\d{2}|\d{10,13}\s+[\w:.]+\s+(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\b|\d+ (?:verbose|info|silly|warn|error|timing|http)\b|\[?(?:TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|FATAL|CRITICAL)\]?[ :])/;

/** How many lines a text has when it is a log: most of its first lines begin as a line of a log does. Null: it is not one. */
export function logLines(body: string): number | null {
  if (/^\s*[<{]/.test(body)) return null;
  const lines = body.split(/\r?\n/).filter((line) => line.trim() !== "");
  const first = lines.slice(0, 40);
  const fitting = first.filter((line) => LOG_LINE.test(line)).length;
  // Three lines at least: one line with a date in it proves nothing. A trace under an error has lines of its own.
  return fitting >= 3 && fitting >= first.length * 0.4 ? lines.length : null;
}

/** A page that a web server writes to list the files of a folder. */
export function looksLikeListing(body: string): boolean {
  return /<title>\s*Index of \//i.test(body) || /<h1>\s*Index of \//i.test(body) || /<title>\s*Directory listing for /i.test(body) || /<h1>\s*Directory listing for /i.test(body) || /\[To Parent Directory\]/i.test(body);
}

/** Signs that an error page shows how the application is built: a trace of calls, or a debug page of a framework. */
const TRACES: [RegExp, string][] = [
  [/Traceback \(most recent call last\)/, "a Python traceback"],
  [/\bat [\w$.<>]+ \((?:file:\/\/)?[^()\n]{1,200}:\d+:\d+\)/, "a JavaScript stack trace"],
  [/(?:Fatal error|Warning|Notice|Parse error)<\/b>:\s+.{1,300} on line <b>\d+/i, "a PHP error with the file and the line"],
  [/PHP (?:Fatal error|Warning|Notice):\s+.{1,300} on line \d+/, "a PHP error with the file and the line"],
  [/#\d+ [^\n]{1,200}\.php\(\d+\): /, "a PHP stack trace"],
  [/Whoops, looks like something went wrong|Whoops! There was an error|class="exception-message|Ignition\b.{0,40}Laravel|Symfony\\Component\\[A-Za-z\\]+Exception/, "the debug page of a PHP framework"],
  [/yii\\(?:base|web|db)\\[A-Za-z]+Exception|Yii Debugger/, "the debug page of Yii"],
  [/\bat [\w$.]+\([\w$]+\.java:\d+\)/, "a Java stack trace"],
  [/Server Error in '[^']*' Application|\[[A-Za-z]+Exception: [^\]\n]{1,200}\]/, "an ASP.NET error page"],
  [/You're seeing this error because you have <code>DEBUG = True<\/code>/, "the debug page of Django"],
  [/(?:SQLSTATE\[\w+\]|You have an error in your SQL syntax|ORA-\d{5}|PG::[A-Za-z]+Error|sqlite3\.OperationalError)/, "an error of the database"],
];

/** What an error page gives away, in words, or null. */
export function traceIn(body: string): string | null {
  return TRACES.find(([pattern]) => pattern.test(body))?.[1] ?? null;
}

/** The address of the source map a script names in its last lines, or null. A map inside the script itself (`data:`) is none. */
export function sourceMapOf(scriptUrl: string, body: string): string | null {
  const named = [...body.matchAll(/\/[/*][#@]\s*sourceMappingURL=([^\s*'"]+)/g)].at(-1)?.[1];
  if (!named || named.startsWith("data:")) return null;
  try {
    return new URL(named, scriptUrl).toString();
  } catch {
    return null;
  }
}

/** How many files of the original source a map names, or null when the text is not a source map. A cut text is counted as far as it goes. */
export function sourcesOfMap(body: string): { count: number; withSource: boolean } | null {
  if (!/^\s*\{/.test(body) || !/"version"\s*:\s*3\b/.test(body) || !/"mappings"\s*:|"sources"\s*:/.test(body)) return null;
  const list = /"sources"\s*:\s*\[([\s\S]*?)(?:\]|$)/.exec(body)?.[1] ?? "";
  return { count: (list.match(/"(?:[^"\\]|\\.)*"/g) ?? []).length, withSource: /"sourcesContent"\s*:\s*\[\s*"/.test(body) };
}

/** The folders the addresses lie in, the deepest first seen, without the root: `/assets/`, `/assets/js/`. */
export function foldersOf(urls: string[], baseUrl: string): string[] {
  const origin = new URL(baseUrl).origin;
  const found = new Set<string>();
  for (const one of urls) {
    let url: URL;
    try {
      url = new URL(one);
    } catch {
      continue;
    }
    if (url.origin !== origin) continue;
    const parts = url.pathname.split("/").slice(1, -1);
    for (let i = 1; i <= parts.length; i++) found.add(`${origin}/${parts.slice(0, i).join("/")}/`);
  }
  return [...found].sort((a, b) => a.length - b.length || a.localeCompare(b));
}

interface Found {
  rule: string;
  title: string;
  category: Category;
  cwe: string;
  severity: Severity;
  confidence: Confidence;
  reasons: string[];
  url: string;
  description: string;
  remediation: string;
  evidence: string[];
  references: string[];
}

function draftOf(found: Found): ObservationDraft {
  return {
    tool: TOOL,
    ruleId: `config:${found.rule}`,
    toolSeverity: null,
    fingerprint: fingerprint({ kind: "url", category: found.category, ruleFamily: `config:${found.rule}`, url: found.url, method: "GET" }),
    title: found.title,
    category: found.category,
    cwe: found.cwe,
    severity: found.severity,
    severityReasons: found.reasons,
    confidence: found.confidence,
    location: { kind: "url", value: found.url, method: "GET" },
    description: found.description,
    remediation: found.remediation,
    references: found.references,
    evidence: { kind: "text", text: found.evidence.join("\n") },
  };
}

const LOCAL = "Lowered to Info: the target is on a local address, where a development copy shows this on purpose. On an address that others can reach it would not be Info.";

export async function checkConfig(input: ConfigInput): Promise<ConfigResult> {
  const base = new URL(input.baseUrl);
  const drafts: ObservationDraft[] = [];
  const notes: string[] = [];
  let requests = 0;
  let blocked = 0;
  const ask = async (url: string): Promise<ConfigAnswer> => {
    requests++;
    const answer = await input.ask(url);
    if (answer.blocked) blocked++;
    return answer;
  };
  // The folder the target lives in, and the root of the site where that is another one.
  const roots = [...new Set([new URL("./", base).toString(), `${base.origin}/`])];

  // 1. The `.git` folder.
  for (const root of roots) {
    // Some servers hide one file of the folder and not the next: the configuration is asked for when HEAD is not handed out.
    let [url, file] = [`${root}.git/HEAD`, "HEAD"];
    let answer = await ask(url);
    if (!ok(answer) || !looksLikeGitHead(answer.body)) {
      [url, file] = [`${root}.git/config`, "config"];
      answer = await ask(url);
      if (!ok(answer) || !looksLikeGitConfig(answer.body)) continue;
    }
    drafts.push(
      draftOf({
        rule: "git-folder",
        title: "The .git folder of the source can be downloaded",
        category: "config",
        cwe: "CWE-538",
        severity: "high",
        confidence: "high",
        reasons: [`The target handed out \`.git/${file}\`, a file that only a git repository has. From such a folder the whole source and its history can be put together again, with every secret that was ever committed.`, file === "HEAD" ? "Qaphela fetched this one file and nothing more of the folder." : "Qaphela asked for `.git/HEAD`, which was not handed out, and for this file, and for nothing more of the folder."],
        url,
        description: `The address ${url} answered with the content of a git repository's ${file === "HEAD" ? "HEAD file" : "configuration file"}. The folder \`.git\` was put on the server together with the application, and the web server hands its files out.`,
        remediation: "Do not put the `.git` folder on the server: deploy a build or an export of the source. Until then, make the web server refuse every address under `/.git`. Treat every secret in the history of the repository as known to others.",
        // The configuration can hold the address of the repository with a password in it. Nothing of it is kept.
        evidence: [`GET ${url}`, `Status: ${answer.status}`, file === "HEAD" ? `Body: ${answer.body.trim().slice(0, 120)}` : "The answer has the form of the configuration of a git repository. Content: not kept"],
        references: ["https://cwe.mitre.org/data/definitions/538.html"],
      }),
    );
    break;
  }

  // 2. A file of settings.
  env: for (const root of roots) {
    for (const file of ENV_FILES) {
      const url = `${root}${file}`;
      const answer = await ask(url);
      const names = ok(answer) && !isHtml(answer) ? envNames(answer.body) : null;
      if (!names) continue;
      const shown = names.slice(0, 12);
      drafts.push(
        draftOf({
          rule: "env-file",
          title: `A file of settings can be downloaded: ${file}`,
          category: "config",
          cwe: "CWE-538",
          severity: "high",
          confidence: "high",
          reasons: ["The target handed out a file of settings in the form `NAME=value`. Such a file usually holds the passwords and keys of the application.", "Qaphela kept the names of the settings and no value, and tried none."],
          url,
          description: `The address ${url} answered with a file of ${names.length} settings. Their names: ${shown.join(", ")}${names.length > shown.length ? `, and ${names.length - shown.length} more` : ""}. The values were not kept.`,
          remediation: "Take the file out of the folder that the web server serves, or make the server refuse every address that starts with a dot. Then make every password and key in it new: they have to be treated as known to others.",
          evidence: [`GET ${url}`, `Status: ${answer.status}`, `Settings: ${shown.join(", ")}`, "Values: not kept"],
          references: ["https://cwe.mitre.org/data/definitions/538.html"],
        }),
      );
      // One is enough to say it. The others are not asked for.
      break env;
    }
  }

  // 3. Folders that list their files.
  const folders = foldersOf([...input.seen, ...input.scripts], input.baseUrl);
  if (folders.length > MOST_FOLDERS) notes.push(`The crawl found ${folders.length} folders. The first ${MOST_FOLDERS} were asked for a listing.`);
  const listing: string[] = [];
  for (const url of folders.slice(0, MOST_FOLDERS)) {
    const answer = await ask(url);
    if (ok(answer) && looksLikeListing(answer.body)) listing.push(url);
  }
  if (listing[0]) {
    drafts.push(
      draftOf({
        rule: "directory-listing",
        title: "A folder lists its files",
        category: "config",
        cwe: "CWE-548",
        severity: "medium",
        confidence: "high",
        reasons: ["The web server writes a list of the files of a folder. A visitor then finds files that no page links to: backups, older versions, files of settings."],
        url: listing[0],
        description: `The address ${listing[0]} answered with a list of the files in that folder.${listing.length > 1 ? ` So did ${listing.length - 1} more: ${listing.slice(1, 6).join(", ")}.` : ""} Whether one of the listed files is sensitive was not looked at.`,
        remediation: "Turn the listing of folders off in the web server (`Options -Indexes` in Apache, `autoindex off` in nginx), and look through what the listed folders hold.",
        evidence: [`GET ${listing[0]}`, "The answer is a page that lists the folder's files.", ...(listing.length > 1 ? [`Also: ${listing.slice(1, 6).join(", ")}`] : [])],
        references: ["https://cwe.mitre.org/data/definitions/548.html"],
      }),
    );
  }

  // 4. Error pages that show how the application is built.
  // An address that does not exist, and the ones that failed during the crawl. The made-up address is another one
  // in every scan, so the finding is filed under the folder it was asked in.
  const missing = `${roots[0]}${input.random()}`;
  for (const url of [missing, ...input.failed.slice(0, MOST_FAILED)]) {
    const answer = await ask(url);
    const trace = answer.blocked ? null : traceIn(answer.body);
    if (!trace) continue;
    const shown = new URL(url === missing ? (roots[0] as string) : url);
    const where = url === missing ? `An address that does not exist under ${shown.origin}${shown.pathname}` : `The address ${shown.origin}${shown.pathname}`;
    drafts.push(
      draftOf({
        rule: "verbose-error",
        title: "An error page shows how the application is built",
        category: "info_leak",
        cwe: "CWE-209",
        severity: input.local ? "info" : "medium",
        confidence: "medium",
        reasons: ["The answer to a request that failed has " + trace + " in it. That tells a visitor which software runs, where its files are, and often what a query or a setting looks like.", ...(input.local ? [LOCAL] : [])],
        url: `${shown.origin}${shown.pathname}`,
        description: `${where} answered ${answer.status} with ${trace} in the page. The text of the page was not kept.`,
        remediation: "Turn the debug mode off where others can reach the application, and show a plain error page. Write the details to a log on the server.",
        evidence: [url === missing ? `GET ${shown.origin}${shown.pathname}<a made-up word>` : `GET ${shown.origin}${shown.pathname}`, `Status: ${answer.status}`, `In the page: ${trace}`],
        references: ["https://cwe.mitre.org/data/definitions/209.html"],
      }),
    );
    break;
  }

  // 5. Source maps.
  const scripts = [...new Set(input.scripts)].sort();
  if (scripts.length > MOST_SCRIPTS) notes.push(`The crawl found ${scripts.length} scripts. The first ${MOST_SCRIPTS} were asked for a source map.`);
  const maps: { script: string | null; map: string; count: number; withSource: boolean }[] = [];
  for (const script of scripts.slice(0, MOST_SCRIPTS)) {
    const answer = await ask(script);
    if (!ok(answer)) continue;
    // A long script is cut before its last line, which is where the map is named. Then the usual name is tried.
    const map = sourceMapOf(script, answer.body) ?? (answer.truncated ? `${script.split(/[?#]/)[0]}.map` : null);
    if (!map || new URL(map).origin !== base.origin) continue;
    const got = await ask(map);
    const sources = ok(got) ? sourcesOfMap(got.body) : null;
    if (sources) maps.push({ script, map, ...sources });
  }
  // A map that an earlier scan found and that no script named this time: asked for by itself.
  for (const map of [...new Set(input.again ?? [])].sort()) {
    if (!/\.map([?#]|$)/.test(map) || maps.some((one) => one.map === map)) continue;
    let same = false;
    try {
      same = new URL(map).origin === base.origin;
    } catch {
      // Not an address: nothing to ask for.
    }
    if (!same) continue;
    const got = await ask(map);
    const sources = ok(got) ? sourcesOfMap(got.body) : null;
    if (sources) maps.push({ script: null, map, ...sources });
  }
  const first = maps[0];
  if (first) {
    const whole = maps.some((one) => one.withSource);
    drafts.push(
      draftOf({
        rule: "source-map",
        title: "The source maps of the scripts are public",
        category: "info_leak",
        cwe: "CWE-540",
        severity: input.local ? "info" : "low",
        confidence: "high",
        reasons: [
          whole ? "A source map with the original source in it lets every visitor read the scripts as they were written, with their comments and the names of files and functions." : "A source map names the files and functions of the original source. It makes the scripts much easier to read for somebody who looks for a flaw.",
          "The scripts themselves are public anyway, so this is Low: it gives away how the application is built, not data.",
          ...(input.local ? [LOCAL] : []),
        ],
        url: first.map,
        description: `The source map ${first.map} ${first.script === null ? "can be downloaded, though no script of the pages names it any more." : `of the script ${first.script} can be downloaded.`} It names ${first.count > 0 ? `at least ${first.count} files` : "the files"} of the original source${first.withSource ? ", and has their text in it" : ""}.${maps.length > 1 ? ` ${maps.length - 1} more of the ${Math.min(scripts.length, MOST_SCRIPTS)} scripts that were asked have one too.` : ""} The maps were not kept.`,
        remediation: "Do not put source maps where visitors can fetch them: build without them for production, or keep them on a server that only the error tracking can reach. Check that no secret is in the original source they show.",
        evidence: [`GET ${first.map}`, "The answer is a source map (version 3).", `Scripts with a public map: ${maps.length} of ${Math.min(scripts.length, MOST_SCRIPTS)} asked`],
        references: ["https://cwe.mitre.org/data/definitions/540.html"],
      }),
    );
  }

  // 6. Logs that were left where the web server hands them out.
  const logs: { url: string; file: string; lines: number; truncated: boolean; status: number }[] = [];
  const empty: { url: string; file: string; root: string; status: number }[] = [];
  for (const root of roots) {
    for (const file of LOG_FILES) {
      const url = `${root}${file}`;
      const answer = await ask(url);
      const lines = ok(answer) && !isHtml(answer) ? logLines(answer.body) : null;
      if (lines !== null) logs.push({ url, file, lines, truncated: answer.truncated === true, status: answer.status });
      // The server says itself that the file has nothing in it. A body that did not come through is not that.
      else if (ok(answer) && !isHtml(answer) && answer.body === "" && header(answer, "content-length").trim() === "0") empty.push({ url, file, root, status: answer.status });
    }
    // The folder of the application is asked first, and the root of the site only when nothing was there.
    if (logs.length > 0 || empty.length > 0) break;
  }
  const log = logs[0];
  // An empty file has no form to judge. What counts is that a made-up name beside it is refused: then the server
  // answered for a file that is there, and not for every name.
  const bare = log ? undefined : empty[0];
  if (bare) {
    const control = await ask(`${bare.root}${input.random()}.log`);
    if (!control.blocked && control.status > 0 && !ok(control)) {
      drafts.push(
        draftOf({
          rule: "log-file-empty",
          title: `An empty log file is where the web server hands it out: ${bare.file}`,
          category: "info_leak",
          cwe: "CWE-532",
          severity: "info",
          confidence: "medium",
          reasons: ["The target answered for a file with the name of a log, said that it holds nothing, and refused a made-up name beside it. So the file is there, in a folder that visitors can read.", "It is empty now, so nothing is given away today. This is Info: on another copy of the application, or once the tool that writes it runs again, the same address hands out what is written."],
          url: bare.url,
          description: `The address ${bare.url} answered ${bare.status} with nothing in it, and a made-up name in the same folder answered ${control.status}.${empty.length > 1 ? ` The same holds for ${empty.length - 1} more: ${empty.slice(1, 6).map((one) => one.url).join(", ")}.` : ""} A tool wrote this file into the folder that the web server serves.`,
          remediation: "Take the file out of the folder that the web server serves, and make the tool that writes it write somewhere else. Make the server refuse every address that ends in `.log`. Look at the same address on every other copy of the application: there the file may not be empty.",
          evidence: [`GET ${bare.url}`, `Status: ${bare.status}, content-length: 0`, `GET of a made-up name ending in .log in the same folder: ${control.status}`],
          references: ["https://cwe.mitre.org/data/definitions/532.html"],
        }),
      );
    }
  }
  if (log) {
    drafts.push(
      draftOf({
        rule: "log-file",
        title: `A log file can be downloaded: ${log.file}`,
        category: "info_leak",
        cwe: "CWE-532",
        severity: "low",
        confidence: "high",
        reasons: ["The target handed out a file whose lines begin the way the lines of a log do. A log tells a visitor which software runs and where, and logs often hold addresses with tokens in them, names of users and errors with their details.", "Qaphela counted the lines and kept none of them, so what this log holds was not looked at. That is why it is rated Low and not higher."],
        url: log.url,
        description: `The address ${log.url} answered with a log of ${log.truncated ? "at least " : ""}${log.lines} lines.${logs.length > 1 ? ` So did ${logs.length - 1} more: ${logs.slice(1, 6).map((one) => one.url).join(", ")}.` : ""} The text was not kept.`,
        remediation: "Write logs to a folder that the web server does not serve, and take this file out of the one it does. Make the server refuse every address that ends in `.log`. Read the file once before deleting it: a token or a password in it has to be treated as known to others.",
        evidence: [`GET ${log.url}`, `Status: ${log.status}`, `The answer has the form of a log: ${log.truncated ? "at least " : ""}${log.lines} lines. Content: not kept`, ...(logs.length > 1 ? [`Also: ${logs.slice(1, 6).map((one) => one.url).join(", ")}`] : [])],
        references: ["https://cwe.mitre.org/data/definitions/532.html"],
      }),
    );
  }

  if (blocked > 0) notes.push(`${blocked} of the ${requests} requests were not answered by the target: the proxy refused them, or nothing came back. What they would have shown is not known.`);
  return { drafts, requests, notes };
}
