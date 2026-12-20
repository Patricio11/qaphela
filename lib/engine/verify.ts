import { envNames, looksLikeGitConfig } from "@/lib/runners/config";
import type { Facts, FindingLocation, ObservationDraft, Verification } from "./types";

/**
 * The verification stage: what a scanner reported is tested again by another method, before anyone
 * calls it confirmed.
 *
 * A scanner says "a script that I sent came back in the page" or "this address answered with a git
 * configuration". It matched a text. Here the claim itself is tested: is the answer really a file of
 * that kind, did the script really run in a browser. The second method shares nothing with the first
 * but the address.
 *
 * Three answers, and they are kept apart:
 *   verified    the second method saw it too
 *   refuted     the second method asked and saw that it is not so
 *   (nothing)   the second method could not tell: no answer, another kind of page, nothing to try
 * "Could not tell" never becomes "refuted". A finding that is refuted stays in the list with its
 * severity: the first tool still said it, and a person decides.
 *
 * Which rule is tested how is a table that a person wrote, as in `same-weakness.ts`. A rule that is
 * not in it is not tested, and its finding says "not verified".
 */

export const TOOL = "verifier";

export type Method = "file" | "script" | "sql";

/** A form that the content of a file has, whatever status and words came with it. */
type Form = "git-config" | "git-head" | "env" | "openapi" | "metrics";

interface Line {
  /** The rules whose claim this tests. A ZAP rule also stands for its numbered forms. */
  rules: string[];
  method: Method;
  /** For "file": the form by the path of the address. The first that fits. No form: not tested. */
  forms?: { path: RegExp; form: Form }[];
}

const GIT_FORMS = [
  { path: /\/\.git\/config$/, form: "git-config" as const },
  { path: /\/\.git\/HEAD$/, form: "git-head" as const },
];

export const LINES: readonly Line[] = [
  { rules: ["zap:40012"], method: "script" },
  // ZAP's rules for SQL injection: the general one, and the ones for MySQL, Hypersonic, Oracle, PostgreSQL, SQLite and SQL Server.
  { rules: ["zap:40018", "zap:40019", "zap:40020", "zap:40021", "zap:40022", "zap:40024", "zap:40027"], method: "sql" },
  { rules: ["nuclei:git-config", "zap:40035"], method: "file", forms: [...GIT_FORMS, { path: /\/\.env[^/]*$/, form: "env" }] },
  { rules: ["zap:40034"], method: "file", forms: [{ path: /\/\.env[^/]*$/, form: "env" }] },
  { rules: ["nuclei:openapi", "nuclei:swagger-api"], method: "file", forms: [{ path: /./, form: "openapi" }] },
  { rules: ["nuclei:prometheus-metrics"], method: "file", forms: [{ path: /./, form: "metrics" }] },
];

function ruleIs(ruleId: string, rule: string): boolean {
  if (ruleId === rule) return true;
  return rule.startsWith("zap:") && ruleId.startsWith(`${rule}-`) && /^\d+$/.test(ruleId.slice(rule.length + 1));
}

/** What the scan reported and the stage may test: a finding that this scan saw, with the rules that said it. */
export interface Candidate {
  fingerprint: string;
  location: FindingLocation;
  rules: string[];
  /** True when every observation of it in this scan was made signed in. The stage asks as a visitor, so it leaves such a one alone. */
  signedInOnly: boolean;
}

export type Probe =
  | { method: "file"; fingerprint: string; url: string; form: Form; rule: string }
  | { method: "script"; fingerprint: string; url: string; param: string; expected: string; rule: string }
  /** `url`: the address as the scanner sent it. `base`: the harmless start of what it sent in `param`. */
  | { method: "sql"; fingerprint: string; url: string; param: string; base: string; rule: string };

export interface Plan {
  probes: Probe[];
  /** Why a finding whose rule is in the table is not tested, in a sentence for the log. */
  left: string[];
}

/** The most pages a scan loads in a browser. Each one is a container that runs for some seconds. */
export const MOST_SCRIPTS = 20;
/** The most files a scan fetches again. */
export const MOST_FILES = 60;
/** The most parameters a scan tests again for SQL injection. Each one is ten requests at most. */
export const MOST_SQL = 10;

/**
 * The harmless start of what a scanner sent in a parameter: `tea' AND '1'='1' -- ` starts with `tea`,
 * and `7 AND 1=1` with `7`. A scanner adds to the value the page was crawled with, so this is
 * that value, or nothing where it sent only its own text.
 */
export function sqlBase(sent: string): string {
  return /^[A-Za-z0-9_.@-]{0,60}/.exec(sent)?.[0] ?? "";
}

/**
 * The value of a parameter in an address the crawl saw as a visitor, for the same page. Only a plain
 * value is taken: letters, digits and a few signs, as `sqlBase` takes them. Null: none is known.
 */
export function crawledValue(crawled: readonly string[], at: string, param: string): string | null {
  let page: URL;
  try {
    page = new URL(at);
  } catch {
    return null;
  }
  const values: string[] = [];
  for (const one of crawled) {
    try {
      const url = new URL(one);
      const value = url.searchParams.get(param);
      if (url.origin === page.origin && url.pathname === page.pathname && value !== null && /^[A-Za-z0-9_.@-]{1,60}$/.test(value)) values.push(value);
    } catch {
      // Not an address.
    }
  }
  return values.sort()[0] ?? null;
}

export interface SqlAsk {
  /** "plain": the value alone. Otherwise the kind of the value and whether the condition added to it is true. */
  id: "plain" | "text-true" | "text-false" | "number-true" | "number-false";
  /** What is sent in the parameter. */
  value: string;
  url: string;
}

/**
 * What the second method for SQL injection asks: the value alone, the value with a condition that is
 * always true, and with one that is never true. Once written as the end of a text in quotes, and,
 * where the value is a number, once as a number. The conditions compare two constants: they read
 * nothing from any table, change nothing, and wait for nothing. Null: the address has no such parameter.
 */
export function sqlAsks(probe: Extract<Probe, { method: "sql" }>): SqlAsk[] | null {
  let parsed: URL;
  try {
    parsed = new URL(probe.url);
  } catch {
    return null;
  }
  if (!parsed.searchParams.has(probe.param)) return null;
  const ask = (id: SqlAsk["id"], value: string): SqlAsk => {
    const url = new URL(parsed);
    url.searchParams.set(probe.param, value);
    return { id, value, url: url.toString() };
  };
  const { base } = probe;
  return [
    ask("plain", base),
    ask("text-true", `${base}' AND '1'='1`),
    ask("text-false", `${base}' AND '1'='2`),
    ...(/^\d+$/.test(base) ? [ask("number-true", `${base} AND 1=1`), ask("number-false", `${base} AND 1=2`)] : []),
  ];
}

/** The call that scanners put in a script to show that it runs. It is replaced, never sent. */
const ALERT = /\balert\s*\(\s*(?:1|document\.domain|document\.cookie|['"`][^'"`]{0,40}['"`])?\s*\)/i;

/**
 * The address a browser is sent to, with the scanner's own script changed so that it leaves a mark
 * and does nothing else. The mark is a product of two numbers that are made for this one page: the
 * page holds the two numbers, and only a script that ran can have multiplied them. No quote is in
 * it, so it fits where the scanner's `alert(1)` fitted.
 *
 * Null: the scanner's script has no such call, so there is nothing that can be changed safely.
 */
export function markerUrl(url: string, param: string, numbers: [number, number]): { url: string; expected: string } | null {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  const sent = parsed.searchParams.get(param);
  if (sent === null || !ALERT.test(sent)) return null;
  const [a, b] = numbers;
  parsed.searchParams.set(param, sent.replace(ALERT, `document.documentElement.dataset.qaphela=${a}*${b}`));
  return { url: parsed.toString(), expected: String(a * b) };
}

/** What an address has in a parameter. Null: it is not an address, or has no such parameter. */
function safeParam(url: string, param: string): string | null {
  try {
    return new URL(url).searchParams.get(param);
  } catch {
    return null;
  }
}

/**
 * What to test, from what the scan reported. `numbers` makes the two numbers of a page. A script is
 * tried only when `scripts` is true: loading a page with a script in its address is a crafted
 * request, which only a Deep scan sends.
 */
export function planVerification(candidates: readonly Candidate[], options: { scripts: boolean; numbers: () => [number, number]; crawled?: readonly string[] }): Plan {
  const probes: Probe[] = [];
  const left: string[] = [];
  let [files, scripts, sqls] = [0, 0, 0];
  for (const one of [...candidates].sort((a, b) => a.fingerprint.localeCompare(b.fingerprint))) {
    const { location } = one;
    const hit = LINES.flatMap((line) => one.rules.filter((rule) => line.rules.some((known) => ruleIs(rule, known))).map((rule) => ({ line, rule })))[0];
    if (!hit || location.kind !== "url") continue;
    const { line, rule } = hit;
    let path: string;
    try {
      path = new URL(location.value).pathname;
    } catch {
      continue;
    }
    if (one.signedInOnly) {
      left.push(`Not tested again: ${rule} at ${path} was seen signed in only, and this step asks as a visitor.`);
      continue;
    }
    if ((location.method ?? "GET").toUpperCase() !== "GET") {
      left.push(`Not tested again: ${rule} at ${path} was found with ${location.method}, and this step only reads.`);
      continue;
    }
    if (line.method === "file") {
      const form = line.forms?.find((each) => each.path.test(path))?.form;
      if (!form) continue;
      if (files >= MOST_FILES) {
        left.push(`Not tested again: ${rule} at ${path}. This step fetches ${MOST_FILES} files at most.`);
        continue;
      }
      files += 1;
      const url = new URL(location.value);
      probes.push({ method: "file", fingerprint: one.fingerprint, url: `${url.origin}${url.pathname}`, form, rule });
      continue;
    }
    if (line.method === "sql") {
      // A condition in a parameter is a crafted request too, which only a Deep scan sends.
      if (!options.scripts) {
        left.push(`Not tested again: ${rule} at ${path}. A condition is sent in a parameter on a Deep scan only.`);
        continue;
      }
      const sent = location.param ? safeParam(location.value, location.param) : null;
      if (sent === null || !location.param) {
        left.push(`Not tested again: ${rule} at ${path}. The parameter the scanner used is not in the address, and this step only reads.`);
        continue;
      }
      if (sqls >= MOST_SQL) {
        left.push(`Not tested again: ${rule} at ${path}. This step tests ${MOST_SQL} parameters at most for SQL injection.`);
        continue;
      }
      // The value the page was crawled with is the one that shows something. A scanner often sends only its own text.
      const base = crawledValue(options.crawled ?? [], location.value, location.param) ?? sqlBase(sent);
      if (base === "") {
        left.push(`Not tested again: ${rule} at ${path}. No value of the parameter ${location.param} is known that the page shows something for, and a condition added to nothing says nothing.`);
        continue;
      }
      sqls += 1;
      probes.push({ method: "sql", fingerprint: one.fingerprint, url: location.value, param: location.param, base, rule });
      continue;
    }
    if (!options.scripts) {
      left.push(`Not tested again: ${rule} at ${path}. A page with a script in its address is loaded on a Deep scan only.`);
      continue;
    }
    const marked = location.param ? markerUrl(location.value, location.param, options.numbers()) : null;
    if (!marked || !location.param) {
      left.push(`Not tested again: ${rule} at ${path}. The script the scanner sent has no call that can be changed into a harmless mark.`);
      continue;
    }
    if (scripts >= MOST_SCRIPTS) {
      left.push(`Not tested again: ${rule} at ${path}. This step loads ${MOST_SCRIPTS} pages in a browser at most.`);
      continue;
    }
    scripts += 1;
    probes.push({ method: "script", fingerprint: one.fingerprint, url: marked.url, param: location.param, expected: marked.expected, rule });
  }
  return { probes, left };
}

export interface FileAnswer {
  status: number;
  body: string;
  contentType: string;
  /** Why the answer is not the target's: the proxy refused, or nothing came. */
  blocked?: string;
}

export interface Verdict {
  /** Absent: the second method could not tell. */
  verification?: Exclude<Verification, "unverified">;
  /** One sentence, the first line of the stage's evidence and of the log. */
  reason: string;
  /** What the second method asked and saw. No content of the file. */
  evidence: string[];
}

const FORM_WORD: Record<Form, string> = {
  "git-config": "the configuration of a git repository",
  "git-head": "the HEAD file of a git repository",
  env: "a file of settings",
  openapi: "an OpenAPI or Swagger specification",
  metrics: "Prometheus metrics",
};

function hasForm(form: Form, body: string): boolean {
  switch (form) {
    case "git-config":
      return looksLikeGitConfig(body);
    case "git-head":
      return /^(?:ref: refs\/\S+|[0-9a-f]{40})\s*$/.test(body.trim());
    case "env":
      return envNames(body) !== null;
    case "openapi": {
      const text = body.trimStart();
      if (text.startsWith("{")) {
        try {
          const parsed = JSON.parse(text) as Record<string, unknown>;
          return (typeof parsed.openapi === "string" || typeof parsed.swagger === "string") && typeof parsed.paths === "object" && parsed.paths !== null;
        } catch {
          return false;
        }
      }
      return /^(?:openapi|swagger):\s*["']?\d/m.test(text) && /^paths:\s*$/m.test(text);
    }
    case "metrics":
      return /^# (?:TYPE|HELP) [A-Za-z_:][\w:]* /m.test(body) && /^[A-Za-z_:][\w:]*(?:\{[^}]*\})? [-+]?[\d.eE+-]+|^[A-Za-z_:][\w:]*(?:\{[^}]*\})? (?:NaN|[+-]Inf)/m.test(body);
  }
}

/** The second fetch of a file that a scanner said is handed out: is the answer a file of that kind? */
export function judgeFile(probe: Extract<Probe, { method: "file" }>, answer: FileAnswer): Verdict {
  const word = FORM_WORD[probe.form];
  const asked = [`GET ${probe.url}`, "Signed in: no"];
  if (answer.blocked || answer.status === 0) return { reason: `A second fetch could not tell: ${answer.blocked ?? "no answer"}.`, evidence: [...asked, "No answer of the target."] };
  const seen = [...asked, `Status: ${answer.status}`, `Content type: ${answer.contentType || "none"}`];
  // Too many requests, or a fault of the server: that says nothing about the file.
  if (answer.status === 429 || answer.status >= 500) return { reason: `A second fetch could not tell: the target answered ${answer.status}.`, evidence: seen };
  if (answer.status >= 200 && answer.status < 300 && hasForm(probe.form, answer.body)) {
    return { verification: "verified", reason: `Verified by a second fetch: the answer has the form of ${word}.`, evidence: [...seen, `The answer has the form of ${word}.`, "Content: not kept"] };
  }
  const why = answer.status >= 200 && answer.status < 300 ? `the answer does not have the form of ${word}` : `the target answered ${answer.status}`;
  return {
    verification: "refuted",
    reason: `A second fetch did not find it: ${why}. The scanner matched a text in an answer. It may have changed since, or it was never such a file.`,
    evidence: [...seen, `The answer does not have the form of ${word}.`],
  };
}

export interface SqlAnswer {
  status: number;
  body: string;
  /** Why the answer is not the target's: the proxy refused, or nothing came. */
  blocked?: string;
}

/**
 * An answer as the second method compares it: its status and its text, without the value that was
 * sent wherever the page shows it again. A page that says "Results for tea' AND '1'='2" differs from
 * one that says "'1'='1" by nothing but its own echo, and that is no sign of anything.
 */
export function sqlShape(answer: SqlAnswer, sent: string, base = ""): string {
  let text = answer.body;
  // The value alone goes out of every page too, after the longer forms. Otherwise a short value such
  // as 1 is cut out of the page of the value alone wherever a 1 stands, and not out of the others.
  const forms = new Set<string>();
  for (const one of [sent, base]) {
    for (const form of [one, encodeURIComponent(one), encodeURIComponent(one).replace(/%20/g, "+"), one.replace(/ /g, "+"), ...written(one)]) forms.add(form);
  }
  for (const form of [...forms].filter((one) => one.length > 0).sort((a, b) => b.length - a.length)) text = text.split(form).join("");
  return `${answer.status}\n${text}`;
}

/** The value as a page may write it into HTML: with its quotes and its ampersands as entities. */
function written(sent: string): string[] {
  const amp = sent.replace(/&/g, "&amp;");
  return ["&#39;", "&#x27;", "&apos;", "&#039;"].map((quote) => amp.replace(/'/g, quote));
}

/**
 * The second method for SQL injection, judged. `answers`: for each thing that was asked, the two
 * answers it got, one in each round.
 *
 * Verified: with the condition that is always true the page is the page of the value alone, and with
 * the one that is never true it is another page, both times. Only a database that worked the
 * condition out can answer so. Anything else is "could not tell", and never "refuted": a scanner
 * also finds an injection by an error message or by a delay, and this method repeats neither.
 */
export function judgeSql(probe: Extract<Probe, { method: "sql" }>, asks: readonly SqlAsk[], answers: ReadonlyMap<SqlAsk["id"], readonly [SqlAnswer, SqlAnswer]>): Verdict {
  const asked = [`GET ${probe.url.split("?")[0]} with the parameter ${probe.param}, ${asks.length} values, each twice`, "Signed in: no"];
  const blocked = [...answers.values()].flat().find((one) => one.blocked || one.status === 0);
  if (blocked || asks.some((ask) => !answers.has(ask.id))) return { reason: `A second method could not tell: ${blocked?.blocked ?? "no answer"}.`, evidence: [...asked, "No answer of the target to every request."] };
  const shapes = new Map(asks.map((ask) => [ask.id, (answers.get(ask.id) ?? []).map((answer) => sqlShape(answer, ask.value, probe.base))]));
  const said = asks.map((ask) => `${probe.param}=${ask.value}: status ${(answers.get(ask.id) ?? []).map((one) => one.status).join(" and ")}, ${(answers.get(ask.id) ?? []).map((one) => one.body.length).join(" and ")} characters`);
  const [plainA, plainB] = shapes.get("plain") ?? [];
  if (plainA === undefined || plainA !== plainB) {
    return { reason: "A second method could not tell: the page was not the same when it was asked for twice with the same value, so a difference would say nothing.", evidence: [...asked, ...said] };
  }
  for (const kind of ["text", "number"] as const) {
    const [yes, no] = [shapes.get(`${kind}-true`), shapes.get(`${kind}-false`)];
    if (!yes || !no) continue;
    const steady = yes[0] === yes[1] && no[0] === no[1];
    if (steady && yes[0] === plainA && no[0] !== plainA) {
      const [truth, lie] = kind === "text" ? ["' AND '1'='1", "' AND '1'='2"] : [" AND 1=1", " AND 1=2"];
      return {
        verification: "verified",
        reason: `Verified by a second method: the parameter ${probe.param} is worked out by the database. With a condition that is always true the page stayed the same, and with one that is never true it changed, twice each.`,
        evidence: [...asked, ...said, `Added to the value: ${truth} gave the page of the value alone, and ${lie} gave another page. Only a database that worked the condition out answers so.`, "The conditions compare two constants. Nothing was read from a table, and no content of a page was kept."],
      };
    }
  }
  return {
    reason: `A second method could not tell: a condition that is always true and one that is never true made no difference to the page that this step can see. The scanner may have found it by an error message or by a delay, which this step does not repeat.`,
    evidence: [...asked, ...said],
  };
}

/**
 * What a browser made of the page with the mark in its address. `dom` is the page as the browser
 * had it after its scripts ran, or null when it showed none.
 */
/** Handlers a browser runs by itself while it loads a page. Every other one waits for a person. */
const RUNS_ALONE = ["onload", "onerror"];

export function judgeScript(probe: Extract<Probe, { method: "script" }>, dom: string | null, browser: string): Verdict {
  const asked = [`GET ${probe.url}`, "Signed in: no", `Loaded in ${browser}, in a container, through the proxy.`];
  if (dom === null || !/<html[\s>]/i.test(dom)) return { reason: "A browser could not tell: it showed no page for the address.", evidence: [...asked, "No page."] };
  const html = /<html\b[^>]*>/i.exec(dom)?.[0] ?? "";
  const mark = /\sdata-qaphela="(\d+)"/.exec(html)?.[1];
  if (mark === probe.expected) {
    return {
      verification: "verified",
      reason: `Verified in a browser: a script in the parameter ${probe.param} ran in the page. It set a mark and did nothing else.`,
      evidence: [...asked, `The script in the parameter ${probe.param} multiplied two numbers and wrote the product to the page: ${probe.expected}. Only a script that ran can do that.`],
    };
  }
  // A script in a handler that waits for a person, or in a link, did not get its chance: nobody clicked.
  const waits = [...dom.matchAll(/\s(on[a-z]+|href|action|formaction)="[^"]*dataset\.qaphela=[^"]*"/gi)].map((found) => (found[1] ?? "").toLowerCase()).filter((name) => !RUNS_ALONE.includes(name));
  if (waits.length > 0) {
    return {
      reason: `A browser could not tell: the script in the parameter ${probe.param} is in the page, in ${waits[0]}, which runs only when a person acts. This step loads the page and touches nothing.`,
      evidence: [...asked, `The page was shown and the mark was not set. The script is in the attribute ${waits[0]}.`],
    };
  }
  return {
    verification: "refuted",
    reason: `A browser did not run it: the page came back, and the script in the parameter ${probe.param} did not run in ${browser}. Something stopped it that the scanner did not look at, such as how the text is put into the page or a Content-Security-Policy. Another browser can differ.`,
    evidence: [...asked, "The page was shown and the mark was not set."],
  };
}

/** The finding as it is stored, for the one thing that changes: nothing of what the first tool said is rewritten. */
export type Stored = Pick<ObservationDraft, "fingerprint" | "title" | "category" | "cwe" | "severity" | "severityReasons" | "confidence" | "location" | "description" | "remediation" | "references" | "cvssVector">;

/**
 * What the stage stores: its own observation on the same finding, with what it asked and saw. The
 * finding keeps every word, its reasons and its severity. Only the verdict changes. When the stage
 * could not tell, the finding says "not verified" again: a verdict of an earlier scan is not carried
 * past a test that could not repeat it.
 */
/**
 * What the test of a link of an attack path saw (`link-tests.ts`), as an observation of the stage on
 * the finding the link starts at. It is no verdict on the finding: it sets no verification.
 */
export function linkDraft(stored: Stored, test: "same-source", seen: { reason: string; evidence: string[]; facts?: Facts }): ObservationDraft {
  return {
    ...stored,
    tool: TOOL,
    ruleId: `${TOOL}:${test}`,
    toolSeverity: null,
    evidence: { kind: "text", text: [seen.reason, "", ...seen.evidence].join("\n") },
    seenAs: null,
    ...(seen.facts ? { facts: seen.facts } : {}),
  };
}

export function verdictDraft(stored: Stored, probe: Probe, verdict: Verdict, facts?: Facts): ObservationDraft {
  return {
    ...stored,
    tool: TOOL,
    ruleId: `${TOOL}:${probe.method === "file" ? "second-fetch" : probe.method === "sql" ? "conditions" : "browser"}`,
    toolSeverity: null,
    evidence: { kind: "text", text: [verdict.reason, "", ...verdict.evidence].join("\n") },
    verification: verdict.verification ?? "unverified",
    seenAs: null,
    ...(facts ? { facts } : {}),
  };
}
