/**
 * nuclei (ProjectDiscovery): template-based checks for known CVEs, misconfigurations and exposures.
 * The templates are baked into our own image (scanner-images/nuclei), pinned by version.
 *
 * What is never run, on any profile (Rule 7, and "no target data to a third party"):
 *   - `dos`, `fuzz`, `bruteforce`, `default-login`, `osint`, `local` tagged templates
 *   - anything that is not plain HTTP (it could not go through the egress proxy)
 *   - interactsh, the hosted out-of-band service (`-no-interactsh`)
 *
 *   - any template with a request that the egress proxy's guard refuses (nuclei-left-out.ts). Refusing
 *     only that one request cut such a probe in half: it made its record, and could not remove it again
 *   - raw templates that POST. They never worked behind the proxy before, and some upload a file. Whether
 *     Deep may do that at all is an open question (ROADMAP, 3F)
 *   - any template that sends PUT, DELETE, PATCH or another method that overwrites or deletes
 *   - the templates in quarantine (nuclei-quarantine.ts): they send GET and write or delete all the same
 *
 * And nothing runs that a person has not reviewed as only reading (nuclei-policy.ts, nuclei-reviewed.ts). That
 * comes first. The rest of this is a second line, and what a profile can hold at most.
 *
 * One that a person reviewed as making something new, or as changing what is there, has a command of its own (`nucleiChangeCommand`), for the
 * controlled change step: one template, one run, through a port that exists only for it.
 *
 * Which templates a profile can hold is a list file written when the image is built, where every
 * template is sorted by the request methods it sends (scanner-images/nuclei/classify.awk):
 *   Standard  exposure, misconfiguration and takeover templates plus the CVE templates for
 *             vulnerabilities known to be exploited; only those whose every request is GET, HEAD
 *             or OPTIONS; nothing tagged `intrusive`. Product panel and technology detection is
 *             left to Deep, to keep what the default scan sends small.
 *   Deep      the whole HTTP set, `intrusive` included, limited to GET, HEAD, OPTIONS and POST
 */

import { randomInt } from "node:crypto";
import { NUCLEI_LEFT_OUT, NUCLEI_RAW, NUCLEI_RAW_POSTS } from "./nuclei-left-out";
import { NUCLEI_QUARANTINED } from "./nuclei-quarantine";

const TEMPLATES = "/opt/nuclei-templates";

export const NUCLEI_NEVER_TAGS = ["dos", "fuzz", "bruteforce", "default-login", "osint", "local"];

/** Written when the image is built. See the Dockerfile for what each holds. */
export const NUCLEI_TEMPLATE_LISTS = { standard: `${TEMPLATES}/standard.txt`, deep: `${TEMPLATES}/deep.txt` };

/** Makes the target's server fetch from a hosted out-of-band service that is written into the template. */
export const THIRD_PARTY = ["gradio-ssrf"];

export const leftOut = (intrusive: boolean) => NUCLEI_LEFT_OUT.filter((one) => intrusive || one.standard);

export interface NucleiOptions {
  urls: string[];
  proxyUrl: string;
  /** True on the Deep profile: the whole HTTP template set, intrusive templates included. */
  intrusive: boolean;
  /** What nuclei is to load: a list file. There is no default, so that no command runs everything because somebody forgot to choose. */
  list: string;
  /** For the templates that write their requests byte by byte: the port in writing. See `needsRawRun`. */
  raw?: boolean;
  rateLimit?: number;
}

export function nucleiCommand(options: NucleiOptions): string[] {
  const excluded = {
    ids: [...NUCLEI_LEFT_OUT.map((one) => one.id), ...THIRD_PARTY, ...NUCLEI_RAW_POSTS, ...NUCLEI_QUARANTINED.map((one) => one.id)],
    files: NUCLEI_QUARANTINED.map((one) => one.path),
    tags: [...NUCLEI_NEVER_TAGS, ...(options.intrusive ? [] : ["intrusive"])],
  };
  return command(options, excluded, { rateLimit: options.rateLimit ?? 100, concurrency: 50 });
}

/** The raw templates that `needsRawRun` is about. Those that POST are not in the generated list, because no other run has them. */
const isRaw = (template: { id: string; path: string }) => NUCLEI_RAW.some((one) => one.path === template.path) || NUCLEI_RAW_POSTS.includes(template.id);

/**
 * Templates whose file name nuclei can roll a second time between the request that writes it and the one that reads
 * it. Then the file is there, and nuclei reports no match. It rolls every variable again for each request when the
 * text of one holds a name that it knows, such as DN, and the text that it puts for `{{randstr}}` holds one by
 * chance in about one run of a hundred (checkForLazyEval, nuclei 3.11.1). So the name is rolled here, once, in the
 * form that the template gives it: this many small letters. An e2e test looks for others in the image.
 */
const ROLLED_HERE: Record<string, { variable: string; letters: number }> = {
  "CVE-2026-39808": { variable: "filename", letters: 8 },
  "raisecom-rce": { variable: "filename", letters: 5 },
};
const smallLetters = (count: number) => Array.from({ length: count }, () => String.fromCharCode(97 + randomInt(26))).join("");

/**
 * For one approved template that may change the target. What is never run stays excluded, and so does every other
 * template in quarantine. Slow, because each request waits for its entry in the ledger.
 */
export function nucleiChangeCommand(options: { url: string; proxyUrl: string; list: string; template: { id: string; path: string } }): string[] {
  const { url, template } = options;
  const others = NUCLEI_QUARANTINED.filter((one) => one.path !== template.path);
  const excluded = { ids: [...NUCLEI_LEFT_OUT.map((one) => one.id), ...THIRD_PARTY, ...others.map((one) => one.id)], files: others.map((one) => one.path), tags: NUCLEI_NEVER_TAGS };
  const rolled = ROLLED_HERE[template.id];
  return [
    ...(rolled ? ["-var", `${rolled.variable}=${smallLetters(rolled.letters)}`] : []),
    ...command({ urls: [url], proxyUrl: options.proxyUrl, list: options.list, raw: needsRawRun(url) && isRaw(template) }, excluded, { rateLimit: 10, concurrency: 1 }),
  ];
}

function command(options: Pick<NucleiOptions, "urls" | "proxyUrl" | "list" | "raw">, excluded: { ids: string[]; files: string[]; tags: string[] }, pace: { rateLimit: number; concurrency: number }): string[] {
  const args = [
    "-proxy",
    options.proxyUrl,
    "-templates",
    options.list,
    // Without this nuclei does not take the folder for its own, refuses to read the helper files in it, and drops every template that has one.
    "-update-template-dir",
    TEMPLATES,
    "-exclude-id",
    excluded.ids.join(","),
    // By their file as well as by their id, so that neither a new name nor a new place lets one through.
    "-exclude-templates",
    excluded.files.join(","),
    "-type",
    "http",
    "-exclude-tags",
    excluded.tags.join(","),
    "-jsonl",
    "-silent",
    "-no-color",
    "-disable-update-check",
    "-no-interactsh",
    "-omit-template",
    "-rate-limit",
    String(pace.rateLimit),
    "-concurrency",
    String(pace.concurrency),
    "-timeout",
    "8",
    "-retries",
    "0",
    // One target: never give up on it because other templates met errors.
    "-max-host-error",
    "100000",
  ];
  for (const url of options.urls) args.push("-u", options.raw ? withPort(url) : url);
  return args;
}

/** Where the list of reviewed files is in the container, and what it ends with when one of them is not what was reviewed. */
export const REVIEWED_DIR = "/reviewed";
export const CHANGED_EXIT = 97;

/**
 * The container looks at the files itself, in the moment before nuclei reads them. When one has another
 * hash nothing runs at all, because then this is not the image that was reviewed.
 */
export const CHECKED_ENTRYPOINT = ["sh", "-c", `sha256sum -c -s ${REVIEWED_DIR}/sums || exit ${CHANGED_EXIT}; exec nuclei "$@"`, "nuclei"];

/**
 * When an address has no port, nuclei makes an empty one for its raw templates, such as the one for
 * CVE-2021-43798, and sends nothing. So they get a run of their own, with the port in writing. The others do
 * not: they would look for a file called `shop.test:443.zip`.
 */
export const needsRawRun = (url: string): boolean => new URL(url).port === "";

function withPort(url: string): string {
  const { protocol, hostname, port, pathname, search } = new URL(url);
  return `${protocol}//${hostname}:${port || (protocol === "https:" ? 443 : 80)}${pathname}${search}`;
}

/** The address as everybody else writes it, so that a finding stays the same finding. */
const withoutPort = (url: string) => url.replace(/^(http:\/\/[^/?#]*):80(?=[/?#]|$)|^(https:\/\/[^/?#]*):443(?=[/?#]|$)/i, "$1$2");

export interface NucleiResult {
  templateId: string;
  name: string;
  severity: string;
  tags: string[];
  description: string | null;
  remediation: string | null;
  references: string[];
  cwe: string[];
  cve: string[];
  cvssVector: string | null;
  matcherName: string | null;
  extracted: string[];
  /** What matched. Usually a URL; for some templates only `host:port`. */
  matchedAt: string;
  /** The URL nuclei was given. */
  url: string;
  request: string | null;
  response: string | null;
}

const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);
const obj = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : typeof v === "string" ? [v] : []);

/** Parse nuclei's JSON lines. Lines that are not JSON objects are ignored, not fatal. */
export function parseNucleiOutput(stdout: string): NucleiResult[] {
  const results: NucleiResult[] = [];
  for (const line of stdout.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{")) continue;
    let row: Record<string, unknown>;
    try {
      row = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      continue;
    }
    const templateId = str(row["template-id"]);
    const matchedAt = str(row["matched-at"]);
    if (!templateId || !matchedAt) continue;
    const info = obj(row.info);
    const classification = obj(info.classification);
    results.push({
      templateId,
      name: str(info.name) ?? templateId,
      severity: (str(info.severity) ?? "unknown").toLowerCase(),
      tags: strings(info.tags),
      description: str(info.description),
      remediation: str(info.remediation),
      references: strings(info.reference),
      cwe: strings(classification["cwe-id"]).map((id) => id.toUpperCase()),
      cve: strings(classification["cve-id"]).map((id) => id.toUpperCase()),
      cvssVector: str(classification["cvss-metrics"]),
      matcherName: str(row["matcher-name"]),
      extracted: strings(row["extracted-results"]),
      matchedAt: withoutPort(matchedAt),
      url: withoutPort(str(row.url) ?? matchedAt),
      request: str(row.request),
      response: str(row.response),
    });
  }
  return results;
}
