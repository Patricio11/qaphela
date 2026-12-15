/**
 * nuclei (ProjectDiscovery): template-based checks for known CVEs, misconfigurations and exposures.
 * The templates are baked into our own image (scanner-images/nuclei), pinned by version.
 *
 * What is never run, on any profile (Rule 7, and "no target data to a third party"):
 *   - `dos`, `fuzz`, `bruteforce`, `default-login`, `osint`, `local` tagged templates
 *   - anything that is not plain HTTP (it could not go through the egress proxy)
 *   - interactsh, the hosted out-of-band service (`-no-interactsh`)
 *
 *   - any template that sends PUT, DELETE, PATCH or another method that overwrites or deletes
 *
 * Which templates a profile runs is a list file written when the image is built, where every
 * template is sorted by the request methods it sends (scanner-images/nuclei/classify.awk):
 *   Standard  exposure, misconfiguration and takeover templates plus the CVE templates for
 *             vulnerabilities known to be exploited; only those whose every request is GET, HEAD
 *             or OPTIONS; nothing tagged `intrusive`. Product panel and technology detection is
 *             left to Deep, to keep what the default scan sends small.
 *   Deep      the whole HTTP set, `intrusive` included, limited to GET, HEAD, OPTIONS and POST
 */

const TEMPLATES = "/opt/nuclei-templates";

export const NUCLEI_NEVER_TAGS = ["dos", "fuzz", "bruteforce", "default-login", "osint", "local"];

/** Written when the image is built. See the Dockerfile for what each holds. */
export const NUCLEI_TEMPLATE_LISTS = { standard: `${TEMPLATES}/standard.txt`, deep: `${TEMPLATES}/deep.txt` };

export interface NucleiOptions {
  urls: string[];
  proxyUrl: string;
  /** True on the Deep profile: the whole HTTP template set, intrusive templates included. */
  intrusive: boolean;
  rateLimit?: number;
}

export function nucleiCommand(options: NucleiOptions): string[] {
  const args = [
    "-proxy",
    options.proxyUrl,
    "-templates",
    options.intrusive ? NUCLEI_TEMPLATE_LISTS.deep : NUCLEI_TEMPLATE_LISTS.standard,
    "-type",
    "http",
    "-exclude-tags",
    [...NUCLEI_NEVER_TAGS, ...(options.intrusive ? [] : ["intrusive"])].join(","),
    "-jsonl",
    "-silent",
    "-no-color",
    "-disable-update-check",
    "-no-interactsh",
    "-omit-template",
    "-rate-limit",
    String(options.rateLimit ?? 100),
    "-concurrency",
    "50",
    "-timeout",
    "8",
    "-retries",
    "0",
    // One target: never give up on it because other templates met errors.
    "-max-host-error",
    "100000",
  ];
  for (const url of options.urls) args.push("-u", url);
  return args;
}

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
      matchedAt,
      url: str(row.url) ?? matchedAt,
      request: str(row.request),
      response: str(row.response),
    });
  }
  return results;
}
