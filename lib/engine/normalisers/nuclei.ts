import type { NucleiResult } from "@/lib/runners/nuclei";
import { inScope, type Scope } from "@/lib/scope";
import { fingerprint } from "../fingerprint";
import { cvesIn } from "../kev";
import { redactHttpMessage, redactSecrets } from "../redact";
import { PROXY_MARKER_HEADER } from "../sitemap";
import type { Category, Evidence, ObservationDraft, Severity } from "../types";

/**
 * nuclei results to observations. Pure: no clock, no database, no network.
 *
 * Severity is the template's own, stated as such. Confidence is medium: a template match is a
 * pattern match on a response, good evidence but not a second method.
 */

const TOOL = "nuclei";

/**
 * Templates that describe the stack, not a weakness, and that another tool already reports with
 * better evidence (httpx lists the technologies). Not stored.
 */
const NOT_FINDINGS = new Set(["tech-detect", "waf-detect", "fingerprinthub-web-fingerprints", "favicon-detect"]);

/** One template reports each missing header as its own result. They become a single finding. */
const MISSING_HEADERS = "http-missing-security-headers";

const SEVERITIES = new Set<Severity>(["info", "low", "medium", "high", "critical"]);

/** First match wins, so the specific classes come before the broad ones. */
const TAG_CATEGORY: [string[], Category][] = [
  [["xss"], "xss"],
  [["sqli", "rce", "lfi", "rfi", "ssti", "xxe", "injection", "cmdi", "traversal", "crlf", "deserialization"], "injection"],
  [["ssrf"], "ssrf"],
  [["auth-bypass", "unauth", "idor"], "access_control"],
  [["default-login", "login", "auth"], "auth"],
  [["cve", "kev", "vkev"], "deps"],
  [["ssl", "tls"], "tls"],
  [["headers", "cookie", "cors"], "headers"],
  [["keys", "token", "secret", "credentials"], "secrets"],
  [["exposure", "disclosure", "backup", "logs", "config", "files", "panel", "listing", "debug", "tech", "detect"], "info_leak"],
  [["misconfig", "takeover", "redirect"], "config"],
];

export function nucleiCategory(tags: string[]): Category {
  const lower = new Set(tags.map((tag) => tag.toLowerCase()));
  return TAG_CATEGORY.find(([names]) => names.some((name) => lower.has(name)))?.[1] ?? "other";
}

/** The URL a result is about. Some templates report only `host:port`; then the URL nuclei was given is used. */
function urlOf(result: NucleiResult): string {
  return /^https?:\/\//i.test(result.matchedAt) ? result.matchedAt : result.url;
}

const fromProxy = (result: NucleiResult) => (result.response ?? "").toLowerCase().includes(`${PROXY_MARKER_HEADER}:`);

function evidenceOf(result: NucleiResult): Evidence {
  if (!result.request && !result.response) {
    return { kind: "text", text: redactSecrets(`Matched at ${result.matchedAt}${result.extracted.length > 0 ? `\nExtracted: ${result.extracted.join(", ")}` : ""}`) };
  }
  const around = result.extracted[0];
  const response = redactHttpMessage(result.response ?? "", { maxBody: 1500, around });
  const highlight = around && around.length >= 3 ? response.split("\n").find((line) => line.includes(around)) : undefined;
  return { kind: "http", request: redactHttpMessage(result.request ?? `GET ${urlOf(result)}`, { maxBody: 800 }), response, ...(highlight ? { highlight } : {}) };
}

const GENERIC_FIX = "The template does not carry a fix. Read the references, and remove or restrict whatever it matched.";

export interface NucleiNormaliseResult {
  drafts: ObservationDraft[];
  /** Results dropped: out of scope, or answered by the proxy. */
  dropped: number;
}

export function normaliseNuclei(results: NucleiResult[], scope: Scope): NucleiNormaliseResult {
  const drafts: ObservationDraft[] = [];
  const missingHeaders: NucleiResult[] = [];
  const seen = new Set<string>();
  let dropped = 0;

  for (const result of results) {
    if (NOT_FINDINGS.has(result.templateId)) continue;
    const url = urlOf(result);
    if (!inScope(scope, url).allowed || fromProxy(result)) {
      dropped++;
      continue;
    }
    if (result.templateId === MISSING_HEADERS) {
      missingHeaders.push(result);
      continue;
    }
    const category = nucleiCategory(result.tags);
    // Identity is the template and the URL nuclei was given, not the URL that matched: a template that
    // tries several paths stops at its first hit, and which path that is changes from run to run.
    const given = /^https?:\/\//i.test(result.url) ? result.url : url;
    const fp = fingerprint({ kind: "url", category, ruleFamily: `nuclei:${result.templateId}`, url: given, param: result.matcherName ?? "" });
    if (seen.has(fp)) continue;
    seen.add(fp);

    const severity: Severity = SEVERITIES.has(result.severity as Severity) ? (result.severity as Severity) : "info";
    const reasons = [`The nuclei template \`${result.templateId}\` rates this ${result.severity}.`];
    if (!SEVERITIES.has(result.severity as Severity)) reasons.push("The template gives no usable severity, so it is recorded as Info.");
    if (result.cve.length > 0) reasons.push(`It is a check for ${result.cve.join(", ")}.`);
    const title = result.matcherName && !result.name.toLowerCase().includes(result.matcherName.toLowerCase()) ? `${result.name} (${result.matcherName})` : result.name;
    drafts.push({
      tool: TOOL,
      ruleId: `nuclei:${result.templateId}`,
      toolSeverity: result.severity,
      ...(result.cve.length > 0 ? { cves: cvesIn(result.cve) } : {}),
      fingerprint: fp,
      title,
      category,
      cwe: result.cwe[0] ?? null,
      severity,
      severityReasons: reasons,
      confidence: "medium",
      location: { kind: "url", value: url, method: "GET" },
      description: redactSecrets(
        [result.description?.trim() ?? `The nuclei template \`${result.templateId}\` matched.`, result.extracted.length > 0 ? `Extracted: ${result.extracted.slice(0, 5).join(", ")}` : ""]
          .filter((part) => part.length > 0)
          .join("\n\n"),
      ),
      remediation: result.remediation?.trim() || GENERIC_FIX,
      references: result.references.filter((reference) => /^https?:\/\//i.test(reference)).slice(0, 6),
      ...(result.cvssVector ? { cvssVector: result.cvssVector } : {}),
      evidence: evidenceOf(result),
    });
  }

  const firstMissing = missingHeaders[0];
  if (firstMissing) {
    const names = [...new Set(missingHeaders.map((r) => r.matcherName).filter((n): n is string => n !== null))].sort();
    const url = urlOf(firstMissing);
    drafts.push({
      tool: TOOL,
      ruleId: `nuclei:${MISSING_HEADERS}`,
      toolSeverity: firstMissing.severity,
      fingerprint: fingerprint({ kind: "url", category: "headers", ruleFamily: `nuclei:${MISSING_HEADERS}`, url: "/", method: "ANY" }),
      title: "Recommended security headers are not set",
      category: "headers",
      cwe: null,
      severity: "info",
      severityReasons: ["Info: each header is hardening. The ones that matter most (Content-Security-Policy, anti-clickjacking) are also reported on their own by ZAP, with their own severity."],
      confidence: "high",
      location: { kind: "url", value: url, method: "GET" },
      description: `The response from this URL does not set: ${names.join(", ")}.`,
      remediation:
        "Set the headers that fit the application. Start with Content-Security-Policy, X-Content-Type-Options: nosniff, Referrer-Policy and, over HTTPS, Strict-Transport-Security. The cross-origin headers matter only if the application embeds or is embedded by other origins.",
      references: ["https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"],
      evidence: evidenceOf(firstMissing),
    });
  }

  return { drafts, dropped };
}
