import type { ZapAlert, ZapInstance } from "@/lib/runners/zap";
import { inScope, type Scope } from "@/lib/scope";
import { fingerprint, routeTemplate } from "../fingerprint";
import { cvesIn } from "../kev";
import { redactHttpMessage, redactSecrets } from "../redact";
import { isSaId } from "../sensitive";
import { PROXY_MARKER_HEADER } from "../sitemap";
import type { Category, Confidence, Evidence, ObservationDraft, Severity } from "../types";

/**
 * ZAP alerts to observations. Pure: no clock, no database, no network.
 *
 * Two shapes of alert, two shapes of finding:
 *   - A passive alert (a missing header, a cookie flag) is true of the whole site. ZAP reports it
 *     once per URL; here it becomes ONE finding, with one URL as the example and the count said
 *     in words. Forty rows saying "no CSP" are noise.
 *   - An active alert (ZAP sent an attack and the response gave the flaw away) belongs to one
 *     endpoint and parameter. Each is its own finding.
 *
 * Severity starts from ZAP's risk and is only ever lowered, with the reason written down.
 */

const TOOL = "zap";

/** Alerts that describe the scan and not the target, or that name no weakness. Not stored. */
const NOT_FINDINGS = new Set([
  10109, // Modern Web Application
  10112, // Session Management Response Identified
  10049, // Storable and Cacheable Content / Non-Storable Content
  10050, // Retrieved from Cache
  10104, // User Agent Fuzzer
  10096, // Timestamp Disclosure: any number of ten digits in the right range. It took account numbers for times, and a real time gives nothing away.
]);

/** ZAP rates these High from a version string in a header. That is a lead, not a proven flaw. */
const BANNER_BASED = new Set([20020, 10004]);

const RISK: Severity[] = ["info", "low", "medium", "high"];
const RISK_WORD = ["Informational", "Low", "Medium", "High"];

const CWE_CATEGORY: [number[], Category][] = [
  [[79, 80, 83], "xss"],
  [[89, 78, 77, 94, 95, 90, 91, 97, 643, 917, 1336, 611, 776, 22, 23, 98, 113, 134, 564], "injection"],
  [[918], "ssrf"],
  [[352, 287, 384, 613, 307, 522, 620], "auth"],
  [[264, 284, 285, 639, 862, 863, 425], "access_control"],
  [[693, 1021, 1004, 614, 1275, 565, 523, 942, 346], "headers"],
  [[311, 319, 326, 327, 295, 757], "tls"],
  [[1395, 1104, 937], "deps"],
  [[798, 312, 540], "secrets"],
  [[200, 201, 209, 497, 538, 615, 541, 530, 548, 532, 359, 525, 524], "info_leak"],
  [[16, 829, 15, 436, 444, 1022, 601], "config"],
];

/**
 * The category that goes into the identity of a finding (`fingerprint`). This table is closed: a
 * weakness that is moved in it, or added to it, gets a new identity, and every stored finding of it
 * would be a finding nobody has seen again beside a new one. A better category goes into `SHOWN_AS`.
 */
export function zapCategory(cwe: number | null): Category {
  if (cwe === null) return "other";
  return CWE_CATEGORY.find(([ids]) => ids.includes(cwe))?.[1] ?? "other";
}

/**
 * Weaknesses that the table above leaves in "other", with the category a finding of them is shown
 * under. Found in stored scans: ZAP's error disclosure rules, its session id in an address and its
 * missing Content-Type. The identity of the finding does not change.
 */
const SHOWN_AS: [number[], Category][] = [
  // An error message, a stack trace or debug output that says how the server is built.
  [[550, 1295, 215, 210, 211, 756], "info_leak"],
  // A session id where it is logged, kept in history and sent on in a Referer.
  [[598], "auth"],
  // A header that says what an answer is, missing or not to be relied on.
  [[345], "headers"],
];

/** The category a finding of this weakness is shown under. */
export function zapShownCategory(cwe: number | null): Category {
  const identity = zapCategory(cwe);
  if (identity !== "other" || cwe === null) return identity;
  return SHOWN_AS.find(([ids]) => ids.includes(cwe))?.[1] ?? "other";
}

function confidenceOf(alert: ZapAlert): Confidence {
  if (alert.confidence >= 3) return "high";
  return alert.confidence === 2 ? "medium" : "low";
}

/** ZAP rule 3, "Session ID in URL Rewrite". */
const SESSION_IN_URL = 3;
/** Engine.IO (the transport under socket.io) puts its connection id in the query string as `sid`, by design. */
const isEngineIoSid = (instance: ZapInstance) => instance.param.toLowerCase() === "sid" && /\/(socket|engine)\.io\//i.test(instance.uri);

/** ZAP rule 10062, "PII Disclosure", which looks for card numbers. */
const CARD_SEEN = 10062;
/**
 * A South African identity number has the check digit of a card, and one of somebody born in 1967 starts as a
 * Maestro card does. ZAP then reports a leaked card, High and sure. What a visitor is handed of identity
 * numbers is for the check `exposure` (lib/runners/exposure.ts), which knows the one from the other.
 */
const isIdentityNumber = (alert: ZapAlert, instance: ZapInstance) => alert.pluginId === CARD_SEEN && isSaId(instance.evidence.replace(/[ -]/g, ""));

function severityOf(alert: ZapAlert, instance: ZapInstance): { severity: Severity; reasons: string[] } {
  const risk = Math.min(Math.max(alert.risk, 0), 3);
  let severity = RISK[risk] ?? "info";
  const reasons = [`ZAP rates this ${RISK_WORD[risk]} (rule ${alert.alertRef}).`];
  if (BANNER_BASED.has(alert.pluginId) && severity === "high") {
    severity = "medium";
    reasons.push(
      "Lowered to Medium: it rests only on a version number in a response header. Distributions often fix issues without changing that number, so check the installed version before treating this as proven.",
    );
  }
  if (alert.pluginId === SESSION_IN_URL && isEngineIoSid(instance)) {
    severity = "info";
    reasons.push(
      "Lowered to Info: on this path `sid` is the socket.io (Engine.IO) connection id, which that protocol carries in the URL by design. It names one transport connection, not a login session. Check that the application does not also use it to decide who the user is.",
    );
  }
  return { severity, reasons };
}

function evidenceOf(instance: ZapInstance): Evidence {
  const request = redactHttpMessage(`${instance.requestHeader}${instance.requestBody}`, { maxBody: 800 });
  const response = redactHttpMessage(`${instance.responseHeader}${instance.responseBody}`, { maxBody: 1500, around: instance.evidence || undefined });
  const needle = redactSecrets(instance.evidence);
  const highlight = needle.length >= 3 ? response.split("\n").find((line) => line.includes(needle)) : undefined;
  return { kind: "http", request, response, ...(highlight ? { highlight } : {}) };
}

/** True when the response ZAP recorded was written by the egress proxy, not by the target. */
function fromProxy(instance: ZapInstance): boolean {
  return instance.responseHeader.toLowerCase().includes(`${PROXY_MARKER_HEADER}:`);
}

const clip = (text: string, max: number) => (text.length > max ? `${text.slice(0, max).trimEnd()} [...]` : text);

function draft(alert: ZapAlert, instance: ZapInstance, fp: string, extraDescription: string): ObservationDraft {
  const category = zapShownCategory(alert.cwe);
  const { severity, reasons } = severityOf(alert, instance);
  const other = instance.otherInfo.trim();
  // The CVE numbers ZAP itself names for this alert: in its name, its text, its references, or what it adds
  // for this instance (the list a version in a header stands for). They are what the finding is looked up by.
  const cves = cvesIn([alert.name, alert.description, other, ...alert.references]);
  return {
    tool: TOOL,
    ruleId: `zap:${alert.alertRef}`,
    toolSeverity: RISK_WORD[Math.min(Math.max(alert.risk, 0), 3)] ?? null,
    fingerprint: fp,
    title: alert.name,
    category,
    cwe: alert.cwe ? `CWE-${alert.cwe}` : null,
    severity,
    severityReasons: reasons,
    confidence: confidenceOf(alert),
    location: { kind: "url", value: instance.uri, method: instance.method, ...(instance.param ? { param: instance.param } : {}) },
    description: redactSecrets([alert.description, other ? clip(other, 700) : "", extraDescription].filter((part) => part.length > 0).join("\n\n")),
    remediation: alert.solution || "ZAP gives no fix for this rule. See the references.",
    references: alert.references.slice(0, 6),
    evidence: evidenceOf(instance),
    ...(cves.length > 0 ? { cves } : {}),
    // The CVE numbers are those of the version, not of anything that was seen: they list the finding and do not raise it.
    ...(BANNER_BASED.has(alert.pluginId) ? { restsOn: "version" as const } : {}),
  };
}

export interface ZapNormaliseResult {
  drafts: ObservationDraft[];
  /** Alert instances dropped: out of scope, or answered by the proxy. */
  dropped: number;
}

export function normaliseZap(alerts: ZapAlert[], scope: Scope): ZapNormaliseResult {
  const drafts: ObservationDraft[] = [];
  let dropped = 0;

  for (const alert of alerts) {
    if (NOT_FINDINGS.has(alert.pluginId) || alert.confidence === 0) continue;
    const instances = alert.instances.filter((instance) => {
      const keep = inScope(scope, instance.uri).allowed && !fromProxy(instance);
      if (!keep) dropped++;
      return keep && !isIdentityNumber(alert, instance);
    });
    const first = instances[0];
    if (!first) continue;
    const category = zapCategory(alert.cwe);
    const family = `zap:${alert.pluginId}`;

    if (instances.some((instance) => instance.attack !== "")) {
      // Active: one finding per endpoint and parameter.
      const seen = new Set<string>();
      for (const instance of instances) {
        const key = `${instance.method} ${routeTemplate(instance.uri)} ${instance.param}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const sent = instance.attack ? `ZAP sent \`${clip(instance.attack, 200)}\`${instance.param ? ` in the parameter \`${instance.param}\`` : ""}, and the response gave the flaw away.` : "";
        drafts.push(draft(alert, instance, fingerprint({ kind: "url", category, ruleFamily: family, url: instance.uri, method: instance.method, param: instance.param }), sent));
      }
    } else {
      // Passive: one finding for the site. The parameter (a header or cookie name) is part of the
      // identity when every instance agrees on it, so two different cookies are two findings.
      const param = instances.every((instance) => instance.param === first.param) ? first.param : "";
      const seenOn = Math.max(alert.count, instances.length);
      const where = seenOn > 1 ? `Seen on ${seenOn} URLs in this scan. One is shown as the example.` : "";
      drafts.push(draft(alert, first, fingerprint({ kind: "url", category, ruleFamily: family, url: "/", method: "ANY", param }), where));
    }
  }
  return { drafts, dropped };
}
