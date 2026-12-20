import type { TestsslEntry } from "@/lib/runners/testssl";
import { fingerprint } from "../fingerprint";
import { cvesIn } from "../kev";
import type { ObservationDraft, Severity } from "../types";

/**
 * testssl.sh entries to observations. Pure: no clock, no database, no network.
 *
 * testssl reports about 180 lines for one host, most of them "OK". Only lines it rates LOW or
 * above become findings, and the per-cipher lines are left out: the cipher list findings already
 * say which families are offered.
 *
 * One rubric change, with the reason written on the finding: on a local address a certificate
 * that no browser trusts is how development works, so certificate identity lines are Info there.
 */

const TOOL = "testssl";

const LEVEL: Record<string, Severity> = { LOW: "low", MEDIUM: "medium", HIGH: "high", CRITICAL: "critical" };
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "host.docker.internal"]);

/**
 * Lines that repeat or summarise other lines. The dates of a certificate are among them: the line
 * about its expiry says what matters of them, and a date in a title would change with every renewal.
 */
const SKIP = [/^cipher-/, /^cipher_order/, /^cipherorder_/, /^overall_grade$/, /^(intermediate_)?cert_notAfter$/, /^(intermediate_)?cert_notBefore$/, /^FS_/, /^security_headers$/, /^clientsimulation-/, /^scanTime$/];

/**
 * testssl numbers a line when there is more than one certificate: `intermediate_cert_expiration <#1>`
 * for the first certificate of the chain above the server's own, `cert_trust <cert#2>` for the second
 * certificate of the server. The check is the name without the number. The number stays in the rule
 * and in the identity of the finding, so two certificates are two findings.
 */
const NUMBERED = /\s*<(?:cert)?#(\d+)>$/;
export function checkOf(id: string): { check: string; number: number | null } {
  const numbered = NUMBERED.exec(id);
  return numbered ? { check: id.slice(0, numbered.index), number: Number(numbered[1]) } : { check: id, number: null };
}

const TITLES: Record<string, string> = {
  SSLv2: "SSL 2.0 is offered",
  SSLv3: "SSL 3.0 is offered",
  TLS1: "TLS 1.0 is offered",
  TLS1_1: "TLS 1.1 is offered",
  TLS1_3: "TLS 1.3 is not offered",
  cipherlist_NULL: "Cipher suites with no encryption are offered",
  cipherlist_aNULL: "Cipher suites with no authentication are offered",
  cipherlist_EXPORT: "Export-grade cipher suites are offered",
  cipherlist_LOW: "Weak cipher suites are offered",
  cipherlist_3DES_IDEA: "3DES or IDEA cipher suites are offered",
  cipherlist_OBSOLETED: "Obsolete CBC cipher suites are offered",
  cert_chain_of_trust: "The certificate chain is not trusted",
  cert_trust: "The certificate does not properly match the host name",
  cert_trust_wildcard: "The certificate matches the host name only through a wildcard",
  intermediate_cert_expiration: "A certificate of the chain is expired or close to expiry",
  intermediate_cert_badOCSP: "A certificate of the chain has a bad revocation answer",
  cert_subjectAltName: "The certificate has no subject alternative name",
  cert_expirationStatus: "The certificate is expired or close to expiry",
  cert_revocation: "The certificate gives no way to check revocation",
  cert_signatureAlgorithm: "The certificate uses a weak signature algorithm",
  cert_keySize: "The certificate key is too small",
  HSTS: "Strict-Transport-Security is not sent",
  heartbleed: "Heartbleed",
  CCS: "OpenSSL CCS injection",
  ticketbleed: "Ticketbleed",
  ROBOT: "ROBOT (Bleichenbacher oracle)",
  secure_renego: "Secure renegotiation is not supported",
  secure_client_renego: "Client-initiated renegotiation is allowed",
  CRIME_TLS: "CRIME (TLS compression)",
  BREACH: "BREACH (HTTP compression)",
  POODLE_SSL: "POODLE (SSL 3.0)",
  fallback_SCSV: "TLS_FALLBACK_SCSV is not supported",
  SWEET32: "SWEET32 (64-bit block ciphers)",
  FREAK: "FREAK (export RSA)",
  DROWN: "DROWN (SSL 2.0)",
  LOGJAM: "LOGJAM (weak Diffie-Hellman)",
  "LOGJAM-common_primes": "LOGJAM (common Diffie-Hellman primes)",
  BEAST: "BEAST (CBC ciphers in TLS 1.0)",
  BEAST_CBC_TLS1: "CBC cipher suites are offered with TLS 1.0 (BEAST)",
  LUCKY13: "LUCKY13 (CBC cipher suites)",
  winshock: "Winshock",
  RC4: "RC4 cipher suites are offered",
};

function fixFor(id: string): string {
  if (/^(SSLv|TLS1)/.test(id) && id !== "TLS1_3") return "Turn off SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 in the web server or load balancer. Offer TLS 1.2 and TLS 1.3 only.";
  if (id === "TLS1_3") return "Enable TLS 1.3 in the web server or load balancer, alongside TLS 1.2.";
  if (/^(cipherlist_|RC4|SWEET32|BEAST|LUCKY13|FREAK|LOGJAM)/.test(id)) return "Restrict the cipher suites to modern AEAD suites (AES-GCM, ChaCha20-Poly1305) with forward secrecy. The Mozilla configuration generator gives a tested list for each server.";
  if (/^intermediate_cert_/.test(id)) return "Serve the chain that the authority gives with the certificate today. A certificate of the chain that has expired or is about to is replaced by the authority, and the server has to be given the new one.";
  if (/^cert_/.test(id)) return "Install a certificate issued by a trusted authority for this exact host name, with a subject alternative name, and renew it before it expires.";
  if (id === "HSTS") return "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on every HTTPS response once the whole site works over HTTPS.";
  return "Update the TLS library and the web server to a supported version, and turn off the protocol or feature this line names.";
}

const REFERENCES = ["https://ssl-config.mozilla.org/", "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"];

export function normaliseTestssl(entries: TestsslEntry[], target: { host: string; port: number; local?: boolean }): ObservationDraft[] {
  const drafts: ObservationDraft[] = [];
  const local = target.local === true || LOCAL_HOSTS.has(target.host.toLowerCase());

  for (const entry of entries) {
    const level = LEVEL[entry.severity];
    const { check, number } = checkOf(entry.id);
    if (!level || SKIP.some((pattern) => pattern.test(check))) continue;

    let severity = level;
    const reasons = [`testssl.sh rates this ${entry.severity}.`];
    if (local && /^(intermediate_)?cert_/.test(check)) {
      severity = "info";
      reasons.push("Recorded as Info: this is a local address, where a self-signed or short-lived certificate is normal. On a public host the same line keeps testssl's rating.");
    }
    const known = TITLES[check];
    // A text testssl wrote goes into a title only as words: no date and no number that changes from scan to scan.
    const said = entry.finding.replace(/\d{4}-\d{2}-\d{2}( \d{2}:\d{2})?/g, "a date").slice(0, 80);
    drafts.push({
      tool: TOOL,
      ruleId: `testssl:${entry.id}`,
      toolSeverity: entry.severity,
      ...(entry.cve ? { cves: cvesIn([entry.cve]) } : {}),
      fingerprint: fingerprint({ kind: "host", category: "tls", ruleFamily: `testssl:${entry.id}`, host: target.host, port: target.port, protocol: "tls" }),
      title: `${known ?? `TLS check ${check}: ${said}`}${number !== null && number > 1 ? ` (certificate ${number})` : ""}`,
      category: "tls",
      cwe: entry.cwe?.split(/\s+/)[0] ?? null,
      severity,
      severityReasons: reasons,
      confidence: "high",
      location: { kind: "host", value: target.host, port: target.port, protocol: "tls" },
      description: `testssl.sh check \`${entry.id}\` on ${target.host}:${target.port} reported: ${entry.finding}${entry.cve ? ` (${entry.cve})` : ""}`,
      remediation: fixFor(check),
      references: REFERENCES,
      evidence: { kind: "text", text: `${entry.id}: ${entry.finding}${entry.cve ? `\n${entry.cve}` : ""}` },
    });
  }
  return drafts;
}

/** Lines where testssl says the test itself had a problem. Shown in the step log, never as findings. */
export function testsslProblems(entries: TestsslEntry[]): { fatal: string[]; warnings: string[] } {
  return {
    fatal: entries.filter((e) => e.severity === "FATAL").map((e) => e.finding),
    warnings: entries.filter((e) => e.severity === "WARN" && e.id !== "engine_problem" && e.id !== "scanTime").map((e) => `${e.id}: ${e.finding}`),
  };
}
