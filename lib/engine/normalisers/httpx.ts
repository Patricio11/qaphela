import type { HttpxResult } from "@/lib/runners/httpx";
import { fingerprint } from "../fingerprint";
import { redactHeaderValue } from "../redact";
import type { Evidence, ObservationDraft } from "../types";

/**
 * httpx results to observations. Pure: no clock, no database, no network.
 *
 * httpx is a recon tool, so what it supports is modest and stated modestly:
 *   - the technology stack can be read from responses            info
 *   - a header names the framework (X-Powered-By)                info, or low with a version
 *   - the Server header gives an exact version                   low
 *   - the target is served over plain HTTP on a non-local host   medium
 *
 * Severity here is our rubric, with the reason written down. httpx itself assigns none.
 */

const TOOL = "httpx";
const VERSION = /\d+\.\d+/;
/** Names that mean "this machine". Plain HTTP there is how local development works, not a finding. */
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]", "host.docker.internal"]);

const MDN_SERVER = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Server";
const OWASP_FINGERPRINT =
  "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server";
const OWASP_TLS = "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html";

function httpEvidence(result: HttpxResult, url: string, highlightHeader?: string): Evidence {
  const headerLines = Object.entries(result.headers)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, value]) => `${name}: ${redactHeaderValue(name, value)}`);
  const highlight = highlightHeader ? headerLines.find((line) => line.startsWith(`${highlightHeader}:`)) : undefined;
  return {
    kind: "http",
    request: `GET ${url}`,
    response: [`HTTP ${result.statusCode ?? "?"}`, ...headerLines].join("\n"),
    ...(highlight ? { highlight } : {}),
  };
}

/** "Nginx:1.18.0" as httpx reports it, to "Nginx 1.18.0". */
const techName = (tech: string) => tech.replace(":", " ");

/** `localNames`: hosts with no real network in between, beside localhost. */
export function normaliseHttpx(results: HttpxResult[], localNames: string[] = []): ObservationDraft[] {
  const drafts: ObservationDraft[] = [];

  for (const result of results) {
    if (result.failed || result.statusCode === null) continue;
    const url = result.finalUrl ?? result.url;
    const location = { kind: "url", value: url, method: "GET" } as const;

    if (result.technologies.length > 0) {
      const names = [...result.technologies].sort().map(techName);
      drafts.push({
        tool: TOOL,
        ruleId: "httpx:tech-detect",
        toolSeverity: null,
        fingerprint: fingerprint({ kind: "url", category: "info_leak", ruleFamily: "tech-fingerprint", url }),
        title: "Technology stack can be identified from responses",
        category: "info_leak",
        cwe: null,
        severity: "info",
        severityReasons: ["An observation, not a flaw: knowing the stack only helps an attacker choose what to try."],
        confidence: "medium",
        location,
        description: `Responses from this URL identify the software behind it: ${names.join(", ")}. Detection is by pattern matching on headers and content, so an entry can be wrong.`,
        remediation:
          "No action is required. If you prefer not to advertise the stack, remove identifying headers such as Server and X-Powered-By.",
        references: [OWASP_FINGERPRINT],
        evidence: { kind: "text", text: `Detected: ${names.join(", ")}` },
      });
    }

    const server = result.headers["server"];
    if (server && VERSION.test(server)) {
      drafts.push({
        tool: TOOL,
        ruleId: "httpx:server-header",
        toolSeverity: null,
        fingerprint: fingerprint({ kind: "url", category: "info_leak", ruleFamily: "version-disclosure", url, param: "server" }),
        title: "Server header discloses the exact software version",
        category: "info_leak",
        cwe: "CWE-200",
        severity: "low",
        severityReasons: ["Low: the version is not a flaw itself, but it tells an attacker exactly which known issues to look up."],
        confidence: "high",
        location: { ...location, param: "server" },
        description: `The response carries \`Server: ${server}\`. Anyone can read the exact version of the web server without authentication.`,
        remediation:
          "Configure the web server to send a generic Server header or none (for example `server_tokens off;` in nginx, `ServerTokens Prod` in Apache), and keep the server itself up to date.",
        references: [MDN_SERVER, OWASP_FINGERPRINT],
        evidence: httpEvidence(result, url, "server"),
      });
    }

    const poweredBy = result.headers["x-powered-by"];
    if (poweredBy) {
      const versioned = VERSION.test(poweredBy);
      drafts.push({
        tool: TOOL,
        ruleId: "httpx:x-powered-by",
        toolSeverity: null,
        fingerprint: fingerprint({ kind: "url", category: "info_leak", ruleFamily: "version-disclosure", url, param: "x-powered-by" }),
        title: versioned ? "X-Powered-By header discloses the framework and its version" : "X-Powered-By header names the framework",
        category: "info_leak",
        cwe: "CWE-200",
        severity: versioned ? "low" : "info",
        severityReasons: [
          versioned
            ? "Low: the exact framework version tells an attacker which known issues to look up."
            : "Info: the framework is named without a version. Hardening, not a flaw.",
        ],
        confidence: "high",
        location: { ...location, param: "x-powered-by" },
        description: `The response carries \`X-Powered-By: ${poweredBy}\`. The header serves no purpose for a browser and tells every visitor what the application is built with.`,
        remediation:
          "Turn the header off. In Next.js set `poweredByHeader: false` in next.config. In Express call `app.disable('x-powered-by')`. In PHP set `expose_php = Off`.",
        references: [OWASP_FINGERPRINT],
        evidence: httpEvidence(result, url, "x-powered-by"),
      });
    }

    let parsed: URL | null = null;
    try {
      parsed = new URL(url);
    } catch {
      parsed = null;
    }
    if (parsed && parsed.protocol === "http:" && !LOCAL_HOSTS.has(parsed.hostname.toLowerCase()) && !localNames.includes(parsed.hostname.toLowerCase())) {
      drafts.push({
        tool: TOOL,
        ruleId: "httpx:plain-http",
        toolSeverity: null,
        // Host-level: one finding for the origin, however many of its URLs were probed.
        fingerprint: fingerprint({ kind: "host", category: "tls", ruleFamily: "plain-http", host: parsed.hostname, port: Number(parsed.port || 80), protocol: "http" }),
        title: "The application is served over unencrypted HTTP",
        category: "tls",
        cwe: "CWE-319",
        severity: "medium",
        severityReasons: [
          "Medium: anyone on the network path can read or change the traffic, including session cookies and passwords.",
          "Not reported for localhost, where plain HTTP is normal during development.",
        ],
        confidence: "high",
        location: { kind: "host", value: parsed.hostname, port: Number(parsed.port || 80), protocol: "http" },
        description: `${parsed.origin} answered a plain HTTP request with status ${result.statusCode} instead of redirecting to HTTPS.`,
        remediation:
          "Serve the application over HTTPS only: redirect every HTTP request to HTTPS and send a Strict-Transport-Security header. If this address is an internal development host, mark the finding as accepted with a note.",
        references: [OWASP_TLS],
        evidence: httpEvidence(result, url),
      });
    }
  }

  return drafts;
}
