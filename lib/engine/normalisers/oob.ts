import type { OobHit } from "@/lib/runners/oob";
import { fingerprint } from "../fingerprint";
import type { ObservationDraft } from "../types";

/**
 * Out-of-band callbacks to observations. Pure: no clock, no database, no network.
 *
 * A hit is as strong as dynamic evidence gets: the target's server made a request to an address
 * only this scan knew. So confidence is high. Severity is High, not Critical: the probe proves the
 * server can be made to fetch a URL, not what an attacker could reach or read with it.
 */

const TOOL = "oob";

export function normaliseOob(hits: OobHit[]): ObservationDraft[] {
  return hits.map(({ probe, callback }) => {
    const { url, param } = probe.candidate;
    const received = `${callback.method} ${callback.path} from ${callback.remote || "unknown"}${callback.userAgent ? ` (user agent: ${callback.userAgent})` : ""}`;
    return {
      tool: TOOL,
      ruleId: "oob:ssrf-callback",
      toolSeverity: null,
      fingerprint: fingerprint({ kind: "url", category: "ssrf", ruleFamily: "ssrf", url, method: "GET", param }),
      title: `The server fetches a URL supplied in the parameter ${param}`,
      category: "ssrf",
      cwe: "CWE-918",
      severity: "high",
      severityReasons: [
        "High: the server made a request to an address this scan chose. An attacker can point it at services only the server can reach, such as internal APIs or a cloud metadata endpoint.",
        "Not Critical: the probe proves the fetch, not what can be read through it.",
      ],
      confidence: "high",
      location: { kind: "url", value: url, method: "GET", param },
      description: `Qaphela requested this URL with the parameter \`${param}\` set to the address of its own out-of-band listener, and the listener then received a request carrying the same random token. The request to the listener came from the target's server, not from the scanner. The listener runs on this machine for the length of the scan; nothing was sent to a third party.`,
      remediation:
        "Do not fetch a URL taken from a request. If the feature needs it, accept only an allowlist of hosts, resolve the name once and refuse private, loopback and link-local addresses, do not follow redirects, and make the request from a network that cannot reach internal services.",
      references: ["https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html", "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/"],
      evidence: {
        kind: "http",
        request: `GET ${probe.url}`,
        response: `Callback received by the out-of-band listener at ${callback.at}:\n${received}`,
        highlight: received,
      },
    };
  });
}
