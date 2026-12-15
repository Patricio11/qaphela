/**
 * testssl.sh: the TLS and certificate report. It speaks raw TCP, so it cannot use the HTTP proxy.
 * It is pointed at the egress proxy's scoped TCP relay instead: `--ip` is the proxy's address on
 * the scan network, and the port is the target's own port, which the relay pipes to the one
 * registered host that has it. The host name in the URL stays the registered one, so the
 * certificate is checked against the right name.
 */

export const TESTSSL_REPORT_MARKER = "==QAPHELA-TESTSSL-REPORT==";

export interface TestsslOptions {
  /** The https URL to test: scheme, host and port. */
  url: string;
  /** The egress proxy's address on the scan network. */
  relayIp: string;
}

/** The container's command. The JSON report is printed after a marker; the tool's own text goes to stderr and so to the step log. */
export function testsslCommand(options: TestsslOptions): { entrypoint: string[]; cmd: string[] } {
  if (!/^[0-9a-f.:]+$/i.test(options.relayIp)) throw new Error("The relay address is not an IP address.");
  const url = new URL(options.url);
  if (url.protocol !== "https:") throw new Error("testssl.sh is only run against an https URL.");
  const target = `https://${url.host}/`;
  if (/['\s]/.test(target)) throw new Error("The target URL cannot be passed to testssl.sh.");
  const script = [
    "cd /tmp",
    [
      "testssl.sh --quiet --color 0 --warnings off",
      `--ip ${options.relayIp}`,
      // No DNS: the name is the registered one and the address is the relay's.
      "--nodns none",
      "--connect-timeout 10 --openssl-timeout 10",
      "--jsonfile /tmp/testssl.json",
      `'${target}' >&2`,
    ].join(" "),
    "status=$?",
    `echo ${TESTSSL_REPORT_MARKER}`,
    "cat /tmp/testssl.json 2>/dev/null",
    "exit $status",
  ].join("; ");
  return { entrypoint: ["sh", "-c"], cmd: [script] };
}

export interface TestsslEntry {
  id: string;
  /** OK, INFO, LOW, MEDIUM, HIGH, CRITICAL, or WARN and FATAL for problems with the test itself. */
  severity: string;
  finding: string;
  cve: string | null;
  cwe: string | null;
}

/** Parse what the testssl container printed. Null when there is no report after the marker. */
export function parseTestsslOutput(stdout: string): TestsslEntry[] | null {
  const at = stdout.lastIndexOf(TESTSSL_REPORT_MARKER);
  if (at < 0) return null;
  let rows: unknown;
  try {
    rows = JSON.parse(stdout.slice(at + TESTSSL_REPORT_MARKER.length));
  } catch {
    return null;
  }
  if (!Array.isArray(rows)) return null;
  const entries: TestsslEntry[] = [];
  for (const raw of rows) {
    if (!raw || typeof raw !== "object") continue;
    const row = raw as Record<string, unknown>;
    if (typeof row.id !== "string" || typeof row.severity !== "string") continue;
    entries.push({
      id: row.id,
      severity: row.severity.toUpperCase(),
      finding: typeof row.finding === "string" ? row.finding : "",
      cve: typeof row.cve === "string" && row.cve.length > 0 ? row.cve : null,
      cwe: typeof row.cwe === "string" && row.cwe.length > 0 ? row.cwe : null,
    });
  }
  return entries;
}
