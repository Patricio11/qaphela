/**
 * schemathesis: generates requests from the target's OpenAPI specification and checks the
 * responses against it.
 *
 * It is read-only on every profile (Rule 7). Two settings make it so, and the orchestrator checks
 * the proxy log afterwards to prove it:
 *   - `--include-method GET` keeps only the GET operations
 *   - the `coverage` and `stateful` phases are left out: coverage sends PUT, POST, PATCH and DELETE
 *     to every path to see how unexpected methods are handled
 *
 * The run is deterministic, so the same target and specification give the same requests (Rule 8).
 */

export const SCHEMATHESIS_REPORT_MARKER = "==QAPHELA-ST-REPORT==";
export const SCHEMATHESIS_JUNIT_MARKER = "==QAPHELA-ST-JUNIT==";

/** Paths where an OpenAPI or Swagger document is commonly served. */
export const OPENAPI_WELL_KNOWN = [
  "openapi.json",
  "openapi.yaml",
  "swagger.json",
  "swagger/v1/swagger.json",
  "v3/api-docs",
  "v2/api-docs",
  "api-docs",
  "api-docs/swagger.json",
  "api-docs/swagger.yaml",
  "api/openapi.json",
  "api/swagger.json",
  "api/docs/openapi.json",
  "docs/openapi.json",
];

/** What a specification document looks like, for httpx to match on the response body. */
export const OPENAPI_BODY_PATTERN = `["']?(openapi|swagger)["']?\\s*:\\s*["']?[23]`;

export interface SchemathesisOptions {
  specUrl: string;
  /** The registered origin. Requests go here whatever `servers` the specification names. */
  origin: string;
  proxyUrl: string;
  maxSeconds?: number;
}

const SAFE = /^[A-Za-z0-9:/._~%?&=+@,;-]+$/;

export function schemathesisCommand(options: SchemathesisOptions): { entrypoint: string[]; cmd: string[] } {
  for (const value of [options.specUrl, options.origin, options.proxyUrl]) {
    if (!SAFE.test(value)) throw new Error("A URL holds characters that cannot be passed to schemathesis.");
  }
  const script = [
    "cd /tmp",
    // The proxy looks inside TLS with an authority made for this scan. Without its certificate every https request would fail.
    'printf "%s" "$QAPHELA_CA" > /tmp/ca.pem',
    [
      "schemathesis run",
      `'${options.specUrl}'`,
      `--origin '${options.origin}'`,
      `--proxy '${options.proxyUrl}'`,
      "--tls-verify /tmp/ca.pem",
      "--include-method GET",
      "--phases examples,fuzzing",
      "--checks not_a_server_error,status_code_conformance,content_type_conformance,response_schema_conformance",
      "--max-examples 40",
      "--generation-deterministic",
      "--rate-limit 20/s",
      "--request-timeout 10",
      `--max-time ${options.maxSeconds ?? 60}`,
      "--workers 1",
      "--report json,junit --report-json-path /tmp/st.json --report-junit-path /tmp/st.xml",
      ">&2",
    ].join(" "),
    "status=$?",
    `echo ${SCHEMATHESIS_REPORT_MARKER}`,
    "cat /tmp/st.json 2>/dev/null",
    `echo; echo ${SCHEMATHESIS_JUNIT_MARKER}`,
    "cat /tmp/st.xml 2>/dev/null",
    "exit $status",
  ].join("; ");
  return { entrypoint: ["sh", "-c"], cmd: [script] };
}

export interface SchemathesisFailure {
  /** `GET /api/items/{id}` */
  operation: string;
  /** schemathesis failure codes, e.g. ST101. */
  codes: string[];
  /** The failure as schemathesis wrote it, with the response excerpt and the curl line. */
  detail: string;
}

export interface SchemathesisReport {
  operationsTested: number;
  casesGenerated: number;
  /** Code to title, from the run summary: ST101 is "Server error". */
  titles: Record<string, string>;
  failures: SchemathesisFailure[];
  /** Problems with the run itself (the specification could not be loaded, and so on). */
  errors: string[];
}

const XML: Record<string, string> = { "&lt;": "<", "&gt;": ">", "&amp;": "&", "&quot;": '"', "&apos;": "'" };
const unescapeXml = (text: string) => text.replace(/&#(\d+);/g, (_m, code: string) => String.fromCharCode(Number(code))).replace(/&(lt|gt|amp|quot|apos);/g, (entity) => XML[entity] ?? entity);

const obj = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});

/** Parse what the schemathesis container printed. Null when there is no report after the marker. */
export function parseSchemathesisOutput(stdout: string): SchemathesisReport | null {
  const jsonAt = stdout.lastIndexOf(SCHEMATHESIS_REPORT_MARKER);
  const junitAt = stdout.lastIndexOf(SCHEMATHESIS_JUNIT_MARKER);
  if (jsonAt < 0 || junitAt < jsonAt) return null;
  let root: Record<string, unknown>;
  try {
    root = obj(JSON.parse(stdout.slice(jsonAt + SCHEMATHESIS_REPORT_MARKER.length, junitAt)));
  } catch {
    return null;
  }
  const titles: Record<string, string> = {};
  for (const raw of Array.isArray(root.failures) ? root.failures : []) {
    const failure = obj(raw);
    if (typeof failure.code === "string" && typeof failure.title === "string") titles[failure.code] = failure.title;
  }
  const errors: string[] = [];
  for (const raw of Array.isArray(root.errors) ? root.errors : []) {
    const error = obj(raw);
    errors.push(typeof raw === "string" ? raw : String(error.message ?? error.title ?? JSON.stringify(raw)).slice(0, 500));
  }

  const failures: SchemathesisFailure[] = [];
  const junit = stdout.slice(junitAt + SCHEMATHESIS_JUNIT_MARKER.length);
  // A passing test case is self-closing (`<testcase ... />`); only one with a body can hold a failure.
  const testcase = /<testcase\s+name="([^"]*)"[^>]*?(?:\/>|>([\s\S]*?)<\/testcase>)/g;
  for (let match = testcase.exec(junit); match; match = testcase.exec(junit)) {
    const body = match[2] ?? "";
    const failure = /<failure\b([^>]*)>([\s\S]*?)<\/failure>/.exec(body);
    if (!failure) continue;
    const message = /message="([^"]*)"/.exec(failure[1] ?? "")?.[1] ?? "";
    const detail = unescapeXml(failure[2] ?? "").trim();
    const codes = [...new Set(`${message} ${detail}`.match(/\bST\d{3}\b/g) ?? [])];
    failures.push({ operation: unescapeXml(match[1] ?? ""), codes, detail });
  }
  return {
    operationsTested: Number(obj(root.operations).tested) || 0,
    casesGenerated: Number(obj(root.test_cases).generated) || 0,
    titles,
    failures,
    errors,
  };
}
