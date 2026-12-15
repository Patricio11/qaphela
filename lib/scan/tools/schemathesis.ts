import { IMAGES } from "@/lib/docker/images";
import { normaliseSchemathesis } from "@/lib/engine/normalisers/schemathesis";
import { PROXY_MARKER_HEADER } from "@/lib/engine/sitemap";
import { httpxCommand, parseHttpxOutput } from "@/lib/runners/httpx";
import { OPENAPI_BODY_PATTERN, OPENAPI_WELL_KNOWN, parseSchemathesisOutput, schemathesisCommand } from "@/lib/runners/schemathesis";
import { inScope } from "@/lib/scope";
import { StepError, StepSkip } from "../steps";
import { egressMark, egressSince, plural, runTool, storedSentence, type ToolEnv, type ToolStep } from "../tool-env";

const SPEC_NAME = /(openapi|swagger|api-docs)[^/]*$/i;
const READ_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

/** Where a specification might be: anything the crawl found that is named like one, then the usual paths. */
export function specCandidates(env: Pick<ToolEnv, "baseUrl" | "scope" | "state">): string[] {
  const origin = new URL(env.baseUrl).origin;
  const fromMap = env.state.siteMap.filter((entry) => entry.method === "GET" && SPEC_NAME.test(new URL(entry.url).pathname)).map((entry) => entry.url);
  const wellKnown = env.scope.pathPrefixes.flatMap((prefix) => OPENAPI_WELL_KNOWN.map((path) => `${origin}${prefix.endsWith("/") ? prefix : `${prefix}/`}${path}`));
  return [...new Set([...fromMap, ...wellKnown])].filter((url) => inScope(env.scope, url).allowed).slice(0, 40);
}

export const schemathesisStep: ToolStep = async (env) => {
  // Find the specification: ask httpx for the candidates and keep the ones whose body is one.
  const probe = await runTool(env, {
    image: IMAGES.httpx.ref,
    cmd: httpxCommand({ urls: specCandidates(env), proxyUrl: env.proxy.proxyUrl, matchRegex: OPENAPI_BODY_PATTERN }),
    timeoutMs: 120_000,
  });
  const spec = parseHttpxOutput(probe.stdout).find(
    (r) => !r.failed && r.statusCode === 200 && r.headers[PROXY_MARKER_HEADER] === undefined && inScope(env.scope, r.finalUrl ?? r.url).allowed,
  );
  if (!spec) throw new StepSkip("Not run: no OpenAPI specification was found on the target. The crawl and the usual paths were checked.");
  const specUrl = spec.finalUrl ?? spec.url;
  env.log.system(`Specification found at ${specUrl}. Testing GET operations only.`);

  const mark = egressMark(env);
  const maxSeconds = 60;
  const result = await runTool(env, {
    image: IMAGES.schemathesis.ref,
    ...schemathesisCommand({ specUrl, origin: new URL(env.baseUrl).origin, proxyUrl: env.proxy.proxyUrl, maxSeconds }),
    env: { QAPHELA_CA: env.proxy.ca },
    memoryMb: 768,
    timeoutMs: (maxSeconds + 120) * 1000,
  });

  // The invariant, checked from the proxy log and not from the tool's word: this step only reads.
  const entries = await egressSince(env, mark);
  const writes = entries.filter((e) => e.kind === "http" && !READ_METHODS.has(e.method.toUpperCase()));
  if (writes.length > 0) {
    throw new StepError(`schemathesis sent ${writes.length} request(s) that were not read-only (${[...new Set(writes.map((e) => e.method))].join(", ")}). That must not happen: its results were discarded.`);
  }

  const report = parseSchemathesisOutput(result.stdout);
  if (!report) throw new StepError(result.timedOut ? "schemathesis did not finish in time and was stopped." : `schemathesis exited with code ${result.exitCode} and wrote no report.`, result.exitCode);
  for (const error of report.errors) env.log.system(`schemathesis error: ${error}`);
  const stored = await env.store(normaliseSchemathesis(report, new URL(env.baseUrl).origin));
  return {
    summary: `${plural(report.operationsTested, "GET operation")} tested with ${plural(report.casesGenerated, "generated request")}. ${storedSentence(stored)}`,
    exitCode: result.exitCode,
    value: undefined,
  };
};
