import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { IMAGES } from "@/lib/docker/images";
import { baseOf, DOCS_WELL_KNOWN, getOperations, looksLikeDocsPage, readDocs } from "@/lib/engine/api-docs";
import { normaliseSchemathesis } from "@/lib/engine/normalisers/schemathesis";
import { PROXY_MARKER_HEADER } from "@/lib/engine/sitemap";
import { httpxCommand, parseHttpxOutput } from "@/lib/runners/httpx";
import { OPENAPI_BODY_PATTERN, OPENAPI_WELL_KNOWN, parseSchemathesisOutput, schemathesisCommand, SPEC_DIR } from "@/lib/runners/schemathesis";
import { inScope } from "@/lib/scope";
import { DENIED_HEADER } from "@/scanner-images/egress-proxy/proxy";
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

/** No more pages that may show an API are read than this. */
const MOST_DOCS_PAGES = 12;

/** Pages that may show an API: what the crawl found that is named like one, then the usual paths. */
export function docsCandidates(env: Pick<ToolEnv, "baseUrl" | "scope" | "state">): string[] {
  const origin = new URL(env.baseUrl).origin;
  const fromMap = env.state.siteMap.filter((entry) => entry.method === "GET" && /^https?:\/\//.test(entry.url) && looksLikeDocsPage(entry.url)).map((entry) => entry.url.split("#")[0] ?? entry.url);
  const wellKnown = env.scope.pathPrefixes.flatMap((prefix) => DOCS_WELL_KNOWN.map((one) => `${origin}${prefix.endsWith("/") ? prefix : `${prefix}/`}${one}`));
  return [...new Set([...fromMap, ...wellKnown])].filter((url) => inScope(env.scope, url).allowed).slice(0, MOST_DOCS_PAGES);
}

type Found = { at: "address"; specUrl: string; page: string } | { at: "page"; spec: Record<string, unknown>; page: string; within: string };

/**
 * Look in the pages that show an API for the specification they show (`lib/engine/api-docs.ts`).
 * Reads only, as a visitor, through the proxy. A page is read, then the few scripts that set it up,
 * then the addresses those name. Nothing of a page is run.
 */
async function specFromDocs(env: ToolEnv): Promise<Found | null> {
  const read = async (url: string): Promise<string | null> => {
    if (env.signal.aborted) throw new StepError("Cancelled.");
    if (!inScope(env.scope, url).allowed) return null;
    try {
      const got = await env.proxy.ask(null, url);
      if (got.status !== 200 || got.headers[DENIED_HEADER] !== undefined) return null;
      if (got.truncated) {
        env.log.system(`${url} is larger than what is read of one answer, so it was not searched for a specification.`);
        return null;
      }
      return got.body;
    } catch {
      return null;
    }
  };
  const outside = new Set<string>();
  for (const page of docsCandidates(env)) {
    const text = await read(page);
    if (text === null) continue;
    const first = readDocs(text, page);
    if (first.inline) return { at: "page", spec: first.inline, page, within: page };
    const links = [...first.links];
    for (const script of first.scripts) {
      const code = await read(script);
      if (code === null) continue;
      const more = readDocs(code, page, "script");
      if (more.inline) return { at: "page", spec: more.inline, page, within: script };
      links.push(...more.links);
    }
    for (const link of [...new Set(links)].slice(0, 8)) {
      if (!inScope(env.scope, link).allowed) {
        outside.add(link);
        continue;
      }
      const body = await read(link);
      if (body === null) continue;
      // An address the page names as its specification, and what answers there is one: schemathesis reads it from there.
      if (new RegExp(OPENAPI_BODY_PATTERN).test(body.slice(0, 4000))) return { at: "address", specUrl: link, page };
      // Or the settings of the page, which name it or carry it.
      const settings = readDocs(body, link, "script");
      if (settings.inline) return { at: "page", spec: settings.inline, page, within: link };
      for (const named of settings.links.slice(0, 4)) {
        if (!inScope(env.scope, named).allowed) outside.add(named);
        else if (new RegExp(OPENAPI_BODY_PATTERN).test(((await read(named)) ?? "").slice(0, 4000))) return { at: "address", specUrl: named, page };
      }
    }
  }
  for (const url of outside) env.log.system(`A documentation page names a specification at ${url}, which is outside the scope of this target. It was not read.`);
  return null;
}

export const schemathesisStep: ToolStep = async (env) => {
  // Find the specification: ask httpx for the candidates and keep the ones whose body is one.
  const probe = await runTool(env, {
    image: IMAGES.httpx.ref,
    cmd: httpxCommand({ urls: specCandidates(env), proxyUrl: env.proxy.proxyUrl, matchRegex: OPENAPI_BODY_PATTERN }),
    timeoutMs: 120_000,
  });
  // A script or a page that carries a specification is not one: schemathesis cannot load it, and then tries
  // the address as a GraphQL API, with a POST. Those are read below, as what they are.
  const spec = parseHttpxOutput(probe.stdout).find(
    (r) => !r.failed && r.statusCode === 200 && r.headers[PROXY_MARKER_HEADER] === undefined && !/javascript|html/i.test(r.headers["content-type"] ?? "") && inScope(env.scope, r.finalUrl ?? r.url).allowed,
  );
  const origin = new URL(env.baseUrl).origin;
  // No file is one: look in the pages that show an API, which name their specification or carry it.
  const found: Found | null = spec ? { at: "address", specUrl: spec.finalUrl ?? spec.url, page: "" } : await specFromDocs(env);
  if (!found) throw new StepSkip("Not run: no OpenAPI specification was found on the target. The crawl, the usual paths and the pages that show an API were checked.");
  if (found.at === "address") env.log.system(`Specification found at ${found.specUrl}${found.page === "" ? "" : `, which the documentation page ${found.page} names`}. Testing GET operations only.`);
  else {
    env.log.system(`Specification read out of ${found.within === found.page ? `the documentation page ${found.page}` : `${found.within}, a script of the documentation page ${found.page}`}. Its paths are tested under ${baseOf(found.spec, origin)}. Testing GET operations only.`);
    if (getOperations(found.spec) === 0) throw new StepSkip(`Not run: the specification that the documentation page ${found.page} carries has no operation that is read with GET, and this step only reads.`);
  }

  const mark = egressMark(env);
  const maxSeconds = 60;
  // A specification out of a page is handed over as a file, read-only, and removed when the step ends.
  const folder = found.at === "page" ? await fs.mkdtemp(path.join(/* turbopackIgnore: true */ tmpdir(), "qaphela-spec-")) : null;
  let result: Awaited<ReturnType<typeof runTool>>;
  try {
    if (folder !== null && found.at === "page") await fs.writeFile(path.join(/* turbopackIgnore: true */ folder, "openapi.json"), JSON.stringify(found.spec));
    result = await runTool(env, {
      image: IMAGES.schemathesis.ref,
      ...schemathesisCommand(found.at === "page" ? { base: baseOf(found.spec, origin), origin, proxyUrl: env.proxy.proxyUrl, maxSeconds } : { specUrl: found.specUrl, origin, proxyUrl: env.proxy.proxyUrl, maxSeconds }),
      env: { QAPHELA_CA: env.proxy.ca },
      ...(folder === null ? {} : { readOnlyMounts: [{ hostPath: folder, containerPath: SPEC_DIR }] }),
      memoryMb: 768,
      timeoutMs: (maxSeconds + 120) * 1000,
    });
  } finally {
    if (folder !== null) await fs.rm(folder, { recursive: true, force: true });
  }

  // The invariant, checked from the proxy log and not from the tool's word: this step only reads.
  const entries = await egressSince(env, mark);
  const writes = entries.filter((e) => e.kind === "http" && !READ_METHODS.has(e.method.toUpperCase()));
  if (writes.length > 0) {
    throw new StepError(`schemathesis sent ${writes.length} request(s) that were not read-only (${[...new Set(writes.map((e) => e.method))].join(", ")}). That must not happen: its results were discarded.`);
  }

  const report = parseSchemathesisOutput(result.stdout);
  if (!report) throw new StepError(result.timedOut ? "schemathesis did not finish in time and was stopped." : `schemathesis exited with code ${result.exitCode} and wrote no report.`, result.exitCode);
  for (const error of report.errors) env.log.system(`schemathesis error: ${error}`);
  const stored = await env.store(normaliseSchemathesis(report, found.at === "page" ? baseOf(found.spec, origin) : origin));
  return {
    summary: `${plural(report.operationsTested, "GET operation")} tested with ${plural(report.casesGenerated, "generated request")}. ${storedSentence(stored)}`,
    exitCode: result.exitCode,
    value: undefined,
  };
};
