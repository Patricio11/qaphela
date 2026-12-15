import { IMAGES } from "@/lib/docker/images";
import { buildSiteMap, type DiscoveredUrl } from "@/lib/engine/sitemap";
import { katanaCommand, type KatanaResult, parseKatanaOutput } from "@/lib/runners/katana";
import { StepError } from "../steps";
import { egressMark, egressSince, plural, refusedSentence, runTool, type ToolStep } from "../tool-env";

const SOURCE = "katana";

/** Everything one crawl pass saw, as site map candidates. Forms are listed, never submitted. */
export function discoveredFromKatana(results: KatanaResult[]): DiscoveredUrl[] {
  const out: DiscoveredUrl[] = [];
  for (const result of results) {
    out.push({ method: result.method, url: result.url, source: SOURCE, statusCode: result.statusCode, headers: result.headers, guessed: result.guessed });
    for (const form of result.forms) {
      if (form.method === "GET") {
        // A GET form is a URL with parameters. Written out with empty values, it can be requested and tested.
        let url: URL;
        try {
          url = new URL(form.action);
        } catch {
          continue;
        }
        for (const name of form.parameters) if (!url.searchParams.has(name)) url.searchParams.set(name, "");
        out.push({ method: "GET", url: url.toString(), source: SOURCE, kind: "form", params: form.parameters });
      } else {
        // Recorded so the map is complete. Nothing in this phase sends it.
        out.push({ method: form.method, url: form.action, source: SOURCE, kind: "form", params: form.parameters });
      }
    }
    for (const call of result.xhr) out.push({ method: call.method, url: call.url, source: SOURCE, kind: "api" });
  }
  return out;
}

/**
 * The crawl, in two passes: plain HTTP first, then a headless browser, which sees what a
 * single-page app requests once its scripts have run. The second pass failing is not fatal:
 * the first pass's map is kept and the step says so.
 */
export const katanaStep: ToolStep = async (env) => {
  const mark = egressMark(env);
  const initial = env.state.siteMap;
  const before = initial.length;
  const seen: DiscoveredUrl[] = [];
  let offScope = 0;
  let proxyAnswered = 0;
  let truncated = false;
  // Rebuilt from both passes together: when the map is full, what is kept depends on everything seen.
  const merge = (results: KatanaResult[]) => {
    for (const item of discoveredFromKatana(results)) seen.push(item);
    const built = buildSiteMap(env.scope, seen, initial);
    env.state.siteMap = built.entries;
    ({ offScope, proxyAnswered, truncated } = built);
  };

  env.log.system("Pass 1 of 2: plain HTTP crawl.");
  const plain = await runTool(env, {
    image: IMAGES.katana.ref,
    cmd: katanaCommand({ url: env.baseUrl, proxyUrl: env.proxy.proxyUrl, headless: false, durationSeconds: 90 }),
    memoryMb: 1024,
    timeoutMs: 150_000,
  });
  if (plain.exitCode !== 0 && !plain.timedOut) throw new StepError(`katana exited with code ${plain.exitCode}.`, plain.exitCode);
  merge(parseKatanaOutput(plain.stdout));

  env.log.system("Pass 2 of 2: headless browser crawl.");
  let headlessNote = "";
  const headless = await runTool(env, {
    image: IMAGES.katana.ref,
    cmd: katanaCommand({ url: env.baseUrl, proxyUrl: env.proxy.proxyUrl, headless: true, durationSeconds: 120 }),
    memoryMb: 2048,
    cpus: 2,
    pidsLimit: 1024,
    tmpfsMb: 512,
    timeoutMs: 240_000,
  });
  if (headless.exitCode !== 0 && !headless.timedOut) {
    headlessNote = ` The headless pass failed (exit code ${headless.exitCode}), so pages that need JavaScript may be missing.`;
    env.log.system(headlessNote.trim());
  }
  merge(parseKatanaOutput(headless.stdout));

  const map = env.state.siteMap;
  const count = (kind: string) => map.filter((entry) => entry.kind === kind).length;
  if (offScope > 0) env.log.system(`Left out ${offScope} link(s) that point outside the scope.`);
  if (proxyAnswered > 0) env.log.system(`Left out ${proxyAnswered} URL(s) that the egress proxy answered instead of the target.`);
  if (truncated) env.log.system("The site map is full. Pages that do not exist and paths guessed from script text were left out first.");
  const refused = refusedSentence(await egressSince(env, mark));
  return {
    summary: `${plural(map.length, "URL")} in scope (${map.length - before} new): ${plural(count("page"), "page")}, ${plural(count("api"), "API route")}, ${plural(count("form"), "form")}, ${plural(count("script"), "script")}.${refused}${headlessNote}`,
    exitCode: plain.exitCode,
    value: undefined,
  };
};
