import { IMAGES } from "@/lib/docker/images";
import { buildSiteMap, type DiscoveredUrl, scanSeeds } from "@/lib/engine/sitemap";
import { katanaCommand, type KatanaResult, parseKatanaOutput } from "@/lib/runners/katana";
import { guardReason } from "@/scanner-images/egress-proxy/identity";
import { importedUrls } from "../exchanges";
import { StepError } from "../steps";
import { egressMark, egressSince, plural, refusedSentence, runTool, signedIn, type ToolStep } from "../tool-env";

const SOURCE = "katana";
const MAX_SEEDS = 150;

export const linkedKey = (identityId: string | null | undefined, url: string) => `${identityId ?? ""} ${url}`;

/** What the interface itself leads to or asks for: links and requests, not addresses guessed from script text. */
export function followed(results: KatanaResult[]): string[] {
  return results.flatMap((result) => [...(result.guessed ? [] : [result.url]), ...result.xhr.filter((call) => call.method === "GET").map((call) => call.url)]).filter((url) => URL.canParse(url)).map((url) => new URL(url).toString());
}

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
 *
 * It starts from the front page, from what a person imported, and, signed in, from what a visitor
 * reached. An imported address is tried as everybody, whoever it answered first.
 * Never from what only another identity reached: where each one gets by itself is what the access
 * step compares, and it does the asking for other people's addresses.
 */
export const katanaStep: ToolStep = async (given) => {
  const env = await signedIn(given);
  const { identity } = env;
  const mark = egressMark(env);
  // An imported link was followed by a person who meant to. One that looks like it changes something is not opened again.
  const imported = identity ? [] : (await importedUrls(env.ctx.db, env.targetId)).filter((url) => guardReason(url.slice(new URL(url).origin.length)) === null);
  for (const url of imported) env.state.imported.add(url);
  const initial = buildSiteMap(env.scope, imported.map((url) => ({ method: "GET", url, source: "import" })), env.state.siteMap).entries;
  const before = initial.length;
  const seen: DiscoveredUrl[] = [];
  let offScope = 0;
  let proxyAnswered = 0;
  let truncated = false;
  // Rebuilt from both passes together: when the map is full, what is kept depends on everything seen.
  const merge = (results: KatanaResult[]) => {
    for (const item of discoveredFromKatana(results)) seen.push(item);
    const built = buildSiteMap(env.scope, seen, initial, identity?.label);
    env.state.siteMap = built.entries;
    ({ offScope, proxyAnswered, truncated } = built);
  };

  const seeds = scanSeeds(initial.filter((entry) => entry.identity == null || entry.identity === identity?.label || env.state.imported.has(entry.url)), MAX_SEEDS).map((entry) => entry.url).filter((url) => url !== env.baseUrl);
  if (seeds.length > 0) env.log.system(`Starting from ${plural(seeds.length, "address", "addresses")} already on the map, beside the base URL.`);
  env.log.system("Pass 1 of 2: plain HTTP crawl.");
  const plain = await runTool(env, {
    image: IMAGES.katana.ref,
    cmd: katanaCommand({ url: env.baseUrl, seeds, proxyUrl: env.proxy.proxyUrl, headless: false, durationSeconds: 90 }),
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
  const browsed = parseKatanaOutput(headless.stdout);
  // This pass was given no imported address, so what it came to is linked, imported or not.
  for (const url of followed(browsed)) env.state.linked.add(linkedKey(identity?.id, url));
  merge(browsed);

  const map = env.state.siteMap;
  const count = (kind: string) => map.filter((entry) => entry.kind === kind).length;
  if (offScope > 0) env.log.system(`Left out ${offScope} link(s) that point outside the scope.`);
  if (proxyAnswered > 0) env.log.system(`Left out ${proxyAnswered} URL(s) that the egress proxy answered instead of the target.`);
  if (truncated) env.log.system("The site map is full. Pages that do not exist and paths guessed from script text were left out first.");
  const refused = refusedSentence(await egressSince(env, mark));
  return {
    summary: `${identity ? `As ${identity.label}, ${plural(map.filter((entry) => entry.identity === identity.label).length, "address", "addresses")} answered that had not before. The map holds ` : ""}${plural(map.length, "URL")} in scope (${map.length - before} new): ${plural(count("page"), "page")}, ${plural(count("api"), "API route")}, ${plural(count("form"), "form")}, ${plural(count("script"), "script")}.${refused}${headlessNote}`,
    exitCode: plain.exitCode,
    value: undefined,
  };
};
