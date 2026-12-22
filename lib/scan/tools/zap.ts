import { IMAGES } from "@/lib/docker/images";
import { normaliseZap } from "@/lib/engine/normalisers/zap";
import { reachedByAnyone, scanSeeds } from "@/lib/engine/sitemap";
import { parseZapReport, zapCommand, zapEnv, zapPlan } from "@/lib/runners/zap";
import { StepError, StepSkip } from "../steps";
import { egressMark, egressSince, plural, refusedSentence, runTool, signedIn, storedSentence, type ToolStep } from "../tool-env";

const MAX_SEEDS = 300;

/**
 * Signed in, ZAP is given only the pages that identity reached and nobody before it did, and it only
 * reads them: no spider, and no active scan. The one exception is level 2 (ROADMAP 6C): on Deep, where a
 * person said yes for this target, it also sends its forms and runs its active rules as that identity.
 * The proxy still refuses what signs out, deletes, pays or sends a message, and writes down every POST.
 */
export const zapStep: ToolStep = async (given) => {
  const env = await signedIn(given);
  const { identity } = env;
  const asIdentity = identity !== undefined && env.profile === "deep" && env.proxy.activeSignedIn;
  const active = env.profile === "deep" && (!identity || asIdentity);
  const seeds = scanSeeds(identity ? env.state.siteMap.filter((entry) => entry.identity === identity.label) : reachedByAnyone(env.state.siteMap), MAX_SEEDS).map((entry) => entry.url);
  if (identity && seeds.length === 0) throw new StepSkip(`Not run: ${identity.label} reached no page that was not already scanned.`);
  if (!identity && !seeds.includes(env.baseUrl)) seeds.unshift(env.baseUrl);
  env.log.system(`${plural(seeds.length, "URL")} from the site map handed to ZAP. Active scan: ${asIdentity ? `on, as ${identity?.label} (a person allowed it for this target)` : active ? "on (Deep profile)" : identity ? "off (signed in, the scan only reads)" : "off"}.`);

  const mark = egressMark(env);
  const plan = zapPlan({ baseUrl: env.baseUrl, scope: env.scope, active, spider: !identity || asIdentity, postForms: asIdentity });
  const result = await runTool(env, {
    image: IMAGES.zap.ref,
    ...zapCommand(env.proxy.proxyUrl),
    env: zapEnv(plan, seeds),
    // ZAP is a JVM with a 1.5 GB heap, and its session database lives in the in-memory scratch space.
    memoryMb: 3584,
    tmpfsMb: 1024,
    cpus: 2,
    pidsLimit: 1024,
    timeoutMs: (active ? 40 : 15) * 60_000,
  });
  const report = parseZapReport(result.stdout);
  if (!report) {
    const why = result.timedOut
      ? "ZAP did not finish in time and was stopped before it wrote a report."
      : result.stdoutTruncated
        ? "ZAP's report was too large to read back, so its results were not stored."
        : `ZAP exited with code ${result.exitCode} and wrote no report.`;
    throw new StepError(why, result.exitCode);
  }
  for (const warning of report.planWarnings) env.log.system(`ZAP plan warning: ${warning}`);
  for (const error of report.planErrors) env.log.system(`ZAP plan error: ${error}`);

  const { drafts, dropped } = normaliseZap(report.alerts, env.scope);
  if (dropped > 0) env.log.system(`Dropped ${dropped} alert instance(s) that were off scope or answered by the proxy.`);
  const stored = await env.store(drafts);
  const refused = refusedSentence(await egressSince(env, mark));
  return {
    summary: `ZAP ${report.version ?? ""} ${active ? "passive and active scan" : "passive scan"}${identity ? ` as ${identity.label}` : ""} of ${plural(seeds.length, "URL")}. ${storedSentence(stored)}${refused}${result.timedOut ? " Stopped at the time limit." : ""}`,
    exitCode: result.exitCode,
    value: undefined,
  };
};
