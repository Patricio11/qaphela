import { randomBytes } from "node:crypto";
import { checkConfig, type ConfigInput } from "@/lib/runners/config";
import { checkFramework } from "@/lib/runners/framework";
import { inScope } from "@/lib/scope";
import { DENIED_HEADER } from "@/scanner-images/egress-proxy/proxy";
import { cleanDraft } from "../clean-draft";
import { packsFor } from "../stack";
import { StepError } from "../steps";
import { egressMark, egressSince, plural, storedSentence, type ToolStep } from "../tool-env";

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1", "host.docker.internal"]);

/** Our own checks of how the target is set up (lib/runners/config.ts). Reads only, as a visitor, through the proxy. */
export const configStep: ToolStep = async (env) => {
  const inside = (url: string) => /^https?:\/\//.test(url) && inScope(env.scope, url).allowed;
  const seen = [...new Set(env.state.siteMap.filter((one) => inside(one.url)).map((one) => one.url))];
  const scripts = [...new Set(env.state.siteMap.filter((one) => one.kind === "script" && inside(one.url)).map((one) => one.url))];
  const failed = [...new Set(env.state.reached.filter((one) => one.by === null && one.status >= 500 && inside(one.url)).map((one) => one.url))];
  const host = new URL(env.baseUrl).hostname.toLowerCase();

  const ask: ConfigInput["ask"] = async (url) => {
    if (env.signal.aborted) throw new StepError("Cancelled.");
    // The proxy holds every request to the scope. This is said here too, so the reason is in words.
    if (!inside(url)) return { status: 0, headers: {}, body: "", blocked: "out of scope" };
    try {
      const got = await env.proxy.ask(null, url);
      return { status: got.status, headers: got.headers, body: got.body, truncated: got.truncated, ...(got.headers[DENIED_HEADER] === undefined ? {} : { blocked: "the proxy answered" }) };
    } catch (error) {
      return { status: 0, headers: {}, body: "", blocked: error instanceof Error ? error.message : "no answer" };
    }
  };

  const mark = egressMark(env);
  const local = LOCAL_HOSTS.has(host) || host.endsWith(".localhost");
  const result = await checkConfig({ baseUrl: env.baseUrl, scripts, seen, failed, ...(env.state.again && inside(env.state.again) ? { again: [env.state.again] } : {}), ask, random: () => `qaphela-${randomBytes(6).toString("hex")}`, local });
  if (env.signal.aborted) throw new StepError("Cancelled.");
  for (const note of result.notes) env.log.system(note);

  // The checks that know the framework, for each framework of which the scan saw a sign.
  const picked = (await packsFor(env)) ?? [];
  const framework = await checkFramework({ baseUrl: env.baseUrl, packs: picked.map((one) => one.pack), ask, local });
  if (env.signal.aborted) throw new StepError("Cancelled.");
  for (const one of picked) {
    const ran = framework.ran[one.pack];
    env.log.system(`The checks for ${one.label} ran too, ${plural(ran?.checks ?? 0, "check")}: ${one.why.join(" ")}`);
  }
  if (picked.length === 0) env.log.system("No sign of Next.js or Laravel was seen, in the source or on the running target, so the checks for them were not sent.");
  env.state.packs = picked.map((one) => ({ pack: one.pack, label: one.label, why: one.why, ...env.state.packs?.find((known) => known.pack === one.pack), live: framework.ran[one.pack] ?? { checks: 0, found: 0 } }));
  const written = (await egressSince(env, mark)).filter((entry) => entry.decision === "allow" && entry.kind === "http" && entry.method !== "GET");
  if (written.length > 0) throw new StepError(`This step sent ${written.length} request(s) that were not reads. That is a fault in Qaphela. Please do not use this scan.`);

  const stored = await env.store([...result.drafts, ...framework.drafts].map(cleanDraft));
  return {
    summary: `Asked for files and folders that a server should not hand out, for error pages and for source maps, with ${plural(result.requests, "read")}.${picked.length > 0 ? ` Asked for what ${picked.map((one) => one.label).join(" and ")} can hand out when it is set up for development, with ${plural(framework.requests, "read")}.` : ""} ${storedSentence(stored)}${result.notes.length > 0 ? " Not everything could be tested. See the log." : ""}`,
    value: undefined,
  };
};
