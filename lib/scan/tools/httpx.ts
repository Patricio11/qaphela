import { IMAGES } from "@/lib/docker/images";
import { normaliseHttpx } from "@/lib/engine/normalisers/httpx";
import { buildSiteMap } from "@/lib/engine/sitemap";
import { httpxCommand, parseHttpxOutput } from "@/lib/runners/httpx";
import { inScope } from "@/lib/scope";
import { StepError } from "../steps";
import { egressMark, egressSince, storedSentence, type ToolStep, runTool, upstreamAnswered } from "../tool-env";

/** What the step says when the proxy, and not the target, kept the first request back. */
export const refusedSentence = (baseUrl: string, reason: string | undefined): string =>
  `The proxy did not open ${baseUrl}${reason ? `: ${reason}` : ""}. The target was not asked, so nothing says that it is down. Where the source is why, allow what is harmless on the page of this scan, and scan again.`;

/** Probe the base URL. This step decides whether there is a target to scan at all: if it fails, the scan stops. */
export const httpxStep: ToolStep = async (env) => {
  const { baseUrl, scope } = env;
  const decision = inScope(scope, baseUrl);
  if (!decision.allowed) throw new StepError(`Blocked: ${baseUrl} is out of scope (${decision.reason}).`);

  const mark = egressMark(env);
  const probe = async () => {
    const one = await runTool(env, { image: IMAGES.httpx.ref, cmd: httpxCommand({ urls: [baseUrl], proxyUrl: env.proxy.proxyUrl }), timeoutMs: 120_000 });
    if (one.timedOut) throw new StepError("httpx did not finish within two minutes and was stopped.", one.exitCode);
    if (one.exitCode !== 0) throw new StepError(`httpx exited with code ${one.exitCode}.`, one.exitCode);
    return one;
  };
  let result = await probe();
  // One dropped connection is not a target that is down: where the proxy let the request through and
  // nothing came back, the same single read is sent once more before the whole scan is given up.
  const tried = await egressSince(env, mark);
  if (!upstreamAnswered(tried) && !tried.some((e) => e.decision === "deny")) {
    env.log.system("The target did not answer the first request. Asking once more.");
    await new Promise((resolve) => setTimeout(resolve, 3000));
    result = await probe();
  }

  // Did the target itself answer? When it is down the proxy replies 502 on its behalf, and the tool
  // records that as a response. The proxy log is the authority: the target cannot forge it.
  const down = `The target did not answer at ${baseUrl}. Check that it is running and reachable from this machine.`;
  const sent = await egressSince(env, mark);
  // The proxy itself may have said no, as where the source says that this address changes something
  // when it is only opened. That is no target that is down, and the step says which of the two it was.
  const refused = sent.find((e) => e.decision === "deny");
  if (!upstreamAnswered(sent) && refused) throw new StepError(refusedSentence(baseUrl, refused.reason));
  if (!upstreamAnswered(sent)) throw new StepError(down);

  // Only what is in scope becomes an observation. A refusal by the proxy looks like a 403 from
  // the off-scope host to the tool, so anything off scope in the output is dropped here.
  const parsed = parseHttpxOutput(result.stdout);
  const kept = parsed.filter((r) => !r.failed && r.statusCode !== null && inScope(scope, r.finalUrl ?? r.url).allowed);
  const dropped = parsed.length - kept.length;
  if (dropped > 0) env.log.system(`Dropped ${dropped} result(s) that were off scope or had no response.`);
  if (kept.length === 0) throw new StepError(down);

  env.state.siteMap = buildSiteMap(
    scope,
    kept.map((r) => ({ method: "GET", url: r.finalUrl ?? r.url, source: "httpx", statusCode: r.statusCode, headers: r.headers })),
    env.state.siteMap,
  ).entries;
  // Every answer counts: a header of the page a redirect ended on is a sign as good as one of the first.
  env.state.seen = { technologies: [...new Set(kept.flatMap((r) => r.technologies))], headers: Object.assign({}, ...kept.map((r) => r.headers)) as Record<string, string> };
  const stored = await env.store(normaliseHttpx(kept, env.proxy.nearby));
  const first = kept[0];
  return { summary: `${first?.finalUrl ?? first?.url} answered ${first?.statusCode}. ${storedSentence(stored)}`, exitCode: 0, value: undefined };
};
