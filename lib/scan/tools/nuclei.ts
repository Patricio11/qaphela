import { IMAGES } from "@/lib/docker/images";
import { normaliseNuclei } from "@/lib/engine/normalisers/nuclei";
import { nucleiCommand, parseNucleiOutput } from "@/lib/runners/nuclei";
import { StepError } from "../steps";
import { egressMark, egressSince, refusedSentence, runTool, storedSentence, type ToolStep } from "../tool-env";

export const nucleiStep: ToolStep = async (env) => {
  const intrusive = env.profile === "deep";
  const minutes = intrusive ? 45 : 15;
  env.log.system(intrusive ? "Template set: the whole HTTP set, intrusive templates included (Deep profile)." : "Template set: exposures, misconfigurations, technologies, panels, takeovers and known-exploited CVEs. Intrusive templates are left out.");

  const mark = egressMark(env);
  const result = await runTool(env, {
    image: IMAGES.nuclei.ref,
    cmd: nucleiCommand({ urls: [env.baseUrl], proxyUrl: env.proxy.proxyUrl, intrusive }),
    memoryMb: 1536,
    cpus: 2,
    pidsLimit: 1024,
    tmpfsMb: 256,
    timeoutMs: minutes * 60_000,
  });
  if (result.exitCode !== 0 && !result.timedOut) throw new StepError(`nuclei exited with code ${result.exitCode}.`, result.exitCode);

  // On a timeout the results printed so far are still real results. They are kept and the step says it was cut short.
  const { drafts, dropped } = normaliseNuclei(parseNucleiOutput(result.stdout), env.scope);
  if (dropped > 0) env.log.system(`Dropped ${dropped} result(s) that were off scope or answered by the proxy.`);
  const stored = await env.store(drafts);
  const entries = await egressSince(env, mark);
  const sent = entries.filter((e) => e.decision === "allow").length;
  return {
    summary: `${sent} request(s) sent. ${storedSentence(stored)}${refusedSentence(entries)}${result.timedOut ? ` Stopped at the ${minutes} minute limit, so some templates did not run.` : ""}`,
    exitCode: result.exitCode,
    value: undefined,
  };
};
