import { IMAGES } from "@/lib/docker/images";
import { normaliseNuclei } from "@/lib/engine/normalisers/nuclei";
import { leftOut, needsRawRun, nucleiCommand, parseNucleiOutput } from "@/lib/runners/nuclei";
import { quarantined } from "@/lib/runners/nuclei-quarantine";
import { StepError } from "../steps";
import { egressMark, egressSince, plural, refusedSentence, runTool, storedSentence, type ToolStep } from "../tool-env";

export const nucleiStep: ToolStep = async (env) => {
  const intrusive = env.profile === "deep";
  const minutes = intrusive ? 45 : 15;
  env.log.system(intrusive ? "Template set: the whole HTTP set, intrusive templates included (Deep profile)." : "Template set: exposures, misconfigurations, technologies, panels, takeovers and known-exploited CVEs. Intrusive templates are left out.");

  const left = leftOut(intrusive);
  env.log.system(`Left out, because a part of each looks like it changes something: ${left.map((one) => one.id).join(", ")}.`);
  const held = quarantined(intrusive);
  env.log.system(`In quarantine, because each writes or deletes something on a target that has the flaw: ${held.map((one) => one.id).join(", ")}. The target was not checked for these.`);

  const mark = egressMark(env);
  const run = (raw: boolean, timeoutMs: number) =>
    runTool(env, {
      image: IMAGES.nuclei.ref,
      cmd: nucleiCommand({ urls: [env.baseUrl], proxyUrl: env.proxy.proxyUrl, intrusive, raw }),
      memoryMb: 1536,
      cpus: 2,
      pidsLimit: 1024,
      tmpfsMb: 256,
      timeoutMs,
    });
  // The short run goes first, and its time counts: the step keeps its limit.
  const first = needsRawRun(env.baseUrl) ? await run(true, 4 * 60_000) : null;
  if (first && first.exitCode !== 0 && !first.timedOut) throw new StepError(`nuclei exited with code ${first.exitCode}.`, first.exitCode);
  const main = await run(false, minutes * 60_000 - (first?.durationMs ?? 0));
  const result = { ...main, stdout: `${first?.stdout ?? ""}\n${main.stdout}`, timedOut: main.timedOut || first?.timedOut === true };
  if (main.exitCode !== 0 && !main.timedOut) throw new StepError(`nuclei exited with code ${result.exitCode}.`, result.exitCode);

  // On a timeout the results printed so far are still real results. They are kept and the step says it was cut short.
  const { drafts, dropped } = normaliseNuclei(parseNucleiOutput(result.stdout), env.scope);
  if (dropped > 0) env.log.system(`Dropped ${dropped} result(s) that were off scope or answered by the proxy.`);
  const stored = await env.store(drafts);
  const entries = await egressSince(env, mark);
  const sent = entries.filter((e) => e.decision === "allow").length;
  return {
    summary: `${sent} request(s) sent. ${storedSentence(stored)}${refusedSentence(entries)} ${plural(left.length + held.length, "template")} left out, because a part of each looks like it changes something.${result.timedOut ? ` Stopped at the ${minutes} minute limit, so some templates did not run.` : ""}`,
    exitCode: result.exitCode,
    value: undefined,
  };
};
