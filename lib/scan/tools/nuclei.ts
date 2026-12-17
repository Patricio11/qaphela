import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { IMAGES } from "@/lib/docker/images";
import type { RunResult } from "@/lib/docker/run";
import { normaliseNuclei } from "@/lib/engine/normalisers/nuclei";
import { CHANGED_EXIT, CHECKED_ENTRYPOINT, leftOut, needsRawRun, nucleiCommand, parseNucleiOutput, REVIEWED_DIR } from "@/lib/runners/nuclei";
import { quarantined } from "@/lib/runners/nuclei-quarantine";
import { type ReviewedTemplate, selectTemplates, sumsOf } from "@/lib/runners/nuclei-reviewed";
import { StepError, StepSkip } from "../steps";
import { egressMark, egressSince, plural, refusedSentence, runTool, storedSentence, type ToolEnv, type ToolStep } from "../tool-env";

/** Run nuclei with these files and no others. The container looks at their hashes first. `cmd` is given the list to load. */
export async function runReviewed(env: ToolEnv, templates: Pick<ReviewedTemplate, "path" | "sha256">[], cmd: (list: string) => string[], timeoutMs: number): Promise<RunResult> {
  const folder = await mkdtemp(join(tmpdir(), "qaphela-nuclei-"));
  try {
    await writeFile(join(folder, "sums"), sumsOf(templates));
    await writeFile(join(folder, "list.txt"), templates.map((one) => `${one.path}\n`).join(""));
    // The container reads it as nobody.
    await chmod(folder, 0o755);
    const result = await runTool(env, {
      image: IMAGES.nuclei.ref,
      entrypoint: CHECKED_ENTRYPOINT,
      cmd: cmd(`${REVIEWED_DIR}/list.txt`),
      readOnlyMounts: [{ hostPath: folder, containerPath: REVIEWED_DIR }],
      memoryMb: 1536,
      cpus: 2,
      pidsLimit: 1024,
      tmpfsMb: 256,
      timeoutMs,
    });
    if (result.exitCode === CHANGED_EXIT) throw new StepError("Nothing was sent: the templates in the image are not the ones that were reviewed. Run npm run images:build, which says what differs.", CHANGED_EXIT);
    if (result.exitCode !== 0 && !result.timedOut) throw new StepError(`nuclei exited with code ${result.exitCode}.`, result.exitCode);
    return result;
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}

export const nucleiStep: ToolStep = async (env) => {
  const intrusive = env.profile === "deep";
  const minutes = intrusive ? 45 : 15;
  // Decided now and not when the scan was queued: a review that was taken back meanwhile no longer counts.
  const selected = selectTemplates(env.profile, env.scope);
  if (env.probes && env.probes.digest !== selected.digest) env.log.system("The reviewed templates have changed since this scan was queued. It runs what is allowed now.");
  const waiting = `${plural(selected.waiting, "template")} of this profile did not run, because no review says that they only read.`;
  env.log.system(`Template set: ${plural(selected.templates.length, "template")} that a person reviewed as only reading. ${waiting} The target was not checked for what they look for.`);
  env.log.system(`Left out, because a part of each looks like it changes something: ${leftOut(intrusive).map((one) => one.id).join(", ")}.`);
  env.log.system(`In quarantine, because each writes or deletes something on a target that has the flaw: ${quarantined(intrusive).map((one) => one.id).join(", ")}. This step did not check the target for these.`);
  if (selected.templates.length === 0) throw new StepSkip(`Not run: ${waiting} The target was not checked for what they look for.`);

  const mark = egressMark(env);
  const run = (templates: ReviewedTemplate[], raw: boolean, timeoutMs: number) =>
    runReviewed(env, templates, (list) => nucleiCommand({ urls: [env.baseUrl], proxyUrl: env.proxy.proxyUrl, intrusive, raw, list }), timeoutMs);

  // A second line behind the choice of templates: a method that none of them has does not get through.
  await env.proxy.methods(selected.methods);
  try {
    // The short run goes first, and its time counts: the step keeps its limit.
    const first = needsRawRun(env.baseUrl) && selected.raw.length > 0 ? await run(selected.raw, true, 4 * 60_000) : null;
    const main = await run(selected.templates, false, minutes * 60_000 - (first?.durationMs ?? 0));
    const timedOut = main.timedOut || first?.timedOut === true;

    // On a timeout the results printed so far are still real results. They are kept and the step says it was cut short.
    const { drafts, dropped } = normaliseNuclei(parseNucleiOutput(`${first?.stdout ?? ""}\n${main.stdout}`), env.scope);
    if (dropped > 0) env.log.system(`Dropped ${dropped} result(s) that were off scope or answered by the proxy.`);
    const stored = await env.store(drafts);
    const entries = await egressSince(env, mark);
    const sent = entries.filter((e) => e.decision === "allow").length;
    return {
      summary: `${plural(selected.templates.length, "reviewed template")}, ${sent} request(s) sent. ${storedSentence(stored)}${refusedSentence(entries)} ${waiting}${timedOut ? ` Stopped at the ${minutes} minute limit, so some templates did not run.` : ""}`,
      exitCode: main.exitCode,
      value: undefined,
    };
  } finally {
    // When the scan was cancelled the proxy may be gone already.
    await env.proxy.methods(null).catch(() => {});
  }
};
