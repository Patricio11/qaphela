import { normaliseNuclei } from "@/lib/engine/normalisers/nuclei";
import { nucleiChangeCommand, parseNucleiOutput } from "@/lib/runners/nuclei";
import { templateMatched, templateSent, unsettledOn } from "@/lib/writes/changes";
import { StepError, StepSkip } from "../steps";
import { egressMark, egressSince, plural, refusedSentence, type ToolStep } from "../tool-env";
import { runReviewed } from "./nuclei";

/** Two or three requests each, and nuclei needs some seconds to start. */
const EACH_MS = 3 * 60_000;

/**
 * The nuclei templates that change a target that has the flaw (ROADMAP, 3F, steps 5 and 6): additive ones make
 * something new, state-modifying ones change or delete what is there. Only those that a person reviewed as that, on a
 * container whose containment was checked, after a yes for this one scan. The controls are the same for both.
 *
 * One at a time, each in a run of its own and through a port that the proxy opens for it alone, so every request
 * is in the ledger under its template before it is sent. Before each, the containment is checked again and nothing
 * on the target may be unresolved. What a template leaves is never removed, and what it changed is never put back, by itself: a person is told.
 */
export const changeTemplatesStep: ToolStep = async (env) => {
  const { db, clock } = env.ctx;
  const { templates, refused } = env.state.changeTemplates;
  if (refused) throw new StepSkip(`Not run: ${refused}`);
  const problem = async () => (await unsettledOn(db, { targetId: env.targetId, baseUrl: env.baseUrl })) ?? (await env.state.stillContained());

  const mark = egressMark(env);
  const done: { id: string; modifies: boolean; sent: number; matched: boolean; timedOut: boolean }[] = [];
  const stored = { observations: 0, findingsNew: 0, findingsSeenBefore: 0 };
  const sentences = async () => {
    const silent = done.filter((one) => one.sent === 0).map((one) => one.id);
    const matched = (modifies: boolean) => done.filter((one) => one.matched && one.modifies === modifies).map((one) => one.id);
    const [left, changed] = [matched(false), matched(true)];
    const cut = done.filter((one) => one.timedOut).map((one) => one.id);
    const quiet = done.filter((one) => one.sent > 0 && !one.matched);
    return (
      `${done.length} of ${plural(templates.length, "approved template")} run, ${plural(done.reduce((sum, one) => sum + one.sent, 0), "request")} sent. ${plural(stored.observations, "finding")} reported, ${stored.findingsNew} of them new.` +
      (left.length > 0 ? ` A match, so what it leaves is probably on the target: ${left.join(", ")}. A person has to remove it.` : "") +
      (changed.length > 0 ? ` A match, so what it changes or deletes is probably changed or gone: ${changed.join(", ")}. Qaphela does not revert it. A person has to put it back.` : "") +
      (quiet.length > 0 ? ` ${plural(quiet.length, "template")} reported no match. That does not prove that nothing was made${quiet.some((one) => one.modifies) ? ", changed or deleted" : ""}.` : "") +
      (silent.length > 0 ? ` Sent nothing, so the target was not checked for it: ${silent.join(", ")}.` : "") +
      (cut.length > 0 ? ` Stopped at the limit of ${EACH_MS / 60_000} minutes: ${cut.join(", ")}.` : "") +
      refusedSentence(await egressSince(env, mark))
    );
  };

  for (const template of templates) {
    if (env.signal.aborted) throw new StepError("Cancelled.");
    const stop = await problem();
    if (stop) {
      if (done.length === 0) throw new StepSkip(`Not run: ${stop}`);
      throw new StepError(`Stopped before ${template.id}: ${stop} ${await sentences()}`);
    }
    env.log.system(`${template.id}, ${template.sha256}: reviewed by ${template.reviewer} on ${template.date}. ${template.class === "state-modifying" ? "It changes or deletes" : "It leaves"}: ${template.leaves}`);
    let result: Awaited<ReturnType<typeof runReviewed>>;
    try {
      const proxyUrl = await env.proxy.changePort(template);
      if (!proxyUrl) throw new StepError("The proxy opened no port for it.");
      result = await runReviewed(env, [template], (list) => nucleiChangeCommand({ url: env.baseUrl, proxyUrl, list, template }), EACH_MS);
    } catch (error) {
      if (env.signal.aborted || done.length === 0) throw error;
      throw new StepError(`Stopped at ${template.id}: ${error instanceof Error ? error.message : "it failed."} ${await sentences()}`);
    } finally {
      // Nothing can be sent in its name any more. Answers when what became of its requests is stored. A cancelled scan may have no proxy left.
      await env.proxy.changePort(null).catch((error: unknown) => {
        if (!env.signal.aborted) throw error;
      });
    }
    const results = parseNucleiOutput(result.stdout).filter((one) => one.templateId === template.id);
    const { drafts } = normaliseNuclei(results, env.scope);
    const kept = await env.store(drafts);
    stored.observations += kept.observations;
    stored.findingsNew += kept.findingsNew;
    stored.findingsSeenBefore += kept.findingsSeenBefore;
    const match = drafts.length > 0 ? results[0] : undefined;
    if (match) await templateMatched(db, clock, { scanId: env.scanId, path: template.path, matchedAt: match.matchedAt });
    done.push({ id: template.id, modifies: template.class === "state-modifying", sent: await templateSent(db, env.scanId, template.path), matched: match !== undefined, timedOut: result.timedOut });
  }
  const left = await unsettledOn(db, { targetId: env.targetId, baseUrl: env.baseUrl });
  if (left) throw new StepError(`${await sentences()} ${left}`);
  return { summary: await sentences(), value: undefined };
};
