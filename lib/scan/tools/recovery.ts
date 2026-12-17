import { recoveryDrafts } from "@/lib/engine/recovery-findings";
import { unsettledOn } from "@/lib/writes/changes";
import { StepError, StepSkip } from "../steps";
import { storedSentence, type ToolStep } from "../tool-env";

/**
 * Test the recovery of one throwaway account. All of it happens inside the proxy
 * (scanner-images/egress-proxy/recovery-check.ts): no token, message or password comes back here.
 */
export const recoveryStep: ToolStep = async (env) => {
  const { recovery, refused } = env.state.recoveryCheck;
  if (refused || !recovery) throw new StepSkip(`Not run: ${refused ?? "it was not set up."}`);
  const unsettled = await unsettledOn(env.ctx.db, { targetId: env.targetId, baseUrl: env.baseUrl });
  if (unsettled) throw new StepSkip(`Not run: ${unsettled}`);
  const lost = await env.state.stillContained();
  if (lost) throw new StepSkip(`Not run: ${lost}`);
  const cancelled = new Promise<never>((_resolve, reject) => {
    const stop = () => reject(new StepError("Cancelled."));
    if (env.signal.aborted) stop();
    else env.signal.addEventListener("abort", stop, { once: true });
  });
  const facts = await Promise.race([env.proxy.checkRecovery(), cancelled]).catch((error: unknown) => {
    throw error instanceof StepError ? error : new StepError(error instanceof Error ? error.message : "The recovery of the account could not be tested.");
  });
  env.state.recovery = facts;
  for (const note of facts.notes) env.log.system(note);
  for (const one of facts.results) env.log.system(one.detail);
  const stored = await env.store(recoveryDrafts(facts, { origin: new URL(env.baseUrl).origin, requestPath: recovery.request.path, resetPath: recovery.reset.path }));
  const of = (outcome: string) => facts.results.filter((one) => one.outcome === outcome).length;
  return {
    summary: facts.worked ? `The throwaway account was reset and signed in. ${of("weak")} weak point(s), ${of("sound")} held, ${of("unknown")} not known. ${storedSentence(stored)}` : `Nothing could be concluded. ${facts.notes.join(" ")}`,
    value: undefined,
  };
};
