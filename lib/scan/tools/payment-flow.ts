import { unsettledOn } from "@/lib/writes/changes";
import { StepSkip } from "../steps";
import type { ToolStep } from "../tool-env";

/**
 * The payment checks of a contained target (ROADMAP.md, Phase 6B). What is built is everything in front of
 * them: the settings a person confirmed, the yes for this one scan, and the worker's own look at the target,
 * its containment and the place of the stand-in provider. Each of them is asked here once more, at the last
 * moment, and a no to any of them ends the step before anything is sent.
 *
 * The checks themselves are not built yet. So this step sends nothing and says so: it never reports that a
 * payment flow was tested.
 */
export const paymentFlowStep: ToolStep = async (env) => {
  const { config, refused } = env.state.paymentFlow;
  if (refused || !config) throw new StepSkip(`Not run: ${refused ?? "it was not set up."}`);
  const unsettled = await unsettledOn(env.ctx.db, { targetId: env.targetId, baseUrl: env.baseUrl });
  if (unsettled) throw new StepSkip(`Not run: ${unsettled}`);
  const lost = await env.state.stillContained();
  if (lost) throw new StepSkip(`Not run: ${lost}`);
  throw new StepSkip(`Not built yet: the payment checks were allowed for this scan, with the stand-in provider at ${config.provider}, and nothing was sent, because the checks themselves are not built. Nothing is said about the payments of this target.`);
};
