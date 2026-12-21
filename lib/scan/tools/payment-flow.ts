import { VaultError } from "@/lib/vault";
import { unsettledOn } from "@/lib/writes/changes";
import { paymentSecretsOf } from "@/lib/writes/payment";
import { StepError, StepSkip } from "../steps";
import { egressMark, egressSince, type ToolStep } from "../tool-env";

/**
 * The payment checks of a contained target (ROADMAP.md, Phase 6B). Every condition is asked here once more, at
 * the last moment: the settings a person confirmed, the yes for this one scan, the containment, and that the
 * buyer is signed in. A no to any of them ends the step before anything is sent.
 *
 * What runs is the honest payment that has to go first (scanner-images/egress-proxy/payment-check.ts): an
 * order, the payment at the stand-in provider with a published test card, and the order read back. It all
 * happens inside the proxy, and only the facts come back. It is the positive control, and it reports no
 * finding: the checks that look for a weakness are not built yet, and this step says so.
 */
export const paymentFlowStep: ToolStep = async (env) => {
  const { config, refused } = env.state.paymentFlow;
  if (refused || !config) throw new StepSkip(`Not run: ${refused ?? "it was not set up."}`);
  const unsettled = await unsettledOn(env.ctx.db, { targetId: env.targetId, baseUrl: env.baseUrl });
  if (unsettled) throw new StepSkip(`Not run: ${unsettled}`);
  if (!env.state.sessions.has(config.owner)) throw new StepSkip("Not run: the identity that buys is not signed in.");
  if (!(await env.proxy.verify(config.owner))) throw new StepSkip("Not run: the session of the identity that buys has ended and could not be renewed.");
  const lost = await env.state.stillContained();
  if (lost) throw new StepSkip(`Not run: ${lost}`);

  // Opened here, for this one call, and kept in nothing: not in the state of the scan, a log or a summary.
  const secrets = await paymentSecretsOf(env.ctx.db, env.targetId).catch((error: unknown) => {
    throw new StepSkip(`Not run: ${error instanceof VaultError ? "the saved secrets of the stand-in cannot be read with this QAPHELA_SECRET_KEY. Enter them again in the payment checks of the target." : "the secrets of the stand-in could not be read."}`);
  });
  if (!secrets) throw new StepSkip("Not run: the payment checks of the target were removed.");
  const cancelled = new Promise<never>((_resolve, reject) => {
    const stop = () => reject(new StepError("Cancelled."));
    if (env.signal.aborted) stop();
    else env.signal.addEventListener("abort", stop, { once: true });
  });
  const mark = egressMark(env);
  const facts = await Promise.race([env.proxy.checkPayment(secrets.controlToken), cancelled]).catch((error: unknown) => {
    throw error instanceof StepError ? error : new StepError(error instanceof Error ? error.message : "The payment checks could not be run.");
  });
  env.state.paymentFacts = facts;
  for (const note of facts.notes) env.log.system(note);

  // What this step itself sent, from the proxy's own log: to the target as the buyer, and to the stand-in. To nothing else.
  const sent = (await egressSince(env, mark)).filter((entry) => entry.kind === "payment" || entry.kind === "provider");
  const elsewhere = sent.filter((entry) => entry.decision === "deny");
  if (elsewhere.length > 0) env.log.system(`The proxy refused ${elsewhere.length} request(s) of this step.`);
  const calls = `${sent.filter((entry) => entry.kind === "payment" && entry.decision === "allow").length} request(s) went to the target as the buyer and ${sent.filter((entry) => entry.kind === "provider" && entry.decision === "allow").length} to the stand-in provider at ${config.provider}, and none anywhere else.`;
  const record = `The stand-in's own record shows ${facts.standIn.merchant} call(s) of the application, ${facts.standIn.payer} of a payer and ${facts.standIn.messages} message(s) to the application during it.`;
  const notBuilt = "The checks that look for a weakness are not built yet, so this says nothing about how safe the payments of this target are, and reports no finding.";
  if (!facts.worked || !facts.baseline) return { summary: `The honest payment did not go through, so nothing can be concluded. ${facts.notes.join(" ")} ${calls} ${record}`, value: undefined };
  const { amount, currency, cardLast4, messageStatus } = facts.baseline;
  return {
    summary: `The honest payment went through: an order was paid at the stand-in provider with the test card that ends in ${cardLast4}, ${(amount / 100).toFixed(2)} ${currency}. The buyer read the order back as paid, and the stand-in's record shows the payment as paid and its message as taken by the target (${messageStatus}). No real card was used and no real money moved. ${calls} ${record} ${notBuilt}`,
    value: undefined,
  };
};
