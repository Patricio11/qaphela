import { amountDrafts } from "@/lib/engine/payment-amount";
import { callbackDrafts } from "@/lib/engine/payment-callbacks";
import { raceDrafts } from "@/lib/engine/payment-race";
import { returnDrafts } from "@/lib/engine/payment-return";
import { whoseDrafts } from "@/lib/engine/payment-whose";
import { VaultError } from "@/lib/vault";
import { unsettledOn } from "@/lib/writes/changes";
import { paymentSecretsOf } from "@/lib/writes/payment";
import { PAYMENT_REMAINING, paymentAmountWords, paymentCallbackWords, paymentFlowWords, paymentRaceWords, paymentReturnWords, paymentWhoseWords } from "../payment-flow-sentences";
import { StepError, StepSkip } from "../steps";
import { egressMark, egressSince, storedSentence, type ToolStep } from "../tool-env";

/**
 * The payment checks of a contained target (ROADMAP.md, Phase 6B). Every condition is asked here once more, at
 * the last moment: the settings a person confirmed, the yes for this one scan, the containment, and that the
 * buyer is signed in. A no to any of them ends the step before anything is sent.
 *
 * What runs is the honest payment that has to go first (scanner-images/egress-proxy/payment-check.ts): an
 * order, the payment at the stand-in provider with a published test card, and the order read back. It all
 * happens inside the proxy, and only the facts come back. It is the positive control, and it reports no
 * finding: the checks that look for a weakness are not built yet, and this step says so. The words are shared with
 * the panel on the page of the scan (lib/scan/payment-flow-sentences.ts).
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
  const facts = await Promise.race([env.proxy.checkPayment({ webhookSecret: secrets.webhookSecret, controlToken: secrets.controlToken }), cancelled]).catch((error: unknown) => {
    throw error instanceof StepError ? error : new StepError(error instanceof Error ? error.message : "The payment checks could not be run.");
  });
  env.state.paymentFacts = facts;
  for (const note of facts.notes) env.log.system(note);
  for (const one of facts.callbacks ?? []) env.log.system(one.detail);
  for (const one of facts.amounts ?? []) env.log.system(one.detail);
  for (const one of facts.returns ?? []) env.log.system(one.detail);
  for (const one of facts.races ?? []) env.log.system(one.detail);
  for (const one of facts.whose ?? []) env.log.system(one.detail);
  // The message, amount, return page, twice-at-once and whose-payment checks report findings; the honest payment itself reports none.
  const origin = new URL(env.baseUrl).origin;
  const stored = await env.store([
    ...callbackDrafts(facts, { origin, webhook: config.webhook }),
    ...amountDrafts(facts, { origin, orderPath: config.order.path, webhook: config.webhook }),
    ...(config.returnPath ? returnDrafts(facts, { origin, returnPath: config.returnPath }) : []),
    ...raceDrafts(facts, { origin, refundPath: config.refundPath, voucher: config.voucher }),
    ...(config.other ? whoseDrafts(facts, { origin, readPath: config.read.path, cancelPath: config.cancelPath, refundPath: config.refundPath }) : []),
  ]);

  // What this step itself sent, from the proxy's own log: to the target as the buyer, and to the stand-in. To nothing else.
  const sent = (await egressSince(env, mark)).filter((entry) => entry.kind === "payment" || entry.kind === "provider");
  const elsewhere = sent.filter((entry) => entry.decision === "deny");
  if (elsewhere.length > 0) env.log.system(`The proxy refused ${elsewhere.length} request(s) of this step.`);
  const calls = `${sent.filter((entry) => entry.kind === "payment" && entry.decision === "allow").length} request(s) went to the target as the buyer and ${sent.filter((entry) => entry.kind === "provider" && entry.decision === "allow").length} to the stand-in provider at ${config.provider}, and none anywhere else.`;
  const words = paymentFlowWords(facts);
  if (!facts.worked || !facts.baseline) return { summary: `${words.outcome} ${facts.notes.join(" ")} ${calls} ${words.record}`, value: undefined };
  const callbacks = paymentCallbackWords(facts);
  const amounts = paymentAmountWords(facts);
  const returns = paymentReturnWords(facts);
  const races = paymentRaceWords(facts);
  const whose = paymentWhoseWords(facts);
  return { summary: `${words.outcome} ${words.proof.join(" ")} No real card was used and no real money moved. ${callbacks.summary} ${amounts.summary} ${returns.summary} ${races.summary} ${whose.summary} ${storedSentence(stored)} ${calls} ${words.record} ${PAYMENT_REMAINING}`, value: undefined };
};
