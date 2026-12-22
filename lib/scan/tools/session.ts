import { eq } from "drizzle-orm";
import { scanIdentities } from "@/db/schema";
import { secondStepDrafts, sessionDrafts } from "@/lib/engine/session-findings";
import { StepError, StepSkip } from "../steps";
import { storedSentence, type ToolStep } from "../tool-env";
import type { SecondStepFacts } from "@/scanner-images/egress-proxy/second-step";

/**
 * Test one identity's session: how it starts, what the server checks of it, and whether signing out ends
 * it. It signs in once more for this, and runs after every other signed-in step, because signing out can
 * end all of an account's sessions. An identity with two-factor codes has its second step tested after that.
 */
export const sessionStep: ToolStep = async (env) => {
  const { identity } = env;
  if (!identity || !env.state.sessions.has(identity.id)) throw new StepSkip(`Not run: ${identity?.label ?? "the identity"} is not signed in.`);
  const [row] = await env.ctx.db.select({ settings: scanIdentities.settings }).from(scanIdentities).where(eq(scanIdentities.id, identity.id)).limit(1);
  if (!row) throw new StepSkip("Not run: this identity has been removed.");
  const facts = await env.proxy.checkSession(identity.id).catch((error: unknown) => {
    throw new StepError(error instanceof Error ? error.message : "The session could not be tested.");
  });
  for (const note of facts.notes) env.log.system(note);

  const origin = new URL(env.baseUrl).origin;
  const checkUrl = origin + row.settings.checkPath;
  const loginUrl = row.settings.loginPath ? origin + row.settings.loginPath : checkUrl;
  const drafts = sessionDrafts(facts, { label: identity.label, checkUrl, loginUrl, secondStep: Boolean(row.settings.otpField) });
  const notes = [...facts.notes];
  let second: SecondStepFacts | null = null;
  if (row.settings.otpField) {
    const pages = env.state.holding.filter((one) => one.owner === identity.id).map(({ url, texts }) => ({ path: url.slice(new URL(url).origin.length), texts }));
    // What was found before this is kept, whatever happens here.
    second = await env.proxy.checkSecondStep(identity.id, pages).catch((error: unknown): SecondStepFacts => ({ skipped: null, reused: null, older: null, notes: [`The second step could not be tested: ${error instanceof Error ? error.message : "no answer."}`] }));
    for (const note of second.notes) env.log.system(note);
    notes.push(...second.notes);
    drafts.push(...secondStepDrafts(second, { label: identity.label, origin, loginUrl }));
  }
  const stored = await env.store(drafts);
  const tested = [
    facts.cookies.some((cookie) => cookie.needed) ? "its cookie's flags" : null,
    facts.credentials.length > 0 ? "made-up credentials" : null,
    facts.fixation === null ? null : "its identifier at sign-in",
    facts.basic === null || facts.basic === undefined ? null : "its password as HTTP Basic",
    facts.gets ? `${facts.gets.tested} GET ${facts.gets.tested === 1 ? "address" : "addresses"} that could end the session` : null,
    facts.logout ? "signing out" : null,
    second?.skipped ? "whether the second step can be skipped" : null,
    second && second.reused !== null ? "whether a code works twice" : null,
    second && second.older !== null ? "an older code" : null,
  ].filter((one) => one !== null);
  return { summary: `${tested.length > 0 ? `Tested ${tested.join(", ")}.` : "Nothing could be tested."} ${storedSentence(stored)}${notes.length > 0 ? ` ${notes.join(" ")}` : ""}`, value: undefined };
};
