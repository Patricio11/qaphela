import { eq } from "drizzle-orm";
import { scanIdentities } from "@/db/schema";
import { sessionDrafts } from "@/lib/engine/session-findings";
import { StepError, StepSkip } from "../steps";
import { storedSentence, type ToolStep } from "../tool-env";

/**
 * Test one identity's session: how it starts, what the server checks of it, and whether signing out ends
 * it. It signs in once more for this, and runs after every other signed-in step, because signing out can
 * end all of an account's sessions.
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
  const stored = await env.store(sessionDrafts(facts, { label: identity.label, checkUrl, loginUrl: row.settings.loginPath ? origin + row.settings.loginPath : checkUrl }));
  const tested = [
    facts.cookies.some((cookie) => cookie.needed) ? "its cookie's flags" : null,
    facts.credentials.length > 0 ? "made-up credentials" : null,
    facts.fixation === null ? null : "its identifier at sign-in",
    facts.logout ? "signing out" : null,
  ].filter((one) => one !== null);
  return { summary: `${tested.length > 0 ? `Tested ${tested.join(", ")}.` : "Nothing could be tested."} ${storedSentence(stored)}${facts.notes.length > 0 ? ` ${facts.notes.join(" ")}` : ""}`, value: undefined };
};
