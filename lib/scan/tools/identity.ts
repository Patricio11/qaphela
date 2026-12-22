import { buildSiteMap } from "@/lib/engine/sitemap";
import { signIn, SignInError } from "@/lib/identities/sign-in";
import { StepError, StepSkip } from "../steps";
import type { ToolStep } from "../tool-env";

/** Sign one identity in. The steps after it that name the same identity go through the session made here. */
export const signInStep: ToolStep = async (env) => {
  const { identity } = env;
  if (!identity) throw new StepSkip("Not run: no identity was given.");
  try {
    const { proxyUrl, note, checkUrl } = await signIn(env.ctx.db, env.ctx.clock, env.proxy, identity.id, env.baseUrl);
    env.state.sessions.set(identity.id, proxyUrl);
    // It answers only a signed-in user, so it is where the signed-in part of the site starts. The front page need not link to it.
    env.state.siteMap = buildSiteMap(env.scope, [{ method: "GET", url: checkUrl, source: "sign-in", statusCode: 200 }], env.state.siteMap, identity.label).entries;
    return { summary: `${note}${identity.role === "" ? "" : ` Role: ${identity.role}.`} ${env.proxy.activeSignedIn ? "Signed in, attack requests are sent as this identity too: a person allowed it for this target." : "Signed in, the scan only reads."}`, value: undefined };
  } catch (error) {
    if (error instanceof SignInError) throw new StepError(error.message);
    throw error;
  }
};
