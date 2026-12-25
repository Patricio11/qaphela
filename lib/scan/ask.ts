import type { Answer } from "@/lib/engine/access";
import { DENIED_HEADER, REASON_HEADER } from "@/scanner-images/egress-proxy/proxy";
import { StepError } from "./steps";
import type { ToolEnv } from "./tool-env";

/** One GET as an identity or as nobody, for our own comparisons. Says when nothing was sent, or when the answer is not the target's. */
export async function askAs(env: ToolEnv, as: string | null, url: string, headers: Record<string, string> = {}): Promise<Answer> {
  if (env.signal.aborted) throw new StepError("Cancelled.");
  try {
    const got = await env.proxy.ask(as, url, headers);
    const own = got.headers[DENIED_HEADER];
    // The whole reason is in a header of the proxy's answer. Its text says less, so that no crawler reads a file of the source out of it as a link.
    const said = got.headers[REASON_HEADER];
    const blocked = own === undefined ? undefined : own === "denied" ? ((Array.isArray(said) ? said[0] : said) || /\((.*)\)/.exec(got.body)?.[1] || "refused by the proxy") : "the target did not answer";
    return { status: got.status, body: got.body, contentType: String(got.headers["content-type"] ?? ""), ...(blocked ? { blocked } : {}) };
  } catch (error) {
    return { status: 0, body: "", contentType: "", blocked: error instanceof Error ? error.message : "no answer" };
  }
}
