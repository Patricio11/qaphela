import { randomBytes } from "node:crypto";
import { inArray } from "drizzle-orm";
import { scanIdentities } from "@/db/schema";
import { pageTemplate } from "@/lib/engine/fingerprint";
import { checkHeaders, type HeaderInput } from "@/lib/engine/header-checks";
import { inScope } from "@/lib/scope";
import { DENIED_HEADER } from "@/scanner-images/egress-proxy/proxy";
import { cleanDraft } from "../clean-draft";
import { StepError } from "../steps";
import { egressMark, egressSince, plural, storedSentence, type ToolStep } from "../tool-env";

const LOOKS_LIKE_A_PAGE = /html|json|xml/i;

/** Our own header checks (lib/engine/header-checks.ts). Reads only. Recon looks at the answers and sends no test header. */
export const headersStep: ToolStep = async (env) => {
  const ids = [...env.state.sessions.keys()];
  const identities = ids.length > 0 ? await env.ctx.db.select({ id: scanIdentities.id, label: scanIdentities.label, kind: scanIdentities.kind }).from(scanIdentities).where(inArray(scanIdentities.id, ids)) : [];

  const seen = new Set<string>();
  // One address per route and reader.
  const fresh = (by: string | null, url: string) => {
    const key = `${by} ${pageTemplate(url)}`;
    return inScope(env.scope, url).allowed && !seen.has(key) && seen.add(key) !== undefined;
  };
  const answered = env.state.reached.filter((one) => one.status >= 200 && one.status < 300 && LOOKS_LIKE_A_PAGE.test(one.contentType));
  const open = [env.baseUrl, ...answered.filter((one) => one.by === null).map((one) => one.url)].filter((url) => fresh(null, url));
  const visited = new Set(answered.filter((one) => one.by === null).map((one) => pageTemplate(one.url)));
  const signedIn = answered.flatMap((one) => {
    const identity = identities.find((i) => i.id === one.by);
    // What no visitor opened comes first: that is where a header could make a difference.
    return identity && fresh(one.by, one.url) ? [{ url: one.url, as: identity.id, label: identity.label, cookie: identity.kind !== "header" && identity.kind !== "json", shared: visited.has(pageTemplate(one.url)) }] : [];
  });
  signedIn.sort((a, b) => Number(a.shared) - Number(b.shared));
  // Addresses that sent the crawl on: the header check reads where to, on an https target.
  const sentOn = new Set<string>();
  const redirects = env.state.reached.flatMap((one) => {
    const identity = identities.find((i) => i.id === one.by);
    const key = `${one.by} ${pageTemplate(one.url)}`;
    if (one.status < 300 || one.status >= 400 || (one.by !== null && !identity) || sentOn.has(key) || !inScope(env.scope, one.url).allowed) return [];
    sentOn.add(key);
    return [{ url: one.url, as: one.by, label: identity?.label ?? null }];
  });

  const probe: HeaderInput["probe"] = async (as, url, headers, key) => {
    if (env.signal.aborted) throw new StepError("Cancelled.");
    try {
      const got = await env.proxy.probe(as, url, headers, key);
      return { status: got.status, headers: got.headers, body: got.body, key: got.key, ...(got.headers[DENIED_HEADER] === undefined ? {} : { blocked: "the proxy answered" }) };
    } catch (error) {
      return { status: 0, headers: {}, body: "", key: "", blocked: error instanceof Error ? error.message : "no answer" };
    }
  };

  const mark = egressMark(env);
  const active = env.profile !== "recon";
  const result = await checkHeaders({ baseUrl: env.baseUrl, open, signedIn, redirects, probe, random: () => `q${randomBytes(6).toString("hex")}`, active });
  if (env.signal.aborted) throw new StepError("Cancelled.");
  for (const note of result.notes) env.log.system(note);
  const written = (await egressSince(env, mark)).filter((entry) => entry.decision === "allow" && entry.kind === "http" && entry.method !== "GET");
  if (written.length > 0) throw new StepError(`This step sent ${written.length} request(s) that were not reads. That is a fault in Qaphela. Please do not use this scan.`);

  const stored = await env.store(result.findings.map(({ draft, as }) => ({ ...cleanDraft(draft), seenAs: as })));
  return {
    summary: `${active ? "Checked the answers' headers, and which request headers the server believes," : "Checked the answers' headers"} with ${plural(result.requests, "read")}. ${storedSentence(stored)}${result.notes.length > 0 ? " Not everything could be tested. See the log." : ""}`,
    value: undefined,
  };
};
