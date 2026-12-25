import { and, desc, eq, isNotNull, lt, ne, sql } from "drizzle-orm";
import { type PaymentRun, scans } from "@/db/schema";
import { checkPaymentPages } from "@/lib/runners/payment";
import { inScope } from "@/lib/scope";
import { askAs } from "../ask";
import { cleanDraft } from "../clean-draft";
import { StepError } from "../steps";
import { egressMark, egressSince, plural, storedSentence, type ToolStep } from "../tool-env";

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1", "host.docker.internal"]);

/**
 * The payment pages of the target and their scripts (lib/runners/payment.ts, ROADMAP.md Phase 6B).
 * Reads only, through the proxy, as whoever reached the page in the crawl. The list is kept with the
 * scan, and the next scan of the target compares its own with it.
 */
export const paymentPagesStep: ToolStep = async (env) => {
  const { db } = env.ctx;
  const inside = (url: string) => /^https?:\/\//.test(url) && inScope(env.scope, url).allowed;
  const reached = env.state.reached.filter((one) => one.status >= 200 && one.status < 300 && /html/i.test(one.contentType) && inside(one.url)).map((one) => ({ url: one.url, by: one.by }));
  const host = new URL(env.baseUrl).hostname.toLowerCase();
  const local = LOCAL_HOSTS.has(host) || host.endsWith(".localhost");

  // The last scan of this target that kept a list, whatever it found.
  const [queued] = await db.select({ at: scans.queuedAt }).from(scans).where(eq(scans.id, env.scanId));
  const [last] = queued
    ? await db
        .select({ payment: sql<PaymentRun | null>`${scans.summary}->'payment'` })
        .from(scans)
        .where(and(eq(scans.targetId, env.targetId), ne(scans.id, env.scanId), lt(scans.queuedAt, queued.at), isNotNull(sql`${scans.summary}->'payment'`)))
        .orderBy(desc(scans.queuedAt))
        .limit(1)
    : [];
  const previous = last?.payment?.pages ?? null;

  const mark = egressMark(env);
  const result = await checkPaymentPages({
    reached,
    previous,
    local,
    ask: async (as, url) => (inside(url) ? askAs(env, as, url) : { status: 0, contentType: "", body: "", blocked: "out of scope" }),
  });
  if (env.signal.aborted) throw new StepError("Cancelled.");
  for (const note of result.notes) env.log.system(note);
  for (const page of result.pages) env.log.system(`A payment page: ${page.url}. ${page.why.join(" ")} ${plural(page.scripts.length, "script")}.`);
  for (const one of result.loose) env.log.system(`Scripts of ${one.host} without a hash, on pages that are no payment pages: ${plural(one.scripts.length, "script")} on ${plural(one.pages.length, "page")}.`);
  const written = (await egressSince(env, mark)).filter((entry) => entry.decision === "allow" && entry.kind === "http" && entry.method !== "GET");
  if (written.length > 0) throw new StepError(`This step sent ${written.length} request(s) that were not reads. That is a fault in Qaphela. Please do not use this scan.`);

  env.state.payment = { pages: result.pages, read: result.read, compared: previous !== null };
  const stored = await env.store(result.drafts.map(cleanDraft));
  const scripts = result.pages.reduce((sum, page) => sum + page.scripts.length, 0);
  const elsewhere = result.loose.length === 0 ? "" : ` On the pages that are no payment pages, ${result.loose.length === 1 ? "one other party serves" : `${result.loose.length} other parties serve`} scripts that the page names no hash of.`;
  return {
    summary:
      result.pages.length === 0
        ? `Read ${plural(result.read, "page")} that the crawl reached for the signs of a payment page: a card field, or a script, frame or form of a payment provider. None has them.${elsewhere}${result.notes.length > 0 ? " More is in the log." : ""}`
        : `Read ${plural(result.read, "page")} that the crawl reached. ${plural(result.pages.length, "payment page")} found, with ${plural(scripts, "script")}, listed on the page of this scan. ${previous === null ? "No scan before this one kept such a list, so nothing was compared." : "The list was compared with the one of the scan before."}${elsewhere} ${storedSentence(stored)}${result.notes.length > 0 ? " More is in the log." : ""}`,
    value: undefined,
  };
};
