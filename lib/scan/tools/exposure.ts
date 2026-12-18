import { and, eq, isNull } from "drizzle-orm";
import { accessRoutes, accessRules } from "@/db/schema";
import type { AccessCell } from "@/lib/engine/access";
import { checkExposure, type ExposureInput } from "@/lib/runners/exposure";
import { inScope } from "@/lib/scope";
import { cleanUrl } from "@/lib/traffic/clean";
import { askAs } from "../ask";
import { cleanDraft } from "../clean-draft";
import { StepError } from "../steps";
import { egressMark, egressSince, plural, storedSentence, type ToolStep } from "../tool-env";

const SIGNED_OUT = "Signed out";

/** What a visitor who is not signed in is handed (lib/runners/exposure.ts). Reads only, through the proxy. */
export const exposureStep: ToolStep = async (env) => {
  const { db, clock } = env.ctx;
  const inside = (url: string) => /^https?:\/\//.test(url) && inScope(env.scope, url).allowed;
  const reached = env.state.reached.filter((one) => one.by === null && one.status >= 200 && one.status < 300 && inside(one.url)).map((one) => ({ url: one.url, contentType: one.contentType }));
  const rules = await db.select({ route: accessRules.route, expected: accessRules.expected }).from(accessRules).where(and(eq(accessRules.targetId, env.targetId), isNull(accessRules.identityId)));

  const ask: ExposureInput["ask"] = async (url) => {
    // The proxy holds every request to the scope. This is said here too, so the reason is in words.
    if (!inside(url)) return { status: 0, contentType: "", body: "", blocked: "out of scope" };
    return askAs(env, null, url);
  };

  const mark = egressMark(env);
  const result = await checkExposure({ baseUrl: env.baseUrl, reached, source: env.state.source?.routes ?? [], rules, ask });
  if (env.signal.aborted) throw new StepError("Cancelled.");
  for (const note of result.notes) env.log.system(note);
  const written = (await egressSince(env, mark)).filter((entry) => entry.decision === "allow" && entry.kind === "http" && entry.method !== "GET");
  if (written.length > 0) throw new StepError(`This step sent ${written.length} request(s) that were not reads. That is a fault in Qaphela. Please do not use this scan.`);

  const stored = await env.store(result.drafts.map(cleanDraft));

  // A line in the access table for each of these routes, so that a person can say whether a visitor may open it.
  if (result.exposed.length > 0) {
    const rows = await db.select({ route: accessRoutes.route, cells: accessRoutes.cells }).from(accessRoutes).where(eq(accessRoutes.scanId, env.scanId));
    const have = new Set(rows.map((row) => row.route));
    // The other readers of the table of this scan, where the comparison made one: a line has a cell for each.
    const others = (rows[0]?.cells ?? []).filter((cell) => cell.subject !== null);
    const lines = result.exposed
      .filter((one) => !have.has(one.route))
      .map((one) => {
        const visitor: AccessCell = { subject: null, label: SIGNED_OUT, outcome: "allowed", status: one.status, detail: one.detail, confirmed: one.expected, proposed: null, finding: one.finding };
        const rest = others.map((cell): AccessCell => ({ subject: cell.subject, label: cell.label, outcome: "untested", status: null, detail: "Not asked as this reader.", confirmed: null, proposed: null, finding: null }));
        return { scanId: env.scanId, projectId: env.projectId, targetId: env.targetId, route: one.route, example: cleanUrl(one.url), source: "crawl" as const, sourceFile: null, cells: [visitor, ...rest], createdAt: clock.now() };
      });
    for (let i = 0; i < lines.length; i += 100) await db.insert(accessRoutes).values(lines.slice(i, i + 100)).onConflictDoNothing();
  }

  const waiting = result.exposed.filter((one) => one.expected === null).length;
  return {
    summary:
      `Looked at what ${plural(result.asked, "route")} that a visitor reached in the crawl ${result.asked === 1 ? "hands" : "hand"} somebody who is not signed in, with ${plural(result.requests, "read")}. ${storedSentence(stored)}` +
      (waiting > 0 ? ` ${plural(waiting, "route")} ${waiting === 1 ? "waits" : "wait"} for a decision in the access table: is a visitor meant to have this?` : "") +
      (result.notes.length > 0 ? " More is in the log." : ""),
    value: undefined,
  };
};
