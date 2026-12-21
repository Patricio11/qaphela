import { randomBytes } from "node:crypto";
import { and, eq, isNull } from "drizzle-orm";
import { accessRules } from "@/db/schema";
import { checkVisitor, laravelCandidates, nextCandidates, rowLine, type VisitorCandidate, type VisitorInput, yiiCandidates } from "@/lib/runners/route-visitor";
import { inScope } from "@/lib/scope";
import { askAs } from "../ask";
import { cleanDraft } from "../clean-draft";
import { StepError, StepSkip } from "../steps";
import { egressMark, egressSince, plural, storedSentence, type ToolStep } from "../tool-env";
import { sourceFolder } from "./deps";
import { gapInputOf } from "./routes";

/**
 * What the rules of the step `routes` report, asked of the running target as a visitor
 * (lib/runners/route-visitor.ts). Reads only, through the proxy, and only routes that the source says
 * only read. The comparison of the source is made again here from the same inventory, so the step
 * needs nothing that another step stored.
 */
export const routeVisitorStep: ToolStep = async (env) => {
  const folder = await sourceFolder(env, "what its rules report asked for as a visitor");
  const source = env.state.source;
  if (!source) throw new StepSkip("The routes of the source were not read, so there is nothing of it to ask the target for.");
  const candidates: VisitorCandidate[] = [
    ...nextCandidates(await gapInputOf(folder, source), source.routes),
    ...(source.guarded ? laravelCandidates(source.guarded, source.routes, source.folder ?? "") : []),
    ...(source.yiiGuarded ? yiiCandidates(source.yiiGuarded, source.routes) : []),
  ];
  if (candidates.length === 0) return { summary: "The rules of the source report no route that no check of the caller stands before, so nothing was asked of the target.", value: undefined };

  const inside = (url: string) => /^https?:\/\//.test(url) && inScope(env.scope, url).allowed;
  const seen = [...env.state.reached.filter((one) => one.status >= 200 && one.status < 300).map((one) => one.url), ...(env.state.again ? [env.state.again] : [])].filter(inside);
  const rules = await env.ctx.db.select({ route: accessRules.route, expected: accessRules.expected }).from(accessRules).where(and(eq(accessRules.targetId, env.targetId), isNull(accessRules.identityId)));
  const ask: VisitorInput["ask"] = async (url) => {
    // The proxy holds every request to the scope. This is said here too, so the reason is in words.
    if (!inside(url)) return { status: 0, contentType: "", body: "", blocked: "out of scope" };
    return askAs(env, null, url);
  };

  const mark = egressMark(env);
  const result = await checkVisitor({ baseUrl: env.baseUrl, candidates, seen, source: source.routes, rules, ask, random: () => `qaphela-${randomBytes(6).toString("hex")}` });
  if (env.signal.aborted) throw new StepError("Cancelled.");
  for (const row of result.rows) env.log.system(rowLine(row));
  const written = (await egressSince(env, mark)).filter((entry) => entry.decision === "allow" && entry.kind === "http" && entry.method !== "GET");
  if (written.length > 0) throw new StepError(`This step sent ${written.length} request(s) that were not reads. That is a fault in Qaphela. Please do not use this scan.`);

  const stored = await env.store(result.drafts.map(cleanDraft));
  const count = (outcome: string) => result.rows.filter((row) => row.outcome === outcome).length;
  const [opens, refused, held, noAddress] = [count("opens"), count("refused"), count("held"), count("no-address")];
  const unclear = result.rows.length - opens - refused - held - noAddress;
  return {
    summary:
      `The rules of the source report ${plural(result.rows.length, "route")} that no check of the caller stands before. Those that only read were asked for as a visitor, with ${plural(result.requests, "read")}, the controls among them: ` +
      `${opens} ${opens === 1 ? "opens" : "open"} to a visitor, ${refused} ${refused === 1 ? "is" : "are"} refused on this target by a check that the rule did not see` +
      `${unclear > 0 ? `, and ${unclear} gave no clear answer` : ""}.` +
      (held > 0 ? ` ${plural(held, "route")} ${held === 1 ? "was" : "were"} not asked for, because ${held === 1 ? "it changes" : "they change"} something or may.` : "") +
      (noAddress > 0 ? ` ${plural(noAddress, "route")} ${noAddress === 1 ? "names" : "name"} a record of which the crawl saw no address, and none is guessed.` : "") +
      ` ${storedSentence(stored)} Each route is in the log.`,
    value: undefined,
  };
};
