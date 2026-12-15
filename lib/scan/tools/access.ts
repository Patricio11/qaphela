import { and, eq, inArray } from "drizzle-orm";
import { accessRoutes, accessRules, projects, scanIdentities } from "@/db/schema";
import { type AccessInput, compareAccess, type Subject } from "@/lib/engine/access";
import { redactSecrets } from "@/lib/engine/redact";
import type { ObservationDraft } from "@/lib/engine/types";
import { inScope } from "@/lib/scope";
import { cleanUrl } from "@/lib/traffic/clean";
import { DENIED_HEADER } from "@/scanner-images/egress-proxy/proxy";
import { readSourceRoutes } from "../source-routes";
import { StepError, StepSkip } from "../steps";
import { egressMark, egressSince, plural, storedSentence, type ToolStep } from "../tool-env";

/** Rule 9: an address can carry a token in its query, and evidence quotes the address. */
function cleanDraft(draft: ObservationDraft): ObservationDraft {
  const { location, evidence } = draft;
  if (location.kind !== "url" || evidence.kind !== "http") return draft;
  const [before, after] = [new URL(location.value), new URL(cleanUrl(location.value))];
  const request = redactSecrets(evidence.request.split(before.pathname + before.search).join(after.pathname + after.search));
  return { ...draft, location: { ...location, value: after.toString() }, evidence: { ...evidence, request } };
}

/** Ask for the same things as every identity and as nobody, and compare (lib/engine/access.ts). Reads only. */
export const accessStep: ToolStep = async (env) => {
  const { db, clock } = env.ctx;
  const ids = [...env.state.sessions.keys()];
  if (ids.length === 0) throw new StepSkip("Not run: no identity is signed in, so there is nobody to compare.");

  const [identities, rules, [project]] = await Promise.all([
    db.select({ id: scanIdentities.id, label: scanIdentities.label, role: scanIdentities.role, settings: scanIdentities.settings }).from(scanIdentities).where(and(eq(scanIdentities.targetId, env.targetId), inArray(scanIdentities.id, ids))).orderBy(scanIdentities.createdAt),
    db.select().from(accessRules).where(eq(accessRules.targetId, env.targetId)),
    db.select({ repoPath: projects.repoPath }).from(projects).where(eq(projects.id, env.projectId)),
  ]);
  const origin = new URL(env.baseUrl).origin;
  const source = project?.repoPath ? await readSourceRoutes(project.repoPath) : [];
  if (project?.repoPath) env.log.system(source.length > 0 ? `Read ${source.length} routes from the source in ${project.repoPath}.` : `No Next.js routes were found in ${project.repoPath}. Other frameworks are not read yet.`);

  const subjects: Subject[] = [
    { id: null, label: "Signed out", role: "", markers: [] },
    ...identities.map((i) => ({ id: i.id, label: i.label, role: i.role, markers: i.settings.markers ?? [], username: i.settings.username, checkUrl: origin + i.settings.checkPath })),
  ];
  const ask: AccessInput["ask"] = async (as, url, headers) => {
    if (env.signal.aborted) throw new StepError("Cancelled.");
    try {
      const got = await env.proxy.ask(as, url, headers);
      const own = got.headers[DENIED_HEADER];
      const blocked = own === undefined ? undefined : own === "denied" ? (/\((.*)\)/.exec(got.body)?.[1] ?? "refused by the proxy") : "the target did not answer";
      return { status: got.status, body: got.body, contentType: String(got.headers["content-type"] ?? ""), ...(blocked ? { blocked } : {}) };
    } catch (error) {
      return { status: 0, body: "", contentType: "", blocked: error instanceof Error ? error.message : "no answer" };
    }
  };

  const mark = egressMark(env);
  const result = await compareAccess({
    baseUrl: env.baseUrl,
    subjects,
    reached: env.state.reached,
    source,
    rules: rules.map((rule) => ({ route: rule.route, subject: rule.identityId, expected: rule.expected })),
    inScope: (url) => inScope(env.scope, url).allowed,
    ask,
    endedSessions: async () => {
      const ended: string[] = [];
      for (const { id } of identities) if (!(await env.proxy.verify(id))) ended.push(id);
      return ended;
    },
  });
  if (env.signal.aborted) throw new StepError("Cancelled.");

  for (const note of new Set(result.notes)) env.log.system(note);
  const written = (await egressSince(env, mark)).filter((entry) => entry.decision === "allow" && entry.kind !== "login" && entry.method !== "GET");
  // It cannot happen: the proxy makes every one of these a GET. If it ever does, the scan must say so.
  if (written.length > 0) throw new StepError(`This step sent ${written.length} request(s) that were not reads. That is a fault in Qaphela. Please do not use this scan.`);

  const stored = await env.store(result.findings.map(({ draft, as }) => ({ ...cleanDraft(draft), seenAs: as })));
  for (let i = 0; i < result.rows.length; i += 100) {
    await db.insert(accessRoutes).values(
      result.rows.slice(i, i + 100).map((row) => ({ scanId: env.scanId, projectId: env.projectId, targetId: env.targetId, route: row.route, example: row.example ? cleanUrl(row.example) : null, source: row.source, sourceFile: row.sourceFile, cells: row.cells, createdAt: clock.now() })),
    );
  }
  const withoutText = identities.filter((i) => !i.settings.markers?.length);
  return {
    summary:
      `Compared ${plural(result.rows.length, "route")} across ${plural(identities.length, "identity", "identities")} and a visitor, with ${plural(result.requests, "read")}. ${plural(result.recordsCompared, "record")} asked for by someone other than the owner. ${storedSentence(stored)}` +
      (withoutText.length > 0 ? ` No private text is set for ${withoutText.map((i) => i.label).join(", ")}, so a leak from there cannot be proven.` : ""),
    value: undefined,
  };
};
