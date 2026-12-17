import { and, eq, inArray } from "drizzle-orm";
import { accessRoutes, accessRules, scanIdentities } from "@/db/schema";
import { compareAccess, type Subject } from "@/lib/engine/access";
import { inScope } from "@/lib/scope";
import { cleanUrl } from "@/lib/traffic/clean";
import { askAs } from "../ask";
import { cleanDraft } from "../clean-draft";
import { StepError, StepSkip } from "../steps";
import { withRoles } from "./roles";
import { egressMark, egressSince, plural, storedSentence, type ToolStep } from "../tool-env";

/** Ask for the same things as every identity and as nobody, and compare (lib/engine/access.ts). Reads only. */
export const accessStep: ToolStep = async (env) => {
  const { db, clock } = env.ctx;
  const ids = [...env.state.sessions.keys()];
  if (ids.length === 0) throw new StepSkip("Not run: no identity is signed in, so there is nobody to compare.");

  const [identities, rules] = await Promise.all([
    db.select({ id: scanIdentities.id, label: scanIdentities.label, role: scanIdentities.role, kind: scanIdentities.kind, settings: scanIdentities.settings }).from(scanIdentities).where(and(eq(scanIdentities.targetId, env.targetId), inArray(scanIdentities.id, ids))).orderBy(scanIdentities.createdAt),
    db.select().from(accessRules).where(eq(accessRules.targetId, env.targetId)),
  ]);
  const origin = new URL(env.baseUrl).origin;
  const mark = egressMark(env);
  const source = env.state.source?.routes ?? [];

  const subjects = await withRoles(env, [
    { id: null, label: "Signed out", role: "", markers: [] },
    ...identities.map((i) => ({ id: i.id, label: i.label, role: i.role, markers: i.settings.markers ?? [], username: i.settings.username, checkUrl: origin + i.settings.checkPath, passwordOnly: (i.kind === "form" || i.kind === "json") && !i.settings.otpField })),
  ] satisfies Subject[]);
  for (const { label, evidence } of env.state.roles.values()) for (const sentence of evidence) env.log.system(`${label}: ${sentence}`);

  const result = await compareAccess({
    baseUrl: env.baseUrl,
    subjects,
    reached: env.state.reached,
    source,
    rules: rules.map((rule) => ({ route: rule.route, subject: rule.identityId, expected: rule.expected })),
    inScope: (url) => inScope(env.scope, url).allowed,
    ask: (as, url, headers) => askAs(env, as, url, headers),
    endedSessions: async () => {
      const ended: string[] = [];
      for (const { id } of identities) if (!(await env.proxy.verify(id))) ended.push(id);
      return ended;
    },
  });
  if (env.signal.aborted) throw new StepError("Cancelled.");

  env.state.holding = result.holding;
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
  const waiting = result.waiting > 0 ? ` ${plural(result.waiting, "private text")} reached an account without a role, and ${result.waiting === 1 ? "waits" : "wait"} for a decision in the access table.` : "";
  const withoutText = identities.filter((i) => !i.settings.markers?.length);
  return {
    summary:
      `Compared ${plural(result.rows.length, "route")} across ${plural(identities.length, "identity", "identities")} and a visitor, with ${plural(result.requests, "read")}. ${plural(result.recordsCompared, "record")} asked for by someone other than the owner. ${storedSentence(stored)}${waiting}` +
      (withoutText.length > 0 ? ` No private text is set for ${withoutText.map((i) => i.label).join(", ")}, so a leak from there cannot be proven.` : ""),
    value: undefined,
  };
};
