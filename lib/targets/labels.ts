import { and, eq, inArray } from "drizzle-orm";
import type { Db } from "@/db/client";
import { findingLinks, findings, routeLabels, targets } from "@/db/schema";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { LABEL_KINDS, type LabelKind, labelRouteProblem, labelsAt, marksOf, NOTE_MAX, type Placed, type Reach, type ReachMark, reachOf, type RouteLabel, type Step, tidyRoute } from "@/lib/engine/impact";

/**
 * The labels a person gave the routes of a target, and which findings reach them (ROADMAP, Phase 5,
 * impact). Only a person labels. What is worked out here is read when a page is shown and stored nowhere:
 * a label that is added or removed holds for every finding at once.
 */

export const MOST_LABELS = 50;

export const labelsOf = (db: Db, targetId: string) => db.select().from(routeLabels).where(eq(routeLabels.targetId, targetId)).orderBy(routeLabels.kind, routeLabels.route);

type Outcome = { ok: true; targetId: string } | { ok: false; error: string; field?: "route" | "note" | "kind" };

export async function addLabel(db: Db, clock: Clock, input: { targetId: string; kind: string; route: string; note: string; userId: string }): Promise<Outcome> {
  if (!LABEL_KINDS.some((kind) => kind === input.kind)) return { ok: false, error: "Choose what the route is for.", field: "kind" };
  const kind = input.kind as LabelKind;
  const route = tidyRoute(input.route);
  const problem = labelRouteProblem(route);
  if (problem) return { ok: false, error: problem, field: "route" };
  const note = input.note.trim();
  if (note.length > NOTE_MAX) return { ok: false, error: `Keep the note under ${NOTE_MAX} characters.`, field: "note" };
  const [target] = await db.select({ id: targets.id, projectId: targets.projectId }).from(targets).where(eq(targets.id, input.targetId)).limit(1);
  if (!target) return { ok: false, error: "No such target." };
  const have = await labelsOf(db, target.id);
  if (have.some((one) => one.kind === kind && one.route === route)) return { ok: false, error: "This route has that label already.", field: "route" };
  if (have.length >= MOST_LABELS) return { ok: false, error: `A target has at most ${MOST_LABELS} labels. Remove one first.` };
  await db.insert(routeLabels).values({ projectId: target.projectId, targetId: target.id, kind, route, note: note || null, labelledBy: input.userId, labelledAt: clock.now() });
  await logAction(db, clock, { action: "target.route_labelled", subjectType: "target", subjectId: target.id, projectId: target.projectId, userId: input.userId, detail: { kind, route, note: note || null } });
  return { ok: true, targetId: target.id };
}

export async function removeLabel(db: Db, clock: Clock, input: { id: string; userId: string }): Promise<Outcome> {
  const [removed] = await db.delete(routeLabels).where(eq(routeLabels.id, input.id)).returning();
  if (!removed) return { ok: false, error: "This was already removed." };
  await logAction(db, clock, { action: "target.route_label_removed", subjectType: "target", subjectId: removed.targetId, projectId: removed.projectId, userId: input.userId, detail: { kind: removed.kind, route: removed.route, note: removed.note } });
  return { ok: true, targetId: removed.targetId };
}

/** The findings of a target and the links of its attack paths, as the trace reads them. */
async function placedOf(db: Db, targetId: string): Promise<{ placed: Placed[]; steps: Step[] }> {
  const placed = await db.select({ id: findings.id, title: findings.title, location: findings.location }).from(findings).where(eq(findings.targetId, targetId));
  if (placed.length === 0) return { placed, steps: [] };
  const links = await db
    .select({ fromId: findingLinks.findingId, toId: findingLinks.relatedFindingId, state: findingLinks.state })
    .from(findingLinks)
    .where(and(eq(findingLinks.kind, "leads_to"), inArray(findingLinks.findingId, placed.map((one) => one.id))));
  return { placed, steps: links.map((link) => ({ ...link, state: link.state ?? "unproven" })) };
}

/** Which labelled routes one finding reaches, and the labels of its target. */
export async function reachOfFinding(db: Db, finding: Placed & { targetId: string }): Promise<{ labels: RouteLabel[]; reach: Reach[] }> {
  const labels: RouteLabel[] = await labelsOf(db, finding.targetId);
  if (labels.length === 0) return { labels, reach: [] };
  const { placed, steps } = await placedOf(db, finding.targetId);
  return { labels, reach: reachOf(finding, labels, placed, steps) };
}

/**
 * For a list of findings: of every finding of the project that reaches a labelled route, its marks. A
 * project without a label costs one query. Worked out when the list is shown, as on the page of a finding.
 */
export async function marksOfProject(db: Db, projectId: string): Promise<{ marks: Map<string, ReachMark[]>; kinds: LabelKind[] }> {
  const all = await db.select().from(routeLabels).where(eq(routeLabels.projectId, projectId));
  const marks = new Map<string, ReachMark[]>();
  for (const targetId of new Set(all.map((label) => label.targetId))) {
    const labels = all.filter((label) => label.targetId === targetId);
    const { placed, steps } = await placedOf(db, targetId);
    for (const finding of placed) {
      const own = marksOf(reachOf(finding, labels, placed, steps));
      if (own.length > 0) marks.set(finding.id, own);
    }
  }
  return { marks, kinds: LABEL_KINDS.filter((kind) => all.some((label) => label.kind === kind)) };
}

/** For the page of a target: of each label, how many findings are at its route and how many more lead to it. */
export async function labelCounts(db: Db, targetId: string): Promise<Map<string, { at: number; leads: number }>> {
  const labels: RouteLabel[] = await labelsOf(db, targetId);
  const counts = new Map(labels.map((label) => [label.id, { at: 0, leads: 0 }]));
  if (labels.length === 0) return counts;
  const { placed, steps } = await placedOf(db, targetId);
  for (const finding of placed) {
    const here = new Set(labelsAt(finding.location, labels).map((label) => label.id));
    for (const id of here) counts.get(id)!.at++;
    if (steps.length === 0) continue;
    const led = new Set(reachOf(finding, labels, placed, steps).filter((one) => one.how === "leads" && !here.has(one.label.id)).map((one) => one.label.id));
    for (const id of led) counts.get(id)!.leads++;
  }
  return counts;
}
