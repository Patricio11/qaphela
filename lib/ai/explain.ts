import { and, eq, sql } from "drizzle-orm";
import type { Db } from "@/db/client";
import { findingDetail } from "@/db/queries";
import { findings, projects } from "@/db/schema";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import type { AiNote, FindingLocation } from "@/lib/engine/types";
import { acceptAnswer } from "./answer";
import { briefOf, SYSTEM, userMessage } from "./brief";
import type { AiModel } from "./model";
import { aiModel } from "./settings";
import { sourceAround } from "./source";

/**
 * Ask the model about one finding, check the answer, and keep it beside the finding (ROADMAP.md, Phase 7).
 * It writes to `findings.ai` and nowhere else: no severity, no status, no word of the finding, no new
 * finding. Asked only when a person presses the button, so nothing leaves this computer by itself.
 * Every request is a row in the audit log, with the model and how much was sent, and never what was sent.
 */

export type Explained = { ok: true } | { ok: false; error: string };

export async function explainFinding(db: Db, clock: Clock, input: { findingId: string; userId: string }, given?: AiModel): Promise<Explained> {
  const model = given ?? (await aiModel(db, { needOn: true }));
  if (!model) return { ok: false, error: "The AI layer is off. Save a key and switch it on, on the Integrations screen." };
  const detail = await findingDetail(db, input.findingId);
  if (!detail) return { ok: false, error: "This finding is gone." };
  const { finding } = detail;
  const brief = briefOf({ ...finding, evidence: detail.evidence.map(({ tool, ruleId, identity, evidence }) => ({ tool, ruleId, identity, evidence })), source: await sourceOf(db, finding) });
  const asked = await model.ask(SYSTEM, userMessage(brief));
  const accepted = asked.answer === null ? { ok: false as const, why: asked.problem ?? "There was no answer." } : acceptAnswer(asked.answer, brief);
  await logAction(db, clock, {
    action: accepted.ok ? "ai.explained" : "ai.refused",
    subjectType: "finding",
    subjectId: finding.id,
    projectId: finding.projectId,
    userId: input.userId,
    detail: { provider: model.provider, model: asked.model, evidence: brief.evidence.length, ...(brief.source ? { sourceFile: brief.source.path } : {}), inputTokens: asked.usage.input, outputTokens: asked.usage.output, ...(accepted.ok ? {} : { why: accepted.why }) },
  });
  if (!accepted.ok) return { ok: false, error: accepted.why };
  const note: AiNote = { ...accepted.note, provider: model.provider, model: asked.model, generatedAt: clock.now().toISOString(), readAt: null };
  await db.update(findings).set({ ai: note }).where(eq(findings.id, finding.id));
  return { ok: true };
}

/** The lines around a finding of the source. Nothing for a file in which a secret was found: its other lines are as likely to hold one. */
async function sourceOf(db: Db, finding: { projectId: string; location: FindingLocation }) {
  const at = finding.location;
  if (at.kind !== "file" || at.line === undefined) return null;
  const [project] = await db.select({ repoPath: projects.repoPath }).from(projects).where(eq(projects.id, finding.projectId)).limit(1);
  if (!project?.repoPath) return null;
  const [secret] = await db.select({ id: findings.id }).from(findings).where(and(eq(findings.projectId, finding.projectId), eq(findings.category, "secrets"), sql`${findings.location}->>'value' = ${at.value}`)).limit(1);
  return secret ? null : sourceAround(project.repoPath, at.value, at.line);
}

/** A person says that they read what the AI wrote. From then on it is shown without the mark "not read yet". */
export async function markAiRead(db: Db, clock: Clock, input: { findingId: string; userId: string }): Promise<Explained> {
  const [row] = await db.select({ ai: findings.ai, projectId: findings.projectId }).from(findings).where(eq(findings.id, input.findingId)).limit(1);
  if (!row?.ai) return { ok: false, error: "There is nothing of the AI on this finding." };
  await db.update(findings).set({ ai: { ...row.ai, readAt: clock.now().toISOString() } }).where(eq(findings.id, input.findingId));
  await logAction(db, clock, { action: "ai.read", subjectType: "finding", subjectId: input.findingId, projectId: row.projectId, userId: input.userId, detail: { model: row.ai.model } });
  return { ok: true };
}

/** Take what the AI wrote off a finding. */
export async function removeAiNote(db: Db, clock: Clock, input: { findingId: string; userId: string }): Promise<Explained> {
  const [row] = await db.select({ projectId: findings.projectId }).from(findings).where(eq(findings.id, input.findingId)).limit(1);
  if (!row) return { ok: false, error: "This finding is gone." };
  await db.update(findings).set({ ai: null }).where(eq(findings.id, input.findingId));
  await logAction(db, clock, { action: "ai.removed", subjectType: "finding", subjectId: input.findingId, projectId: row.projectId, userId: input.userId });
  return { ok: true };
}
