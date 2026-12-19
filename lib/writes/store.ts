import { randomUUID } from "node:crypto";
import { and, desc, eq, isNotNull, ne, sql } from "drizzle-orm";
import type { Db } from "@/db/client";
import { exchanges, targets, writeRecipes } from "@/db/schema";
import type { ActionResult } from "@/lib/action-result";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { NEVER, requestName, viewPath, type WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import { type RecipeInput, recipeOf } from "./input";
import { disposableProblem, recipeProblemOn } from "./permission";
import { fromTraffic, type Proposal } from "./proposals";

/** Write recipes of a target: proposed, confirmed by a person, or removed. Every change is audited. */

interface Who {
  targetId: string;
  userId: string;
}

const MAX_RECIPES = 200;
const createPath = sql`${writeRecipes.recipe}->'create'->>'path'`;

async function targetOf(db: Db, targetId: string) {
  const [target] = await db.select().from(targets).where(eq(targets.id, targetId)).limit(1);
  return target ?? null;
}

/** The recipes of a target, each with what stands in its way. Judged now, not when it was proposed. */
export async function recipesOf(db: Db, target: typeof targets.$inferSelect) {
  const rows = await db.select().from(writeRecipes).where(eq(writeRecipes.targetId, target.id)).orderBy(createPath);
  return rows.map((row) => {
    const problem = recipeProblemOn(target, row.recipe);
    return { ...row, problem, manual: problem?.startsWith(NEVER) ?? false };
  });
}

export async function confirmedRecipes(db: Db, targetId: string): Promise<WriteRecipe[]> {
  const rows = await db.select({ recipe: writeRecipes.recipe }).from(writeRecipes).where(and(eq(writeRecipes.targetId, targetId), isNotNull(writeRecipes.confirmedAt))).orderBy(writeRecipes.createdAt, writeRecipes.id);
  return rows.map((row) => row.recipe);
}

/** Store proposals. One address is proposed once, so what a person already edited or confirmed stays. */
export async function propose(db: Db, clock: Clock, who: Who, source: "traffic" | "openapi", proposals: Proposal[]): Promise<ActionResult<{ added: number; known: number }>> {
  const target = await targetOf(db, who.targetId);
  if (!target) return { ok: false, error: "No such target." };
  const held = await db.$count(writeRecipes, eq(writeRecipes.targetId, target.id));
  if (held + proposals.length > MAX_RECIPES) return { ok: false, error: `A target keeps at most ${MAX_RECIPES} recipes. Remove some first.` };
  const now = clock.now();
  const rows = proposals.map((proposal) => {
    const id = randomUUID();
    return { id, projectId: target.projectId, targetId: target.id, source, recipe: { ...proposal, id }, createdAt: now, updatedAt: now };
  });
  const added = rows.length > 0 ? await db.insert(writeRecipes).values(rows).onConflictDoNothing().returning({ id: writeRecipes.id }) : [];
  if (added.length > 0) {
    await logAction(db, clock, { action: "write_recipe.proposed", subjectType: "target", subjectId: target.id, projectId: target.projectId, userId: who.userId, detail: { source, added: added.length } });
  }
  return { ok: true, value: { added: added.length, known: rows.length - added.length } };
}

export async function proposeFromTraffic(db: Db, clock: Clock, who: Who): Promise<ActionResult<{ added: number; known: number }>> {
  const seen = await db
    .select({ method: exchanges.method, url: exchanges.url, requestHeaders: exchanges.requestHeaders, requestBody: exchanges.requestBody, status: exchanges.status })
    .from(exchanges)
    .where(and(eq(exchanges.targetId, who.targetId), isNotNull(exchanges.importId)))
    .orderBy(desc(exchanges.id))
    .limit(5000);
  return propose(db, clock, who, "traffic", fromTraffic(seen));
}

/** Confirm a recipe as the person left it. `confirmed` is the tick, checked here and not only in the browser. */
export async function confirmRecipe(db: Db, clock: Clock, who: Who & { recipeId: string }, input: RecipeInput, confirmed: boolean): Promise<ActionResult> {
  const target = await targetOf(db, who.targetId);
  const [row] = await db.select().from(writeRecipes).where(and(eq(writeRecipes.id, who.recipeId), eq(writeRecipes.targetId, who.targetId))).limit(1);
  if (!target || !row) return { ok: false, error: "No such recipe." };
  const closed = disposableProblem(target);
  if (closed) return { ok: false, error: `${closed} A recipe can be confirmed only on a disposable target.` };
  const read = recipeOf(row.id, input);
  if (!read.ok) return { ok: false, error: "Check the marked fields.", fieldErrors: read.fieldErrors };
  const problem = recipeProblemOn(target, read.recipe);
  if (problem) return { ok: false, error: problem };
  if (confirmed !== true) return { ok: false, error: "Check the marked fields.", fieldErrors: { confirmed: "Tick the box to confirm that you checked the requests." } };
  const [twin] = await db
    .select({ id: writeRecipes.id })
    .from(writeRecipes)
    .where(and(eq(writeRecipes.targetId, target.id), sql`${createPath} = ${read.recipe.create.path}`, sql`coalesce(${writeRecipes.recipe}->'create'->>'query', '') = ${read.recipe.create.query ?? ""}`, ne(writeRecipes.id, row.id)))
    .limit(1);
  if (twin) return { ok: false, error: "Another recipe already creates records at that address." };
  const now = clock.now();
  await db.update(writeRecipes).set({ recipe: read.recipe, confirmedAt: now, confirmedBy: who.userId, updatedAt: now }).where(eq(writeRecipes.id, row.id));
  // The fields by name only: a person may have typed anything as a value.
  const { create, read: back, update, remove, lookups = [], ownerOnly = false, formToken } = read.recipe;
  await logAction(db, clock, {
    action: "write_recipe.confirmed",
    subjectType: "write_recipe",
    subjectId: row.id,
    projectId: target.projectId,
    userId: who.userId,
    detail: { targetId: target.id, create: requestName("POST", create.path, create.query), fields: Object.keys(create.fields), ...(create.file ? { file: `${create.file.field} (${create.file.kind})` } : {}), update: update ? requestName(update.method, update.path, update.query) : null, delete: remove ? requestName(remove.method, remove.path, remove.body?.query) : null, read: requestName(back.post ? "POST" : "GET", back.path, back.post?.query), reads: lookups.map((one) => requestName("POST", one.path, one.query)), formToken: formToken ? `${formToken.page} to ${formToken.to.name}` : null, ownerOnly, page: viewPath(read.recipe) },
  });
  return { ok: true, value: undefined };
}

export async function removeRecipe(db: Db, clock: Clock, who: Who & { recipeId: string }): Promise<ActionResult> {
  const [removed] = await db.delete(writeRecipes).where(and(eq(writeRecipes.id, who.recipeId), eq(writeRecipes.targetId, who.targetId))).returning();
  if (!removed) return { ok: false, error: "No such recipe." };
  await logAction(db, clock, { action: "write_recipe.removed", subjectType: "write_recipe", subjectId: removed.id, projectId: removed.projectId, userId: who.userId, detail: { targetId: removed.targetId, create: `POST ${removed.recipe.create.path}` } });
  return { ok: true, value: undefined };
}
