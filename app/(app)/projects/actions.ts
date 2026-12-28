"use server";

import { existsSync, statSync } from "node:fs";
import { isAbsolute } from "node:path";
import { eq } from "drizzle-orm";
import { revalidatePath } from "next/cache";
import { z } from "zod";
import { getDb } from "@/db/client";
import { projects } from "@/db/schema";
import { LOCAL_USER_ID } from "@/db/seed";
import { type ActionResult, failure } from "@/lib/action-result";
import { logAction } from "@/lib/audit";
import { IMAGE_NAME } from "@/lib/docker/save-image";
import { systemClock } from "@/lib/clock";
import { rememberProject } from "@/lib/project";

const STACKS = ["", "Next.js", "Laravel", "Yii", "Other"] as const;

export interface ProjectInput {
  id?: string;
  name: string;
  stack: string;
  repoPath: string;
  /** Names of container images, separated by commas or new lines. */
  images?: string;
}

function validate(input: ProjectInput) {
  const errors: Record<string, string> = {};
  const name = input.name.trim();
  if (name.length === 0) errors.name = "Give the project a name.";
  else if (name.length > 80) errors.name = "Keep the name under 80 characters.";
  if (!STACKS.includes(input.stack as (typeof STACKS)[number])) errors.stack = "Choose a stack from the list.";
  const repoPath = input.repoPath.trim();
  if (repoPath.length > 0) {
    if (!isAbsolute(repoPath)) errors.repoPath = "Enter the full path, for example C:\\dev\\my-app.";
    else if (!existsSync(repoPath) || !statSync(repoPath).isDirectory()) errors.repoPath = "That folder does not exist on this machine.";
  }
  const images = [...new Set((input.images ?? "").split(/[\n,]/).map((one) => one.trim()).filter(Boolean))];
  if (images.length > 5) errors.images = "Name at most five images.";
  else if (!images.every((one) => IMAGE_NAME.test(one))) errors.images = "Write each image as Docker names it, for example my-app:latest.";
  return { errors, value: { name, stack: input.stack || null, repoPath: repoPath || null, images: images.length > 0 ? images : null } };
}

export async function saveProjectAction(input: ProjectInput): Promise<ActionResult<{ id: string }>> {
  try {
    const { errors, value } = validate(input);
    if (Object.keys(errors).length > 0) return { ok: false, error: "Check the marked fields.", fieldErrors: errors };
    const db = getDb();
    const now = systemClock.now();
    let id = input.id;
    if (id) {
      if (!z.uuid().safeParse(id).success) return { ok: false, error: "No such project." };
      const updated = await db.update(projects).set({ ...value, updatedAt: now }).where(eq(projects.id, id)).returning({ id: projects.id });
      if (updated.length === 0) return { ok: false, error: "No such project." };
      await logAction(db, systemClock, { action: "project.updated", subjectType: "project", subjectId: id, projectId: id, userId: LOCAL_USER_ID, detail: value });
    } else {
      const [created] = await db.insert(projects).values({ ...value, createdBy: LOCAL_USER_ID, createdAt: now, updatedAt: now }).returning({ id: projects.id });
      if (!created) return { ok: false, error: "The project was not saved." };
      id = created.id;
      await logAction(db, systemClock, { action: "project.created", subjectType: "project", subjectId: id, projectId: id, userId: LOCAL_USER_ID, detail: value });
      await rememberProject(id);
    }
    revalidatePath("/", "layout");
    return { ok: true, value: { id } };
  } catch (error) {
    return failure(error);
  }
}

/** Make a project the one the dashboard shows. */
export async function switchProjectAction(id: string): Promise<ActionResult> {
  try {
    if (!z.uuid().safeParse(id).success) return { ok: false, error: "No such project." };
    const [project] = await getDb().select({ id: projects.id }).from(projects).where(eq(projects.id, id)).limit(1);
    if (!project) return { ok: false, error: "No such project." };
    await rememberProject(project.id);
    revalidatePath("/", "layout");
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}
