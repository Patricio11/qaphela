import { cookies } from "next/headers";
import { asc, eq } from "drizzle-orm";
import { getDb } from "@/db/client";
import { projects } from "@/db/schema";

export const PROJECT_COOKIE = "qaphela-project";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * The project the dashboard is showing. Chosen on the Projects screen and remembered in a cookie.
 * The cookie is only a preference: it is checked against the database, and a missing or stale
 * value falls back to the oldest project. Null means no project exists yet.
 */
export async function currentProject() {
  const db = getDb();
  const chosen = (await cookies()).get(PROJECT_COOKIE)?.value;
  if (chosen && UUID.test(chosen)) {
    const [project] = await db.select().from(projects).where(eq(projects.id, chosen)).limit(1);
    if (project) return project;
  }
  const [first] = await db.select().from(projects).orderBy(asc(projects.createdAt)).limit(1);
  return first ?? null;
}

export async function rememberProject(projectId: string): Promise<void> {
  (await cookies()).set(PROJECT_COOKIE, projectId, { httpOnly: true, sameSite: "lax", path: "/", maxAge: 60 * 60 * 24 * 365 });
}
