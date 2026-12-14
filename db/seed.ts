import type { Clock } from "@/lib/clock";
import type { Db } from "./client";
import { users } from "./schema";

/**
 * Part A has one user and no sign-in. That user is a real row with a fixed id, so every
 * `started_by` and every audit row already points at a user when accounts arrive in Phase 11.
 */
export const LOCAL_USER_ID = "00000000-0000-4000-8000-000000000001";

export async function ensureLocalUser(db: Db, clock: Clock): Promise<void> {
  await db
    .insert(users)
    .values({ id: LOCAL_USER_ID, email: "local@qaphela.invalid", name: "Local user", createdAt: clock.now() })
    .onConflictDoNothing();
}
