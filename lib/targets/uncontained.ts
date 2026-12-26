import { eq } from "drizzle-orm";
import type { Db } from "@/db/client";
import { targets } from "@/db/schema";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { ownershipProblemOutside, type ProofDeps } from "@/lib/ownership/check";
import { isLocalTarget } from "@/lib/writes/permission";

/**
 * Level 3 (ROADMAP 6C): a person declares that a target is a test system outside Docker, which holds only test
 * data and can be reset. Off by default, a switch of its own, audited with the words that were shown.
 *
 * What it opens: the write tests on records that the scan itself makes, and the payment checks against the
 * stand-in provider, without a container whose containment Qaphela checked. Each scan still asks for a yes
 * of its own before it changes anything. What it does not open: the recovery check and the templates that
 * change the target, which stay in a checked container, and anything the proxy refuses at every level.
 *
 * What is lost, and said to the person: Qaphela can no longer check that nothing leaves that system.
 */

/** What the person is told before the yes. Shown as it is, and kept in the audit row. */
export const UNCONTAINED_CONSENT =
  "You say that this target is a test system: it holds only test data, no copy of production data, and it can be reset. With this on, a scan may run its write tests and its payment checks here although the target is not a Docker container that Qaphela checked. The write tests make records, try to read, change and delete them as other accounts, and remove them again where a recipe says how. The payment checks make orders and pay for them with a test card at the stand-in provider. Each scan asks you again before it changes anything. Qaphela cannot check this system: if it sends an email, a text message or a call to another system when a record is made or an order is paid, that leaves it, and Qaphela neither sees nor stops it. If it is set to a real payment provider, the first test payment fails and the payment checks stop, but look at its settings yourself before you say yes. The recovery check and the templates that change a target still run only in a checked container.";

type Outcome = { ok: true } | { ok: false; error: string };

export async function setUncontained(db: Db, clock: Clock, input: { targetId: string; on: boolean; userId: string }, proof?: ProofDeps): Promise<Outcome> {
  const [target] = await db.select().from(targets).where(eq(targets.id, input.targetId)).limit(1);
  if (!target) return { ok: false, error: "No such target." };
  if ((target.uncontainedAt !== null) === input.on) return { ok: true };
  const now = clock.now();
  if (input.on) {
    // Here a wrong address would be changed, not only read: the proof is asked whatever the platform is set to.
    const unproven = await ownershipProblemOutside(db, clock, target, proof);
    if (unproven) return { ok: false, error: `It is not proven that ${new URL(target.baseUrl).host} is yours. ${unproven} The page of the target says what to put where.` };
    // The declaration says what "disposable" says, so it stands for it where that box could not be ticked.
    const alsoDisposable = target.disposableConfirmedAt === null;
    await db.update(targets).set({ uncontainedAt: now, uncontainedBy: input.userId, ...(alsoDisposable ? { disposableConfirmedAt: now } : {}), updatedAt: now }).where(eq(targets.id, target.id));
    await logAction(db, clock, { action: "target.uncontained_declared", subjectType: "target", subjectId: target.id, projectId: target.projectId, userId: input.userId, detail: { baseUrl: target.baseUrl, alsoDisposable, told: UNCONTAINED_CONSENT } });
    return { ok: true };
  }
  // A target that is not on this computer and no container was disposable only by this declaration.
  const noLongerDisposable = target.disposableConfirmedAt !== null && !isLocalTarget(target);
  await db.update(targets).set({ uncontainedAt: null, uncontainedBy: null, ...(noLongerDisposable ? { disposableConfirmedAt: null } : {}), updatedAt: now }).where(eq(targets.id, target.id));
  await logAction(db, clock, { action: "target.uncontained_withdrawn", subjectType: "target", subjectId: target.id, projectId: target.projectId, userId: input.userId, detail: { baseUrl: target.baseUrl, noLongerDisposable } });
  return { ok: true };
}
