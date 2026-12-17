import { randomUUID } from "node:crypto";
import { eq } from "drizzle-orm";
import { scanIdentities, targets } from "@/db/schema";
import { cleanupScan, createScanNetwork } from "@/lib/docker/run";
import { routeTo, RouteError } from "@/lib/containment/verify";
import { signIn, SignInError } from "@/lib/identities/sign-in";
import { changeLedger } from "@/lib/writes/changes";
import { startEgressProxy } from "./egress";
import type { ScanDeps } from "./run-scan";
import { StepError } from "./steps";

/**
 * Try an identity's sign-in on its own, so its settings can be put right without running a whole
 * scan. The same proxy, the same scope and the same code as in a scan. The outcome is written to the
 * identity; never throws.
 */
export async function runIdentityCheck({ db, clock, docker }: ScanDeps, identityId: string): Promise<void> {
  const [row] = await db.select({ target: targets }).from(scanIdentities).innerJoin(targets, eq(targets.id, scanIdentities.targetId)).where(eq(scanIdentities.id, identityId)).limit(1);
  if (!row) return;
  const runId = randomUUID();
  const { target } = row;
  const changes = changeLedger(db, clock, { projectId: target.projectId, targetId: target.id, scanId: runId, targetName: target.name, baseUrl: target.baseUrl, withoutScan: true });
  try {
    const network = await createScanNetwork(runId, docker);
    const proxy = await startEgressProxy({ scanId: runId, network, scope: target.scope, changes, route: await routeTo(docker, target) }, docker);
    await signIn(db, clock, proxy, identityId, target.baseUrl);
  } catch (error) {
    // A failed sign-in has recorded its own reason. Anything else is ours: say that, and not that the credential is wrong.
    if (!(error instanceof SignInError)) {
      console.error("[identity-check]", error);
      await db
        .update(scanIdentities)
        .set({ checkRequestedAt: null, lastLoginAt: clock.now(), lastLoginOk: false, lastLoginNote: `The check could not run: ${error instanceof StepError || error instanceof RouteError ? error.message : "the egress proxy did not start."} The sign-in was not tried.` })
        .where(eq(scanIdentities.id, identityId));
    }
  } finally {
    await changes.finish().catch((e) => console.error("[identity-check] changes", e));
    await cleanupScan(runId, docker).catch((e) => console.error("[identity-check] cleanup", e));
  }
}
