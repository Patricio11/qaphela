import { randomBytes, randomUUID } from "node:crypto";
import type Docker from "dockerode";
import { and, eq, inArray, notInArray } from "drizzle-orm";
import type { Db } from "@/db/client";
import { type CanaryState, changeAttempts, scans, targets, writeCanaries } from "@/db/schema";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { cleanupScan, createScanNetwork } from "@/lib/docker/run";
import { signIn } from "@/lib/identities/sign-in";
import { type EgressProxy, startEgressProxy } from "@/lib/scan/egress";
import { WriteRefused, type WriteResult } from "@/scanner-images/egress-proxy/ledger";
import { MOST_WRITES, recipeBody, recipeType, recordPath, renderText, type WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import { changeLedger, noteCheck, recordStands } from "./changes";
import { routeTo } from "@/lib/containment/verify";
import { disposableProblem } from "./permission";

/**
 * The records a scan makes, written down before they are made (Phase 3D). So whatever happens to the
 * worker, the next one knows what may be out there, removes what it can prove to be Qaphela's, and
 * lists the rest.
 */

export interface CanaryStore {
  plan(canary: { marker: string; recipe: WriteRecipe; identityId: string; identityLabel: string }): Promise<void>;
  settle(marker: string, change: { state: CanaryState; recordId?: string; note: string | null }): Promise<void>;
}

export function canaryStore(db: Db, clock: Clock, owner: { projectId: string; targetId: string; scanId: string }): CanaryStore {
  return {
    async plan(canary) {
      const now = clock.now();
      await db.insert(writeCanaries).values({ ...owner, ...canary, state: "planned", createdAt: now, updatedAt: now });
    },
    async settle(marker, change) {
      // The list of records and the ledger of changes say the same, or neither is written.
      await db.transaction(async (tx) => {
        const [row] = await tx.update(writeCanaries).set({ ...change, updatedAt: clock.now() }).where(eq(writeCanaries.marker, marker)).returning();
        if (!row || change.state === "not_made" || change.state === "planned") return;
        const [target] = await tx.select({ baseUrl: targets.baseUrl }).from(targets).where(eq(targets.id, row.targetId)).limit(1);
        const artefact = row.recordId && target ? new URL(target.baseUrl).origin + recordPath(row.recipe.read.path, row.recordId) : undefined;
        await recordStands(tx, clock, marker, { is: change.state === "removed" ? "removed" : change.state === "left" ? "left" : "there", artefact, note: change.note });
      });
    },
  };
}

const sentence = (error: unknown) => {
  const text = error instanceof Error ? error.message : "no answer";
  return `${text.charAt(0).toUpperCase()}${text.slice(1)}${/[.!?]$/.test(text) ? "" : "."}`.slice(0, 500);
};

/**
 * Create one record as an identity. Written down first: when that fails, nothing is sent. `render`: its
 * text is the marker with the mark for a browser after it, for a recipe that names a page. It is planned,
 * sent through the ledger and removed as every other record is.
 */
export async function createCanary(
  store: CanaryStore,
  proxy: Pick<EgressProxy, "write">,
  input: { recipe: WriteRecipe; origin: string; identity: { id: string; label: string }; render?: boolean },
): Promise<{ marker: string; state: CanaryState; id: string | null; note: string | null }> {
  const { recipe, origin, identity } = input;
  const marker = `qaphela-${randomBytes(12).toString("hex")}`;
  await store.plan({ marker, recipe, identityId: identity.id, identityLabel: identity.label });
  const end = async (state: CanaryState, note: string | null, id: string | null = null) => {
    await store.settle(marker, { state, note, ...(id === null ? {} : { recordId: id }) });
    return { marker, state, id, note };
  };
  let result: WriteResult;
  try {
    result = await proxy.write({
      recipe: recipe.id,
      op: "create",
      marker,
      as: identity.id,
      method: recipe.create.method,
      url: origin + recipe.create.path,
      headers: { "content-type": recipeType(recipe.create) },
      body: recipeBody(recipe.create, recipe.markerField, input.render ? renderText(marker) : marker),
      ...(input.render ? { render: true } : {}),
    });
  } catch (error) {
    return end(error instanceof WriteRefused ? "not_made" : "unknown", sentence(error));
  }
  if (result.canary !== undefined) return end("created", null, result.canary);
  if (result.status >= 400 && result.status < 500) return end("not_made", `The target refused to make it, with ${result.status}.`);
  return end("unknown", result.problem ?? "The target did not say what it made.");
}

/** Not settled yet: something may still have to be removed. */
const OPEN_STATES: CanaryState[] = ["planned", "created", "unknown"];

interface Deps {
  db: Db;
  clock: Clock;
  docker: Docker;
}

const MAY_EXIST = "It may exist. Look for its marker.";
const LATER = "It is tried again when the worker next starts.";

/**
 * Remove the records of one scan and settle them: removed, when the owner looked and it is gone, or
 * left, with the reason. `live` is the scan's own proxy while it still runs. What it could not remove,
 * or everything after a crash, is tried once more through a new proxy that may only delete. A record
 * that could not be tried, because the target or Docker did not answer, stays open for the next start
 * of the worker, and counts as left until then.
 */
export async function cleanUpCanaries(deps: Deps, scanId: string, live?: Pick<EgressProxy, "writes" | "removeCanary">): Promise<{ removed: number; left: number }> {
  const { db, clock } = deps;
  const rows = await db.select().from(writeCanaries).where(and(eq(writeCanaries.scanId, scanId), inArray(writeCanaries.state, OPEN_STATES))).orderBy(writeCanaries.createdAt);
  const [first] = rows;
  if (!first) return { removed: 0, left: 0 };
  const store = canaryStore(db, clock, { projectId: first.projectId, targetId: first.targetId, scanId });
  let removed = 0;
  let left = 0;

  const waiting = new Map<string, (typeof rows)[number] & { recordId: string }>();
  /** Why a record is still waiting, and whether trying again could help. */
  const why = new Map<string, { note: string; final: boolean }>();
  const gone = async (marker: string) => {
    waiting.delete(marker);
    await store.settle(marker, { state: "removed", note: null });
    removed++;
  };
  const leave = async (marker: string, note: string) => {
    await store.settle(marker, { state: "left", note });
    left++;
  };
  const failed = (marker: string, error: unknown) => why.set(marker, { note: sentence(error), final: error instanceof WriteRefused });
  const everyone = (note: string, final: boolean) => {
    for (const marker of waiting.keys()) why.set(marker, { note, final });
  };

  for (const row of rows) {
    if (row.state === "planned") await leave(row.marker, `Qaphela stopped before it knew whether this record was made. ${MAY_EXIST}`);
    else if (row.state === "unknown" || row.recordId === null) await leave(row.marker, `${row.note ?? "The target did not say what it made."} ${MAY_EXIST}`);
    else if (!row.recipe.remove) await leave(row.marker, "The recipe has no way to delete a record.");
    else waiting.set(row.marker, { ...row, recordId: row.recordId });
  }

  const remove = async (proxy: Pick<EgressProxy, "removeCanary">, marker: string) => {
    try {
      const result = await proxy.removeCanary(marker);
      if (result.gone) return await gone(marker);
      why.set(marker, { note: result.problem ?? "It is still there.", final: true });
    } catch (error) {
      failed(marker, error);
    }
  };

  if (live && waiting.size > 0) {
    try {
      await live.writes(true);
      for (const marker of [...waiting.keys()]) await remove(live, marker);
    } catch (error) {
      everyone(sentence(error), false);
    } finally {
      await live.writes(false).catch(() => {});
    }
  }

  if (waiting.size > 0) {
    const [target] = await db.select().from(targets).where(eq(targets.id, first.targetId)).limit(1);
    const [scan] = await db.select({ snapshot: scans.targetSnapshot }).from(scans).where(eq(scans.id, scanId)).limit(1);
    const closed = !target ? "The target has been removed." : (disposableProblem(target) ?? (target.baseUrl === scan?.snapshot?.baseUrl ? null : "The address of the target has changed since."));
    if (closed || !target) everyone(`${closed} So nothing was sent to it.`, true);
    else {
      // A run of its own, with its own network: the scan's may be gone, or half there.
      const runId = randomUUID();
      const changes = changeLedger(db, clock, { projectId: first.projectId, targetId: target.id, scanId, targetName: target.name, baseUrl: target.baseUrl });
      try {
        const recipes = [...new Map([...waiting.values()].map((row) => [row.recipe.id, row.recipe])).values()];
        const network = await createScanNetwork(runId, deps.docker);
        const proxy = await startEgressProxy({ scanId: runId, network, scope: target.scope, writes: { recipes, maxWrites: MOST_WRITES, cleanupOnly: true, origin: new URL(target.baseUrl).origin }, changes, route: await routeTo(deps.docker, target) }, deps.docker);
        await proxy.writes(true);
        for (const owner of new Set([...waiting.values()].map((row) => row.identityId))) {
          const theirs = [...waiting.values()].filter((row) => row.identityId === owner);
          if (owner === null) {
            for (const row of theirs) why.set(row.marker, { note: "The identity that made it has been removed.", final: true });
            continue;
          }
          try {
            await signIn(db, clock, proxy, owner, target.baseUrl);
          } catch (error) {
            for (const row of theirs) failed(row.marker, error);
            continue;
          }
          for (const row of theirs) {
            try {
              if (await proxy.adoptCanary({ recipe: row.recipe.id, marker: row.marker, id: row.recordId, owner })) await remove(proxy, row.marker);
              else await gone(row.marker);
            } catch (error) {
              failed(row.marker, error);
            }
          }
        }
      } catch (error) {
        console.error("[canaries]", error);
        everyone("The proxy for cleaning up did not start.", false);
      } finally {
        await changes.finish().catch((error) => console.error("[canaries] changes", error));
        await cleanupScan(runId, deps.docker).catch((error) => console.error("[canaries] cleanup", error));
      }
    }
    for (const marker of waiting.keys()) {
      const { note, final } = why.get(marker) ?? { note: "It was not tried.", final: false };
      if (final) await leave(marker, note);
      else {
        await store.settle(marker, { state: "created", note: `${note} ${LATER}` });
        left++;
      }
    }
  }

  await logAction(db, clock, { action: "canaries.cleaned_up", subjectType: "scan", subjectId: scanId, projectId: first.projectId, detail: { targetId: first.targetId, removed, left } });
  return { removed, left };
}

/**
 * A person asks for one more look at a record that was left behind. One read and no more: it is not
 * deleted, and only when its owner is told that it is gone does it count as removed.
 */
export async function checkChange(deps: Deps, changeId: string): Promise<void> {
  const { db, clock } = deps;
  const [row] = await db.select({ change: changeAttempts, canary: writeCanaries, target: targets }).from(changeAttempts).innerJoin(writeCanaries, eq(writeCanaries.marker, changeAttempts.marker)).innerJoin(targets, eq(targets.id, writeCanaries.targetId)).where(eq(changeAttempts.id, changeId)).limit(1);
  if (!row) return void (await noteCheck(db, clock, changeId, "Not looked: the record or its target is no longer in Qaphela."));
  const { canary, change, target } = row;
  const { recipe, identityId, recordId, marker } = canary;
  const origin = new URL(target.baseUrl).origin;
  const problem = disposableProblem(target) ?? (origin !== change.origin ? "The address of the target has changed since." : recordId === null ? "The record is not known." : identityId === null ? "The identity that made it has been removed." : null);
  if (problem || recordId === null || identityId === null) return void (await noteCheck(db, clock, changeId, `Not looked: ${problem}`));
  const runId = randomUUID();
  const changes = changeLedger(db, clock, { projectId: canary.projectId, targetId: target.id, scanId: canary.scanId, targetName: target.name, baseUrl: target.baseUrl });
  try {
    const network = await createScanNetwork(runId, deps.docker);
    const proxy = await startEgressProxy({ scanId: runId, network, scope: target.scope, writes: { recipes: [recipe], maxWrites: 0, cleanupOnly: true, origin }, changes, route: await routeTo(deps.docker, target) }, deps.docker);
    await proxy.writes(true);
    await signIn(db, clock, proxy, identityId, target.baseUrl);
    if (await proxy.adoptCanary({ recipe: recipe.id, marker, id: recordId, owner: identityId })) await noteCheck(db, clock, changeId, "Looked again: the record is still there.");
    else await canaryStore(db, clock, canary).settle(marker, { state: "removed", note: null });
  } catch (error) {
    await noteCheck(db, clock, changeId, `Looked again, without a result: ${sentence(error)}`);
  } finally {
    await changes.finish().catch((error) => console.error("[canaries] changes", error));
    await cleanupScan(runId, deps.docker).catch((error) => console.error("[canaries] cleanup", error));
  }
}

/** Called when a worker starts: the records of scans that ended without cleaning up. */
export async function recoverCanaries(deps: Deps): Promise<{ scans: number; removed: number; left: number }> {
  const open = await deps.db
    .selectDistinct({ scanId: writeCanaries.scanId })
    .from(writeCanaries)
    .innerJoin(scans, eq(scans.id, writeCanaries.scanId))
    .where(and(inArray(writeCanaries.state, OPEN_STATES), notInArray(scans.status, ["queued", "running"])));
  const total = { scans: open.length, removed: 0, left: 0 };
  for (const { scanId } of open) {
    const done = await cleanUpCanaries(deps, scanId);
    total.removed += done.removed;
    total.left += done.left;
  }
  return total;
}

export async function canariesOf(db: Db, scanId: string) {
  return db.select().from(writeCanaries).where(eq(writeCanaries.scanId, scanId)).orderBy(writeCanaries.createdAt);
}

/** Is a scan running that made records on this target? Then its list must not be deleted with the target. */
export async function makingRecords(db: Db, targetId: string): Promise<boolean> {
  const [row] = await db
    .select({ id: writeCanaries.id })
    .from(writeCanaries)
    .innerJoin(scans, eq(scans.id, writeCanaries.scanId))
    .where(and(eq(writeCanaries.targetId, targetId), inArray(writeCanaries.state, OPEN_STATES), eq(scans.status, "running")))
    .limit(1);
  return row !== undefined;
}
