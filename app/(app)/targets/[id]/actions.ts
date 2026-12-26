"use server";

import { and, count, eq, isNotNull, isNull } from "drizzle-orm";
import { revalidatePath } from "next/cache";
import { z } from "zod";
import { getDb } from "@/db/client";
import { exchanges, scanIdentities, targets, trafficImports } from "@/db/schema";
import { LOCAL_USER_ID } from "@/db/seed";
import { type ActionResult, failure } from "@/lib/action-result";
import { logAction } from "@/lib/audit";
import { systemClock } from "@/lib/clock";
import { dockerHealth } from "@/lib/docker/client";
import { saveIdentity } from "@/lib/identities/store";
import { checkOwnership } from "@/lib/ownership/check";
import { type ContainmentCheckJob, getSendQueue, type IdentityCheckJob, QUEUES } from "@/lib/scan/queue";
import { saveActiveRules, setActiveDeep, setActiveSignedIn } from "@/lib/targets/active";
import { addLabel, removeLabel } from "@/lib/targets/labels";
import { setUncontained } from "@/lib/targets/uncontained";
import { ImportError, MAX_IMPORT_BYTES, MAX_IMPORTS, readTraffic } from "@/lib/traffic/import";
import { VaultError } from "@/lib/vault";

const Id = z.uuid();
const Text = z.string().max(10_000);
const Input = z.object({
  label: Text,
  role: Text,
  kind: Text,
  username: Text,
  secret: Text,
  headerName: Text,
  loginPath: Text,
  usernameField: Text,
  passwordField: Text,
  tokenField: Text,
  otp: z.boolean(),
  otpSecret: Text,
  otpField: Text,
  otpPath: Text,
  checkPath: Text,
  checkText: Text,
  avoidPaths: Text,
  logoutPath: Text,
  logoutMethod: Text,
  markers: Text,
  enabled: z.boolean(),
  testAccount: z.boolean(),
});

export async function saveIdentityAction(targetId: string, identityId: string | null, input: z.input<typeof Input>): Promise<ActionResult<{ id: string }>> {
  // The input holds a credential, so nothing below puts it, or an error about it, in a log.
  const parsed = Input.safeParse(input);
  if (!Id.safeParse(targetId).success || (identityId !== null && !Id.safeParse(identityId).success) || !parsed.success) return { ok: false, error: "The identity could not be read." };
  try {
    const result = await saveIdentity(getDb(), systemClock, { targetId, identityId: identityId ?? undefined, userId: LOCAL_USER_ID, input: parsed.data });
    revalidatePath("/targets", "layout");
    return result;
  } catch (error) {
    // A database error message can quote the values of the query.
    return { ok: false, error: error instanceof VaultError ? error.message : "The identity was not saved." };
  }
}

export async function removeIdentityAction(identityId: string): Promise<ActionResult> {
  try {
    if (!Id.safeParse(identityId).success) return { ok: false, error: "No such identity." };
    const db = getDb();
    const [removed] = await db
      .delete(scanIdentities)
      .where(eq(scanIdentities.id, identityId))
      .returning({ id: scanIdentities.id, label: scanIdentities.label, projectId: scanIdentities.projectId, targetId: scanIdentities.targetId });
    if (!removed) return { ok: false, error: "No such identity." };
    await logAction(db, systemClock, { action: "identity.removed", subjectType: "identity", subjectId: removed.id, projectId: removed.projectId, userId: LOCAL_USER_ID, detail: { targetId: removed.targetId, label: removed.label } });
    revalidatePath("/targets", "layout");
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

/** Ask the worker to try the sign-in. The outcome is read from the identity's row. */
export async function checkIdentityAction(identityId: string): Promise<ActionResult> {
  try {
    if (!Id.safeParse(identityId).success) return { ok: false, error: "No such identity." };
    const health = await dockerHealth();
    if (health.state === "down") return { ok: false, error: "Blocked: Docker engine not reachable. Start Docker Desktop, then try again." };
    const db = getDb();
    const [identity] = await db
      .update(scanIdentities)
      .set({ checkRequestedAt: systemClock.now() })
      .where(eq(scanIdentities.id, identityId))
      .returning({ id: scanIdentities.id, label: scanIdentities.label, projectId: scanIdentities.projectId, targetId: scanIdentities.targetId });
    if (!identity) return { ok: false, error: "No such identity." };
    await (await getSendQueue()).send(QUEUES.identityCheck, { identityId } satisfies IdentityCheckJob);
    await logAction(db, systemClock, { action: "identity.checked", subjectType: "identity", subjectId: identity.id, projectId: identity.projectId, userId: LOCAL_USER_ID, detail: { targetId: identity.targetId, label: identity.label } });
    revalidatePath(`/targets/${identity.targetId}`);
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

/** Ask the worker to look whether the target's container is cut off. The outcome is read from the target's row. */
export async function checkContainmentAction(targetId: string): Promise<ActionResult> {
  try {
    if (!Id.safeParse(targetId).success) return { ok: false, error: "No such target." };
    const health = await dockerHealth();
    if (health.state === "down") return { ok: false, error: "Blocked: Docker engine not reachable. Start Docker Desktop, then try again." };
    const db = getDb();
    const [target] = await db
      .update(targets)
      .set({ containmentRequestedAt: systemClock.now() })
      .where(and(eq(targets.id, targetId), isNotNull(targets.containerName)))
      .returning({ id: targets.id });
    if (!target) return { ok: false, error: "Name the container of this target first." };
    await (await getSendQueue()).send(QUEUES.containmentCheck, { targetId } satisfies ContainmentCheckJob);
    revalidatePath(`/targets/${targetId}`);
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

/** The yes of a person to attack requests as the signed-in identities of this target, or taking it back. Audited. */
export async function setActiveSignedInAction(targetId: string, on: boolean): Promise<ActionResult> {
  try {
    if (!Id.safeParse(targetId).success || typeof on !== "boolean") return { ok: false, error: "No such target." };
    const result = await setActiveSignedIn(getDb(), systemClock, { targetId, on, userId: LOCAL_USER_ID });
    if (!result.ok) return result;
    revalidatePath(`/targets/${targetId}`);
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

/** Level 3: a person declares the target a test system outside Docker, or takes that back. Audited, with the words that were shown. */
export async function setUncontainedAction(targetId: string, on: boolean): Promise<ActionResult> {
  try {
    if (!Id.safeParse(targetId).success || typeof on !== "boolean") return { ok: false, error: "No such target." };
    const result = await setUncontained(getDb(), systemClock, { targetId, on, userId: LOCAL_USER_ID });
    if (!result.ok) return result;
    revalidatePath(`/targets/${targetId}`, "layout");
    revalidatePath("/targets");
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

export async function setActiveDeepAction(targetId: string, on: boolean): Promise<ActionResult> {
  try {
    if (!Id.safeParse(targetId).success || typeof on !== "boolean") return { ok: false, error: "No such target." };
    const result = await setActiveDeep(getDb(), systemClock, { targetId, on, userId: LOCAL_USER_ID });
    if (!result.ok) return result;
    revalidatePath(`/targets/${targetId}`);
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

/** The two lists of a target for signed-in attack requests. Audited, with what stood there before. */
export async function saveActiveRulesAction(input: { targetId: string; never: string; may: string }): Promise<ActionResult> {
  try {
    if (!Id.safeParse(input?.targetId).success || typeof input.never !== "string" || typeof input.may !== "string" || input.never.length + input.may.length > 20_000) return { ok: false, error: "No such target." };
    const result = await saveActiveRules(getDb(), systemClock, { targetId: input.targetId, never: input.never, may: input.may, userId: LOCAL_USER_ID });
    if (!result.ok) return result;
    revalidatePath(`/targets/${input.targetId}`);
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

/** Ask now whether the proof of ownership is where it has to be. Two reads at most, and what was found is kept. */
export async function checkOwnershipAction(targetId: string): Promise<ActionResult<{ ok: boolean; note: string }>> {
  try {
    if (!Id.safeParse(targetId).success) return { ok: false, error: "No such target." };
    const db = getDb();
    const [target] = await db.select().from(targets).where(eq(targets.id, targetId)).limit(1);
    if (!target) return { ok: false, error: "No such target." };
    const found = await checkOwnership(db, systemClock, target, { userId: LOCAL_USER_ID });
    revalidatePath(`/targets/${targetId}`);
    return { ok: true, value: { ok: found.ok, note: found.note } };
  } catch (error) {
    return failure(error);
  }
}

/** Ask the worker to open a browser window in which a person signs in. */
export async function openSignInWindowAction(identityId: string): Promise<ActionResult> {
  try {
    if (!Id.safeParse(identityId).success) return { ok: false, error: "No such identity." };
    const db = getDb();
    const [identity] = await db
      .update(scanIdentities)
      .set({ handSignIn: "asked" })
      .where(and(eq(scanIdentities.id, identityId), eq(scanIdentities.kind, "browser"), isNull(scanIdentities.handSignIn)))
      .returning({ id: scanIdentities.id, label: scanIdentities.label, projectId: scanIdentities.projectId, targetId: scanIdentities.targetId });
    if (!identity) return { ok: false, error: "A window is already open for this identity, or it does not sign in by hand." };
    await (await getSendQueue()).send(QUEUES.handSignIn, { identityId } satisfies IdentityCheckJob);
    await logAction(db, systemClock, { action: "identity.window_opened", subjectType: "identity", subjectId: identity.id, projectId: identity.projectId, userId: LOCAL_USER_ID, detail: { targetId: identity.targetId, label: identity.label } });
    revalidatePath(`/targets/${identity.targetId}`);
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

/** The person is done in the window: keep its session, or close it and keep nothing. */
export async function closeSignInWindowAction(identityId: string, save: boolean): Promise<ActionResult> {
  try {
    if (!Id.safeParse(identityId).success) return { ok: false, error: "No such identity." };
    const db = getDb();
    const step = (from: "asked" | "open", to: "save" | "cancel" | null) =>
      db.update(scanIdentities).set({ handSignIn: to }).where(and(eq(scanIdentities.id, identityId), eq(scanIdentities.handSignIn, from))).returning({ targetId: scanIdentities.targetId });
    // Not open yet: the worker finds nothing asked for, and opens nothing.
    const [changed] = save ? await step("open", "save") : [...(await step("asked", null)), ...(await step("open", "cancel"))];
    if (!changed) return { ok: false, error: "The window is no longer open." };
    revalidatePath(`/targets/${changed.targetId}`);
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

export interface ImportOutcome {
  kept: number;
  offScope: number;
  duplicates: number;
  unreadable: number;
  truncated: boolean;
}

/** Read a HAR file or saved Burp items into the target's recorded requests. The file itself is not kept. */
export async function importTrafficAction(targetId: string, data: FormData): Promise<ActionResult<ImportOutcome>> {
  try {
    const file = data.get("file");
    if (!Id.safeParse(targetId).success) return { ok: false, error: "No such target." };
    if (!(file instanceof File) || file.size === 0) return { ok: false, error: "Choose a file first." };
    if (file.size > MAX_IMPORT_BYTES) return { ok: false, error: `The file is larger than ${MAX_IMPORT_BYTES / 1024 / 1024} MB. Export a shorter recording.` };
    const db = getDb();
    const [target] = await db.select().from(targets).where(eq(targets.id, targetId)).limit(1);
    if (!target) return { ok: false, error: "No such target." };
    const [held] = await db.select({ n: count() }).from(trafficImports).where(eq(trafficImports.targetId, target.id));
    if ((held?.n ?? 0) >= MAX_IMPORTS) return { ok: false, error: `A target keeps at most ${MAX_IMPORTS} imports. Remove one first.` };

    const { format, kept, offScope, duplicates, unreadable, truncated } = readTraffic(await file.text(), target.scope);
    if (kept.length === 0) return { ok: false, error: `Nothing was imported: ${offScope} request(s) were outside this target's scope and ${unreadable} could not be read.` };

    const now = systemClock.now();
    const owner = { projectId: target.projectId, targetId: target.id };
    const fileName = file.name.replace(/[\p{Cc}]/gu, "").slice(0, 200) || "recording";
    await db.transaction(async (tx) => {
      const [created] = await tx.insert(trafficImports).values({ ...owner, fileName, format, kept: kept.length, offScope, duplicates, createdBy: LOCAL_USER_ID, createdAt: now }).returning({ id: trafficImports.id });
      if (!created) throw new Error("The import was not saved.");
      for (let i = 0; i < kept.length; i += 100) {
        await tx.insert(exchanges).values(kept.slice(i, i + 100).map((request) => ({ ...owner, ...request, importId: created.id, at: now })));
      }
    });
    await logAction(db, systemClock, { action: "traffic.imported", subjectType: "target", subjectId: target.id, projectId: target.projectId, userId: LOCAL_USER_ID, detail: { fileName, format, kept: kept.length, offScope } });
    revalidatePath(`/targets/${target.id}`);
    return { ok: true, value: { kept: kept.length, offScope, duplicates, unreadable, truncated } };
  } catch (error) {
    return { ok: false, error: error instanceof ImportError ? error.message : "The file was not imported." };
  }
}

export async function removeImportAction(targetId: string, importId: string): Promise<ActionResult> {
  try {
    if (!Id.safeParse(targetId).success || !Id.safeParse(importId).success) return { ok: false, error: "No such import." };
    const db = getDb();
    const [removed] = await db.delete(trafficImports).where(and(eq(trafficImports.id, importId), eq(trafficImports.targetId, targetId))).returning();
    if (!removed) return { ok: false, error: "No such import." };
    await logAction(db, systemClock, { action: "traffic.removed", subjectType: "target", subjectId: targetId, projectId: removed.projectId, userId: LOCAL_USER_ID, detail: { fileName: removed.fileName, kept: removed.kept } });
    revalidatePath(`/targets/${targetId}`);
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

const Label = z.object({ targetId: Id, kind: z.string().max(40), route: z.string().max(2000), note: z.string().max(2000) });

/** Label a route of the target for what matters there. A finding then says whether it reaches the route. */
export async function addRouteLabelAction(input: z.input<typeof Label>): Promise<ActionResult> {
  try {
    const parsed = Label.safeParse(input);
    if (!parsed.success) return { ok: false, error: "The request could not be read." };
    const done = await addLabel(getDb(), systemClock, { ...parsed.data, userId: LOCAL_USER_ID });
    if (!done.ok) return { ok: false, error: done.error, ...(done.field ? { fieldErrors: { [done.field]: done.error } } : {}) };
    revalidatePath(`/targets/${done.targetId}`);
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

export async function removeRouteLabelAction(id: string): Promise<ActionResult> {
  try {
    if (!Id.safeParse(id).success) return { ok: false, error: "The request could not be read." };
    const done = await removeLabel(getDb(), systemClock, { id, userId: LOCAL_USER_ID });
    if (!done.ok) return { ok: false, error: done.error };
    revalidatePath(`/targets/${done.targetId}`);
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}
