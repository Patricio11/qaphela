import { resolveTxt } from "node:dns/promises";
import { eq } from "drizzle-orm";
import type { Db } from "@/db/client";
import { platformSettings, targets } from "@/db/schema";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { byContainer } from "@/lib/containment/verify";
import { localNames } from "@/lib/scan/local-names";
import { judgeFile, judgeTxt, MOST_READ, needsProof, type Ownership, PROOF_PATH, proofNames, proofUrl } from "./proof";

/**
 * Asking for the proof (proof.ts). Two reads at most: the file on the target's own origin, and the TXT
 * records of its name. Nothing is sent but a GET for one fixed path, no redirect is followed, and at most
 * 4 KB of the answer are read. The token is never written to a log.
 */

export interface ProofDeps {
  /** The file: its status, the start of its body, and where a redirect points. Throws when nothing answers. */
  getFile: (url: string) => Promise<{ status: number; body: string; location?: string | null }>;
  /** The TXT records of a name, each put together. Empty when there are none. */
  getTxt: (name: string) => Promise<string[]>;
}

const WAIT_MS = 8000;

export const realProof: ProofDeps = {
  async getFile(url) {
    const answer = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(WAIT_MS), headers: { accept: "text/plain" } });
    const reader = answer.body?.getReader();
    let body = "";
    const decoder = new TextDecoder();
    while (reader && body.length < MOST_READ) {
      const { done, value } = await reader.read();
      if (done) break;
      body += decoder.decode(value, { stream: true });
    }
    await reader?.cancel().catch(() => undefined);
    return { status: answer.status, body: body.slice(0, MOST_READ), location: answer.headers.get("location") };
  },
  async getTxt(name) {
    try {
      return (await resolveTxt(name)).map((pieces) => pieces.join(""));
    } catch {
      return [];
    }
  },
};

/** Look once, at both. The file first: it is the one most people can place. */
export async function proveOwnership(target: { baseUrl: string; ownershipToken: string }, now: Date, deps: ProofDeps = realProof): Promise<Ownership> {
  const checkedAt = now.toISOString();
  let fileNote: string;
  try {
    const judged = judgeFile(await deps.getFile(proofUrl(target.baseUrl)), target.ownershipToken);
    if (judged.ok) return { ok: true, method: "file", checkedAt, note: judged.note };
    fileNote = judged.note;
  } catch {
    // Only that it failed: a message of the network could quote what it was sent.
    fileNote = `${PROOF_PATH} could not be asked for: the target did not answer, or its certificate was not accepted.`;
  }
  const names = proofNames(target.baseUrl);
  if (names === null) return { ok: false, checkedAt, note: `${fileNote} The target is an address without a name, so only the file can prove it.` };
  for (const name of names) {
    if (judgeTxt(await deps.getTxt(name), target.ownershipToken)) return { ok: true, method: "dns", checkedAt, note: `A TXT record of ${name} holds the line of this target.` };
  }
  return { ok: false, checkedAt, note: `${fileNote} No TXT record of ${names.join(" or ")} holds the line either.` };
}

const REQUIRE = "require-ownership";

/** The switch of the platform admin. Off until somebody turns it on. */
export async function ownershipRequired(db: Db): Promise<boolean> {
  const [row] = await db.select({ value: platformSettings.value }).from(platformSettings).where(eq(platformSettings.key, REQUIRE)).limit(1);
  return row?.value === true;
}

export async function setOwnershipRequired(db: Db, clock: Clock, input: { on: boolean; userId: string }): Promise<void> {
  const before = await ownershipRequired(db);
  const values = { value: input.on, updatedBy: input.userId, updatedAt: clock.now() };
  await db.insert(platformSettings).values({ key: REQUIRE, ...values }).onConflictDoUpdate({ target: platformSettings.key, set: values });
  await logAction(db, clock, { action: "settings.updated", subjectType: "platform", userId: input.userId, detail: { setting: REQUIRE, before, after: input.on } });
}

type Owned = Pick<typeof targets.$inferSelect, "id" | "projectId" | "baseUrl" | "containerName" | "ownershipToken">;

/** Is a proof asked of this target on this platform, as it is set now? */
export async function proofAsked(db: Db, target: Owned): Promise<boolean> {
  const host = new URL(target.baseUrl).hostname.toLowerCase();
  return needsProof(target, { required: await ownershipRequired(db), local: await localNames([host]).catch(() => []), contained: byContainer(target) });
}

/** Look, and keep what was found with the target. `userId`: a person asked; without one a scan did. */
export async function checkOwnership(db: Db, clock: Clock, target: Owned, input: { userId?: string } = {}, deps: ProofDeps = realProof): Promise<Ownership> {
  const found = await proveOwnership(target, clock.now(), deps);
  await db.update(targets).set({ ownership: found }).where(eq(targets.id, target.id));
  if (input.userId) await logAction(db, clock, { action: "target.ownership_checked", subjectType: "target", subjectId: target.id, projectId: target.projectId, userId: input.userId, detail: { ok: found.ok, method: found.method ?? null, note: found.note } });
  return found;
}

/**
 * Level 3 (ROADMAP 6C): before anything is changed on a system outside Docker. The proof is asked whatever the
 * platform is set to, because here a wrong address is not read but changed. Only this computer itself needs
 * none. Null: it is proven, or it is this computer.
 */
export async function ownershipProblemOutside(db: Db, clock: Clock, target: Owned, deps: ProofDeps = realProof): Promise<string | null> {
  const host = new URL(target.baseUrl).hostname.toLowerCase();
  if (!needsProof(target, { required: true, local: await localNames([host]).catch(() => []), contained: false })) return null;
  const found = await checkOwnership(db, clock, target, {}, deps);
  return found.ok ? null : found.note;
}

/**
 * Before a scan or a retest is queued. Null: it may start. Where a proof is asked it is asked for again
 * each time, because a file can be taken away and a name can change hands.
 */
export async function ownershipProblem(db: Db, clock: Clock, target: Owned, deps: ProofDeps = realProof): Promise<string | null> {
  if (!(await proofAsked(db, target))) return null;
  const found = await checkOwnership(db, clock, target, {}, deps);
  return found.ok ? null : found.note;
}
