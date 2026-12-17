import { and, asc, count, desc, eq, inArray, isNull, lt, ne, notInArray, or, type SQL, sql } from "drizzle-orm";
import type { Db } from "@/db/client";
import { changeAttempts, changeEvents, type ChangeState, type CleanupState, scans, targets, type TemplateNote, users } from "@/db/schema";
import type { ActionResult } from "@/lib/action-result";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { redactSecrets } from "@/lib/engine/redact";
import type { ChangeTemplate } from "@/lib/runners/nuclei-reviewed";
import { cleanUrl, isSecretName } from "@/lib/traffic/clean";
import type { ChangeCheck, ChangeEnd, HeldChange } from "@/scanner-images/egress-proxy/hold";
import { needsPerson, SETTLED_BY_PERSON, unsettledReason } from "./change-words";

/**
 * The ledger of changes (Phase 3F). The proxy holds every request that can change the target until
 * `save` has committed its row here. What became of it is added afterwards. A row that nobody could
 * finish says so: it is unresolved, and it is never sent again by itself.
 */

export interface ChangeLedger {
  /** Null once the entry is committed, and the request may go. Otherwise the reason why it may not. */
  save(change: HeldChange): Promise<string | null>;
  ended(id: string, end: ChangeEnd): void;
  checked(id: string, check: ChangeCheck): void;
  /** Resolves when everything told so far is stored. */
  settled(): Promise<void>;
  /** Take nothing more, wait for what is under way, and call the rest unresolved. */
  finish(waitMs?: number): Promise<void>;
}

/** What a ledger belongs to. The name and the address are copied into every row. */
export interface LedgerOwner {
  projectId: string;
  targetId: string;
  scanId: string;
  targetName: string;
  baseUrl: string;
  /** The nuclei templates that were approved for this scan. The entry of any other is refused, and so it is not sent. */
  templates?: ChangeTemplate[];
  /** For a run of its own, such as a check of a sign-in: there is no scan that could be cancelled. */
  withoutScan?: boolean;
}

/** Longer than the proxy waits for an answer of the target. */
const FINISH_MS = 35_000;

type Standing = { state?: ChangeState; cleanup?: CleanupState; responseStatus?: number; artefact?: string; note?: string | null; reportedBy?: string; checkRequestedAt?: Date | null };

/** Change the rows that `where` finds, and add to the history of each what happened, in one transaction. Returns how many. */
async function move(db: Db, clock: Clock, where: SQL | undefined, to: Standing, detail: string, by?: string): Promise<number> {
  return db.transaction(async (tx) => {
    const now = clock.now();
    const rows = await tx.update(changeAttempts).set({ ...to, updatedAt: now }).where(where).returning({ id: changeAttempts.id, state: changeAttempts.state, cleanup: changeAttempts.cleanup });
    if (rows.length > 0) await tx.insert(changeEvents).values(rows.map((row) => ({ changeId: row.id, state: row.state, cleanup: row.cleanup, detail, by: by ?? null, at: now })));
    return rows.length;
  });
}

const sentence = (text: string) => `${text.charAt(0).toUpperCase()}${text.slice(1)}${/[.!?]$/.test(text) ? "" : "."}`.slice(0, 500);
const originOf = (baseUrl: string) => new URL(baseUrl).origin;

/** Nobody knows what came of it, and nobody has settled it. The same rule as `isUnsettled`. */
const UNSETTLED = and(inArray(changeAttempts.kind, SETTLED_BY_PERSON), inArray(changeAttempts.state, ["attempted", "unresolved"]), notInArray(changeAttempts.cleanup, ["removed", "reported"]));
/** The same rule as `needsPerson`. */
const NEEDS_PERSON = or(and(eq(changeAttempts.state, "unresolved"), UNSETTLED), eq(changeAttempts.cleanup, "manual"));
/** By address as well: a target that was removed and registered again is the same application. */
const onTarget = (target: { targetId: string; baseUrl: string }) => or(eq(changeAttempts.targetId, target.targetId), eq(changeAttempts.origin, originOf(target.baseUrl)));

export function changeLedger(db: Db, clock: Clock, owner: LedgerOwner): ChangeLedger {
  const { baseUrl, withoutScan = false, templates = [], ...copied } = owner;
  const approved = (change: HeldChange) => templates.find((one) => one.id === change.template?.id && one.sha256 === change.template.sha256);
  const origin = originOf(baseUrl);
  /** One thing after the other for each entry: its end is never stored before its beginning. */
  const chains = new Map<string, Promise<unknown>>();
  const open = new Set<string>();
  /** The file each request of a template belongs to, and the files of those that lost an answer. Such a one sends nothing more in this scan. */
  const fileOf = new Map<string, string>();
  const lost = new Set<string>();
  let closed = false;
  const inTurn = <T>(id: string, run: () => Promise<T>): Promise<T> => {
    const next = (chains.get(id) ?? Promise.resolve()).then(run);
    const kept = next.catch((error: unknown) => console.error("[changes]", error)).finally(() => {
      if (chains.get(id) === kept) chains.delete(id);
    });
    chains.set(id, kept);
    return next;
  };
  const settled = async () => {
    while (chains.size > 0) await Promise.all(chains.values());
  };

  const rowOf = (change: HeldChange, now: Date): typeof changeAttempts.$inferInsert => ({
    ...copied,
    origin,
    id: change.id,
    kind: change.kind,
    op: change.op,
    method: change.method,
    ...(change.kind === "scan" || change.kind === "template" ? scannerText(change) : { url: change.url, bodyExcerpt: change.excerpt ?? null, bodySha256: change.bodySha256 ?? null }),
    identityLabel: change.identity ?? null,
    template: noteOf(approved(change)),
    marker: change.marker ?? null,
    bodyBytes: change.bodyBytes ?? null,
    state: "attempted",
    createdAt: now,
    updatedAt: now,
  });
  const begun = (id: string, now: Date) => ({ changeId: id, state: "attempted" as const, cleanup: "none" as const, detail: "Saved before it was sent.", at: now });
  /** Asked in the transaction and not remembered: a person may have cancelled a moment ago. */
  const scanProblem = async (tx: Pick<Db, "select">): Promise<string | null> => {
    if (withoutScan) return null;
    const [scan] = await tx.select({ cancelled: scans.cancelRequestedAt }).from(scans).where(eq(scans.id, owner.scanId)).limit(1);
    return !scan ? "the scan is no longer there" : scan.cancelled ? "the scan was cancelled" : null;
  };

  /**
   * A scanner sends many at a time. What came in while the last commit ran goes into the next one, so each
   * still waits for its own entry to be committed, and the disk is asked once for all of them.
   */
  const queue: ({ change: HeldChange; answer: (no: string | null) => void } | { id: string; end: ChangeEnd })[] = [];
  let draining: Promise<void> | null = null;
  const probes = new Set<string>();
  const drain = async () => {
    while (queue.length > 0) {
      const batch = queue.splice(0, 500);
      const saves = batch.flatMap((one) => ("change" in one ? [one] : []));
      if (saves.length > 0) {
        let no: string | null;
        try {
          no = await db.transaction(async (tx) => {
            const problem = await scanProblem(tx);
            if (problem) return problem;
            const now = clock.now();
            await tx.insert(changeAttempts).values(saves.map((one) => rowOf(one.change, now)));
            await tx.insert(changeEvents).values(saves.map((one) => begun(one.change.id, now)));
            return null;
          });
        } catch (error) {
          console.error("[changes]", error);
          no = "its entry could not be saved";
        }
        for (const one of saves) one.answer(no);
      }
      // The same end for many is one statement.
      const ends = new Map<string, { end: ChangeEnd; ids: string[] }>();
      for (const one of batch) {
        if (!("id" in one)) continue;
        const key = JSON.stringify(one.end);
        const same = ends.get(key) ?? { end: one.end, ids: [] };
        same.ids.push(one.id);
        ends.set(key, same);
      }
      for (const { end, ids } of ends.values()) {
        try {
          await store(inArray(changeAttempts.id, ids), end);
          for (const id of ids) open.delete(id);
        } catch (error) {
          // They stay open, and are called unresolved when the scan ends.
          console.error("[changes]", error);
        }
      }
    }
    // In the same breath as the last look at the queue, so nothing can come in between and be left there.
    draining = null;
    chains.delete("batch");
  };
  const enqueue = (item: (typeof queue)[number]) => {
    queue.push(item);
    if (draining) return;
    draining = drain();
    chains.set("batch", draining);
  };
  const store = async (which: SQL | undefined, end: ChangeEnd) => {
    const mine = and(which, eq(changeAttempts.state, "attempted"));
    if (end.outcome === "answered") await move(db, clock, mine, { state: "response_received", responseStatus: end.status }, `The target answered ${end.status}. That says nothing about a change.`);
    else if (end.outcome === "not_sent") await move(db, clock, mine, { state: "not_sent", note: sentence(end.reason) }, `Not sent: ${end.reason}`);
    else await lose(db, clock, mine, `No answer came: ${end.reason}. The request may have arrived. It is not sent again.`);
  };

  return {
    async save(change) {
      if (closed) return "the scan has ended";
      if (change.kind === "template" && !approved(change)) return "that template was not approved for this scan";
      if (change.kind === "template" && change.template) {
        // Asked of what was told, not of the database: the loss is told before the template hears of it, and may not be stored yet.
        if (lost.has(change.template.sha256)) return "an answer to this template was lost, so it sends nothing more";
        fileOf.set(change.id, change.template.sha256);
      }
      open.add(change.id);
      if (change.kind === "scan") {
        probes.add(change.id);
        const no = await new Promise<string | null>((answer) => enqueue({ change, answer }));
        // After a failed commit nobody knows whether the row is there. The proxy says next that it was not sent.
        if (no !== null && no !== "its entry could not be saved") open.delete(change.id);
        return no;
      }
      try {
        const refused = await inTurn(change.id, () =>
          db.transaction(async (tx) => {
            if (!change.cleanup) {
              const problem = await scanProblem(tx);
              if (problem) return problem;
            }
            if (!change.cleanup && SETTLED_BY_PERSON.includes(change.kind)) {
              const [before] = await tx.select({ id: changeAttempts.id }).from(changeAttempts).where(and(onTarget(owner), UNSETTLED, ne(changeAttempts.scanId, owner.scanId))).limit(1);
              if (before) return "an earlier change on this target is unresolved";
            }
            const now = clock.now();
            await tx.insert(changeAttempts).values(rowOf(change, now));
            await tx.insert(changeEvents).values(begun(change.id, now));
            return null;
          }),
        );
        if (refused !== null) open.delete(change.id);
        return refused;
      } catch {
        // Whether the commit went through is not known. The request is not sent, and the proxy says so next.
        return "its entry could not be saved";
      }
    },
    ended(id, end) {
      const file = fileOf.get(id);
      if (file !== undefined && end.outcome === "lost") lost.add(file);
      if (probes.delete(id)) return enqueue({ id, end });
      void inTurn(id, async () => {
        await store(eq(changeAttempts.id, id), end);
        open.delete(id);
      }).catch(() => {});
    },
    checked(id, check) {
      void inTurn(id, async () => {
        const from = (states: ChangeState[]) => and(eq(changeAttempts.id, id), inArray(changeAttempts.state, states));
        const note = sentence(check.detail);
        if (check.effect === "seen") await move(db, clock, from(["response_received", "unresolved"]), { state: "effect_verified", note, ...MAYBE_THERE }, note);
        else if (check.effect === "not_seen") await move(db, clock, from(["response_received"]), { state: "no_effect_verified", note }, note);
        else await move(db, clock, from(["response_received", "unresolved"]), { state: "unresolved", note, ...MAYBE_THERE }, note);
      }).catch(() => {});
    },
    settled,
    async finish(waitMs = FINISH_MS) {
      closed = true;
      await settled();
      for (let waited = 0; open.size > 0 && waited < waitMs; waited += 100) {
        await new Promise((resolve) => setTimeout(resolve, 100));
        await settled();
      }
      const left = [...open];
      if (left.length > 0) await lose(db, clock, and(inArray(changeAttempts.id, left), eq(changeAttempts.state, "attempted")), "The scan ended before an answer came. The request may have arrived. It is not sent again.");
      open.clear();
    },
  };
}

const noteOf = (one: ChangeTemplate | undefined): TemplateNote | null => (one ? { id: one.id, path: one.path, sha256: one.sha256, reviewer: one.reviewer, leaves: one.leaves, class: one.class } : null);

/**
 * A template reported a match, so what it leaves is probably there, or what it changes is probably changed, and
 * nothing undoes that by itself. One entry is put before a person, and not all of them: the last that was answered, which is the one that found it.
 */
export async function templateMatched(db: Db, clock: Clock, of: { scanId: string; path: string; matchedAt: string }): Promise<boolean> {
  const [last] = await db
    .select({ id: changeAttempts.id, template: changeAttempts.template })
    .from(changeAttempts)
    .where(and(eq(changeAttempts.scanId, of.scanId), eq(changeAttempts.kind, "template"), sql`${changeAttempts.template}->>'path' = ${of.path}`, eq(changeAttempts.state, "response_received")))
    .orderBy(desc(changeAttempts.createdAt))
    .limit(1);
  if (!last) return false;
  const where = URL.canParse(of.matchedAt) ? cleanUrl(of.matchedAt) : redactSecrets(of.matchedAt);
  const note = sentence(`The template reported a match at ${where.slice(0, 300)}, so ${last.template?.class === "state-modifying" ? "what it changes or deletes is probably changed or gone" : "what it leaves is probably there"}`);
  return (await move(db, clock, and(eq(changeAttempts.id, last.id), eq(changeAttempts.cleanup, "none")), { cleanup: "manual", note }, note)) > 0;
}

/** How many requests of a template were sent in a scan. */
export const templateSent = (db: Db, scanId: string, path: string): Promise<number> =>
  db.$count(changeAttempts, and(eq(changeAttempts.scanId, scanId), eq(changeAttempts.kind, "template"), sql`${changeAttempts.template}->>'path' = ${path}`, ne(changeAttempts.state, "not_sent")));

/** What a scanner sent was taken from the target's own pages, so a value with the name of a secret is masked. Then its hash would give it away, and is not kept. */
export function scannerText(change: Pick<HeldChange, "url" | "excerpt" | "bodySha256" | "bodyBytes">): { url: string; bodyExcerpt: string | null; bodySha256: string | null } {
  const { excerpt } = change;
  const url = (URL.canParse(change.url) ? cleanUrl(change.url) : redactSecrets(change.url)).slice(0, 2000);
  if (excerpt === undefined) return { url, bodyExcerpt: null, bodySha256: null };
  const masked = redactSecrets(
    excerpt
      .replace(/(^|[&?\s])([^=&\s]{1,80})=([^&\r\n]*)/g, (all: string, before: string, name: string) => (isSecretName(name) ? `${before}${name}=****` : all))
      .replace(/"([^"\\]{1,80})"(\s*:\s*)(?:"(?:[^"\\]|\\.)*"?|[^,{}[\]\s"]+)/g, (all: string, name: string, colon: string) => (isSecretName(name) ? `"${name}"${colon}"****"` : all))
      .replace(/(name="?([^"\r\n;]{1,80})"?[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n)([^\r\n]*)/gi, (all: string, head: string, name: string) => (isSecretName(name) ? `${head}****` : all)),
  );
  // Only of a body that is shown whole and unmasked.
  return { url, bodyExcerpt: masked, bodySha256: masked === excerpt && (change.bodyBytes ?? Infinity) <= excerpt.length ? (change.bodySha256 ?? null) : null };
}

/** A create may have left a record. Anything else leaves nothing of its own. What is settled already stays as it is. */
const MAYBE_THERE = { cleanup: sql`case when ${changeAttempts.op} = 'create' and ${changeAttempts.cleanup} = 'none' then 'pending' else ${changeAttempts.cleanup} end` as unknown as CleanupState };

const lose = (db: Db, clock: Clock, where: SQL | undefined, why: string) => move(db, clock, where, { state: "unresolved", note: why, ...MAYBE_THERE }, why);

/**
 * Called when a worker starts, before anything else and without Docker. Only while it holds the lease,
 * so no other worker is waiting for an answer to one of these.
 */
export async function settleInterrupted(db: Db, clock: Clock): Promise<number> {
  await db.update(changeAttempts).set({ checkRequestedAt: null }).where(lt(changeAttempts.checkRequestedAt, new Date(clock.now().getTime() - 5 * 60_000)));
  return lose(db, clock, eq(changeAttempts.state, "attempted"), "Qaphela stopped before it knew the answer. The request may have arrived. It is not sent again.");
}

/** Why nothing may be changed on this target now, or null. Reading is not concerned. */
export async function unsettledOn(db: Db, target: { targetId: string; baseUrl: string }): Promise<string | null> {
  const rows = await db.select({ id: changeAttempts.id }).from(changeAttempts).where(and(onTarget(target), UNSETTLED));
  return rows.length === 0 ? null : unsettledReason(rows.length);
}

/** What became of a test record, told by whoever settles it (canaries.ts). */
export async function recordStands(db: Db, clock: Clock, marker: string, now: { is: "there" | "removed" | "left"; artefact?: string; note?: string | null }): Promise<void> {
  const about = eq(changeAttempts.marker, marker);
  const create = and(about, eq(changeAttempts.op, "create"));
  if (now.is === "there") await move(db, clock, and(create, inArray(changeAttempts.cleanup, ["none", "pending"])), { cleanup: "pending", ...(now.artefact ? { artefact: now.artefact } : {}), ...(now.note ? { note: now.note } : {}) }, now.note ?? "The record is there and has to be removed.");
  else if (now.is === "left") await move(db, clock, and(create, notInArray(changeAttempts.cleanup, ["reported", "manual"])), { cleanup: "manual", note: now.note ?? null }, now.note ?? "Qaphela could not remove it.");
  else {
    // With the record gone, whatever else was sent about it has nothing left to change.
    const all = and(about, ne(changeAttempts.cleanup, "removed"), or(eq(changeAttempts.op, "create"), inArray(changeAttempts.state, ["attempted", "unresolved"])));
    await move(db, clock, all, { cleanup: "removed", checkRequestedAt: null }, "Its owner asked for the record again and it is gone.");
  }
}

/** Before a target is removed: nobody will clean up there any more, so a person has to. Run in the transaction of the removal. */
export const leaveToPerson = (db: Db, clock: Clock, targetId: string) => {
  const note = "The target was removed from Qaphela, so Qaphela will not try to remove this.";
  return move(db, clock, and(eq(changeAttempts.targetId, targetId), eq(changeAttempts.cleanup, "pending")), { cleanup: "manual", note }, note);
};

/** Is a change under way on this target right now? */
export async function changeUnderWay(db: Db, targetId: string): Promise<boolean> {
  const [row] = await db.select({ id: changeAttempts.id }).from(changeAttempts).where(and(eq(changeAttempts.targetId, targetId), eq(changeAttempts.state, "attempted"), UNSETTLED)).limit(1);
  return row !== undefined;
}

const NOTE_MOST = 500;

/** A person says that it is settled. Kept as what they said, with their name, and never as something Qaphela checked. */
export async function reportSettled(db: Db, clock: Clock, input: { id: string; userId: string; note: string }): Promise<ActionResult> {
  const note = input.note.trim();
  if (note === "") return { ok: false, error: "Say what you did or saw." };
  if (note.length > NOTE_MOST) return { ok: false, error: `Use at most ${NOTE_MOST} characters.` };
  const [[change], [user]] = await Promise.all([db.select().from(changeAttempts).where(eq(changeAttempts.id, input.id)).limit(1), db.select({ name: users.name }).from(users).where(eq(users.id, input.userId)).limit(1)]);
  if (!change || !user) return { ok: false, error: "No such change." };
  if (!needsPerson(change)) return { ok: false, error: "There is nothing to settle about this change any more." };
  const done = await move(db, clock, and(eq(changeAttempts.id, change.id), NEEDS_PERSON), { cleanup: "reported", reportedBy: user.name, checkRequestedAt: null }, note, user.name);
  if (done === 0) return { ok: false, error: "There is nothing to settle about this change any more." };
  await logAction(db, clock, { action: "change.reported", subjectType: "change", subjectId: change.id, userId: input.userId, detail: { projectId: change.projectId, targetName: change.targetName, origin: change.origin, op: change.op, note } });
  return { ok: true, value: undefined };
}

/** Can one read show whether it is still there? Then the record has an address, and its target is still registered. */
const CHECKABLE = and(eq(changeAttempts.op, "create"), sql`${changeAttempts.artefact} is not null`, inArray(changeAttempts.cleanup, ["manual", "reported"]));

/** Ask for that read. False: it cannot be made, or is asked for already. */
export async function requestChangeCheck(db: Db, clock: Clock, id: string): Promise<boolean> {
  const rows = await db.update(changeAttempts).set({ checkRequestedAt: clock.now() }).where(and(eq(changeAttempts.id, id), CHECKABLE, isNull(changeAttempts.checkRequestedAt), sql`exists (select 1 from ${targets} where ${targets.id} = ${changeAttempts.targetId})`)).returning({ id: changeAttempts.id });
  return rows.length > 0;
}

/** The read was made or could not be, and the record is not known to be gone. */
export const noteCheck = (db: Db, clock: Clock, id: string, detail: string) => move(db, clock, eq(changeAttempts.id, id), { checkRequestedAt: null, note: sentence(detail) }, sentence(detail));

export interface ChangeView {
  change: typeof changeAttempts.$inferSelect;
  events: (typeof changeEvents.$inferSelect)[];
  /** The target and the scan are still in Qaphela. */
  targetThere: boolean;
  scanThere: boolean;
  checkable: boolean;
}

/** More than one scan can make. */
const MOST_SHOWN = 1000;

async function view(db: Db, where: SQL | undefined): Promise<ChangeView[]> {
  const rows = await db
    .select({ change: changeAttempts, target: targets.id, scan: scans.id, checkable: sql<boolean>`(${CHECKABLE})` })
    .from(changeAttempts)
    .leftJoin(targets, eq(targets.id, changeAttempts.targetId))
    .leftJoin(scans, eq(scans.id, changeAttempts.scanId))
    .where(where)
    // Cut from the end, so what needs a person has to come first.
    .orderBy(desc(sql`(${NEEDS_PERSON})`), desc(changeAttempts.createdAt))
    .limit(MOST_SHOWN);
  if (rows.length === 0) return [];
  const events = await db.select().from(changeEvents).where(inArray(changeEvents.changeId, rows.map((row) => row.change.id))).orderBy(asc(changeEvents.id));
  return rows.map(({ change, target, scan, checkable }) => ({ change, events: events.filter((one) => one.changeId === change.id), targetThere: target !== null, scanThere: scan !== null, checkable: checkable && target !== null }));
}

const ONE_BY_ONE = inArray(changeAttempts.kind, SETTLED_BY_PERSON);

export const changesOfScan = (db: Db, scanId: string) => view(db, and(eq(changeAttempts.scanId, scanId), ONE_BY_ONE));

/** Many requests to one address, as one line. */
export interface RequestGroup {
  op: HeldChange["op"];
  method: string;
  address: string;
  sent: number;
  /** Sent, and nobody knows what came of them. */
  unresolved: number;
  notSent: number;
}

async function grouped(db: Db, where: SQL | undefined): Promise<RequestGroup[]> {
  const address = sql<string>`split_part(${changeAttempts.url}, '?', 1)`;
  const unresolved = sql<number>`count(*) filter (where ${changeAttempts.state} in ('attempted', 'unresolved'))`.mapWith(Number);
  return db
    .select({ op: changeAttempts.op, method: changeAttempts.method, address, sent: sql<number>`count(*) filter (where ${changeAttempts.state} <> 'not_sent')`.mapWith(Number), unresolved, notSent: sql<number>`count(*) filter (where ${changeAttempts.state} = 'not_sent')`.mapWith(Number) })
    .from(changeAttempts)
    .leftJoin(targets, eq(targets.id, changeAttempts.targetId))
    .leftJoin(scans, eq(scans.id, changeAttempts.scanId))
    .where(and(notInArray(changeAttempts.kind, SETTLED_BY_PERSON), where))
    .groupBy(changeAttempts.op, changeAttempts.method, address)
    .orderBy(desc(unresolved), desc(count()), address);
}

/** What scanners sent and the sign-ins, of one scan. */
export const requestsOfScan = (db: Db, scanId: string) => grouped(db, eq(changeAttempts.scanId, scanId));
/** The same of targets that are no longer in Qaphela. */
export const requestsOfRemoved = (db: Db, projectId: string) => grouped(db, and(eq(changeAttempts.projectId, projectId), isNull(targets.id)));
/** Sign-ins that were only tried, from the page of a target. */
export const signInChecks = (db: Db, projectId: string) => grouped(db, and(eq(changeAttempts.projectId, projectId), eq(changeAttempts.kind, "login"), isNull(scans.id), sql`${targets.id} is not null`));
/** What needs a person in a project, of targets that were removed as well. */
export const changesForPerson = (db: Db, projectId: string) => view(db, and(eq(changeAttempts.projectId, projectId), NEEDS_PERSON));
/** The history of targets that are no longer in Qaphela. */
export const changesOfRemoved = (db: Db, projectId: string) => view(db, and(eq(changeAttempts.projectId, projectId), ONE_BY_ONE, isNull(targets.id), sql`not (${NEEDS_PERSON})`));

export async function countForPerson(db: Db, of: { projectId: string } | { targetId: string; baseUrl: string }): Promise<number> {
  return db.$count(changeAttempts, and("projectId" in of ? eq(changeAttempts.projectId, of.projectId) : onTarget(of), NEEDS_PERSON));
}
