import { expect, test } from "@playwright/test";
import { eq, inArray } from "drizzle-orm";
import { closeDb, type Db, getDb } from "@/db/client";
import { findingViews, openSeverityCounts } from "@/db/queries";
import { findingLinks, findings, observations, projects, scans, targets, users } from "@/db/schema";
import { setGroup } from "@/lib/ai/review";
import { systemClock } from "@/lib/clock";
import type { FindingStatus, LinkKind, Severity } from "@/lib/engine/types";
import { scanComparison } from "@/lib/scan/diff";
import { seenCounts } from "@/lib/scan/counts";
import "./helpers";

/**
 * Phase 7, a group that a person accepted: on the real database, in a transaction that is always rolled
 * back, so nothing of it stays. It asks what the pages ask: is a finding in the list, and is it counted.
 */

class Undo extends Error {}
test.afterAll(() => closeDb());

type Name = "a" | "b" | "c" | "d";
const SEVERITY: Record<Name, Severity> = { a: "high", b: "medium", c: "medium", d: "low" };

/** Four findings of one scan, seen in it, and the proposals `groups`. */
async function on(groups: Name[][], check: (at: Awaited<ReturnType<typeof seed>>) => Promise<void>) {
  await getDb()
    .transaction(async (tx) => {
      await check(await seed(tx as unknown as Db, groups));
      throw new Undo();
    })
    .catch((error: unknown) => {
      if (!(error instanceof Undo)) throw error;
    });
}

async function seed(db: Db, groups: Name[][]) {
  const now = systemClock.now();
  const times = { createdAt: now, updatedAt: now };
  const [user] = await db.select({ id: users.id }).from(users).limit(1);
  const [project] = await db.insert(projects).values({ name: "AI groups, rolled back", ...times }).returning();
  const [target] = await db.insert(targets).values({ projectId: project!.id, name: "t", baseUrl: "http://t.test/", scope: { origins: [], pathPrefixes: ["/"] }, profile: "standard", ...times } as never).returning();
  const scanAt = (queuedAt: Date) => db.insert(scans).values({ kind: "scan", projectId: project!.id, targetId: target!.id, status: "done", profile: "standard", config: {}, queuedAt } as never).returning().then(([row]) => row!);
  await scanAt(new Date(now.getTime() - 60_000));
  const scan = await scanAt(now);
  const id = {} as Record<Name, string>;
  for (const name of Object.keys(SEVERITY) as Name[]) {
    const [row] = await db
      .insert(findings)
      .values({ projectId: project!.id, targetId: target!.id, fingerprint: `ai-groups-${name}`, title: name, category: "config", severity: SEVERITY[name], severityReasons: [], confidence: "high", verification: "unverified", location: { kind: "url", value: `http://t.test/${name}` }, description: "", remediation: "", references: [], status: "new", firstSeenScanId: scan.id, lastSeenScanId: scan.id, ...times } as never)
      .returning({ id: findings.id });
    id[name] = row!.id;
    await db.insert(observations).values({ projectId: project!.id, scanId: scan.id, findingId: row!.id, tool: name === "b" ? "nuclei" : "zap", ruleId: `r:${name}`, evidence: { kind: "text", text: "x" }, createdAt: now } as never);
  }
  await db.update(targets).set({ aiReview: { first: [], groups: groups.map((ids) => ({ ids: ids.map((one) => id[one]), why: "The same.", accepted: false })), shown: 4, open: 4, provider: "p", model: "m", generatedAt: now.toISOString() } }).where(eq(targets.id, target!.id));
  const total = (counts: Record<string, number>) => Object.values(counts).reduce((sum, one) => sum + one, 0);
  return {
    accept: (index: number, yes = true) => setGroup(db, systemClock, { targetId: target!.id, index, on: yes, userId: user!.id }),
    set: (name: Name, values: { severity?: Severity; status?: FindingStatus }) => db.update(findings).set(values).where(eq(findings.id, id[name])),
    link: (behind: Name, front: Name, kind: LinkKind) => db.insert(findingLinks).values({ projectId: project!.id, findingId: id[behind], relatedFindingId: id[front], kind, createdAt: now }),
    links: async () => (await db.select().from(findingLinks).where(inArray(findingLinks.findingId, Object.values(id)))).length,
    /** The names in the list, after checking that every other place counts the same. */
    shown: async () => {
      const list = await findingViews(db, { projectId: project!.id });
      const inScan = await findingViews(db, { projectId: project!.id, scanId: scan.id });
      const names = list.map((one) => one.title).sort().join("");
      expect(inScan.map((one) => one.title).sort().join("")).toBe(names);
      expect(total((await seenCounts(db, [scan.id])).get(scan.id)!)).toBe(names.length);
      expect((await scanComparison(db, scan.id))?.fresh.map((one) => one.title).sort().join("")).toBe(names);
      return names;
    },
    open: async () => total(await openSeverityCounts(db, project!.id)),
    tools: async (name: Name) => (await findingViews(db, { projectId: project!.id })).find((one) => one.title === name)?.alsoReportedBy,
    withTool: async (tool: string) => (await findingViews(db, { projectId: project!.id, filters: { tool } as never })).map((one) => one.title).join(""),
  };
}

test("an accepted group is one line and one in every count, and apart again when it is taken apart", async () => {
  await on([["a", "b"]], async (at) => {
    expect(await at.shown()).toBe("abcd");
    expect(await at.accept(0)).toEqual({ ok: true });
    expect(await at.shown()).toBe("acd");
    expect(await at.open()).toBe(3);
    expect(await at.tools("a")).toEqual(["nuclei"]);
    expect(await at.withTool("nuclei")).toBe("a");
    expect(await at.accept(0, false)).toEqual({ ok: true });
    expect(await at.shown()).toBe("abcd");
  });
});

test("a group is taken apart also when the ratings changed after it was accepted", async () => {
  await on([["a", "b"]], async (at) => {
    await at.accept(0);
    await at.set("b", { severity: "critical" });
    await at.accept(0, false);
    expect(await at.links()).toBe(0);
    expect(await at.shown()).toBe("abcd");
  });
});

test("a finding is in one accepted group at most", async () => {
  await on([["a", "b"], ["b", "c"]], async (at) => {
    await at.accept(0);
    expect(await at.accept(1)).toMatchObject({ ok: false, error: expect.stringContaining("already in a group") });
    expect(await at.shown()).toBe("acd");
    await at.accept(0, false);
    expect(await at.accept(1)).toEqual({ ok: true });
    expect(await at.shown().then((names) => names.length)).toBe(3);
  });
});

test("no finding is lost when a later scan puts the one in front behind another, also in a circle", async () => {
  await on([["a", "b"]], async (at) => {
    await at.accept(0);
    await at.link("a", "b", "duplicates");
    expect(await at.shown()).toBe("bcd");
  });
  await on([["a", "b"]], async (at) => {
    await at.accept(0);
    await at.link("a", "d", "duplicates");
    expect(await at.shown()).toBe("bcd");
  });
});

test("closing the one in front brings the others back", async () => {
  await on([["a", "b"]], async (at) => {
    await at.accept(0);
    await at.set("a", { status: "false_positive" });
    expect(await at.open()).toBe(3);
    expect(await at.shown()).toBe("abcd");
  });
});

test("one that is already shown under another does not lead, and a closed one is not put in", async () => {
  await on([["a", "b"], ["c", "d"]], async (at) => {
    await at.link("a", "c", "duplicates");
    await at.accept(0);
    expect(await at.shown()).toBe("bcd");
    await at.set("d", { status: "fixed" });
    expect(await at.accept(1)).toMatchObject({ ok: false, error: expect.stringContaining("still open") });
  });
});
