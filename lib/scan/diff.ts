import { and, desc, eq, gte, inArray, isNull, lt, lte } from "drizzle-orm";
import type { Db } from "@/db/client";
import { findingLinks, findings, findingStatusHistory, observations, scans, scanSteps } from "@/db/schema";
import { type Compared, compareScans, type ScanSeen } from "@/lib/engine/diff";
import { type FindingLocation, type FindingStatus, SEVERITIES, type Severity, type Verification } from "@/lib/engine/types";

/** A finding as a row of the comparison. */
export interface ComparedRow {
  id: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
  verification: Verification;
  location: FindingLocation;
  /** For one the scan did not look for: why. */
  why?: string;
  /** True when a person had marked it fixed and this scan found it again. */
  reopened?: boolean;
}

export interface ScanComparison {
  scan: { id: string; status: string; queuedAt: Date };
  /** The last scan of the same target that finished before this one was queued. Null: there is none. */
  before: { id: string; queuedAt: Date; profile: string | null } | null;
  /** How many earlier finished scans each finding was followed back through. */
  followed: number;
  fresh: ComparedRow[];
  back: ComparedRow[];
  still: ComparedRow[];
  gone: ComparedRow[];
  notLooked: ComparedRow[];
}

const rank = (severity: Severity): number => SEVERITIES.indexOf(severity);

/** What the scans saw, as the engine reads it: each observation with the tool of the step that stored it. */
async function seenBy(db: Db, scan: { id: string; identities: string[] }): Promise<ScanSeen> {
  const [sightings, steps] = await Promise.all([
    db.select({ findingId: observations.findingId, step: scanSteps.tool, identity: observations.identity }).from(observations).leftJoin(scanSteps, eq(scanSteps.id, observations.stepId)).where(eq(observations.scanId, scan.id)),
    db.select({ tool: scanSteps.tool }).from(scanSteps).where(and(eq(scanSteps.scanId, scan.id), eq(scanSteps.status, "done"))),
  ]);
  return { id: scan.id, sightings, done: [...new Set(steps.map((one) => one.tool))], identities: scan.identities };
}

/** No finding is followed back through more finished scans of the target than this. */
export const MOST_EARLIER = 20;

/**
 * A scan compared with the finished scans of the same target before it (`lib/engine/diff.ts`).
 * Null when the scan is not one of a target. A finding that stands behind another one of the same
 * weakness is left out, as it is in the list, when the one in front was seen by the same scan.
 */
export async function scanComparison(db: Db, scanId: string): Promise<ScanComparison | null> {
  const [scan] = await db.select().from(scans).where(and(eq(scans.id, scanId), eq(scans.kind, "scan"))).limit(1);
  if (!scan?.targetId) return null;
  const head = { scan: { id: scan.id, status: scan.status, queuedAt: scan.queuedAt } };
  const olderScans = await db
    .select()
    .from(scans)
    .where(and(eq(scans.targetId, scan.targetId), eq(scans.kind, "scan"), eq(scans.status, "done"), lt(scans.queuedAt, scan.queuedAt)))
    .orderBy(desc(scans.queuedAt))
    .limit(MOST_EARLIER);
  const [before] = olderScans;
  if (!before) return { ...head, before: null, followed: 0, fresh: [], back: [], still: [], gone: [], notLooked: [] };

  const labels = (one: typeof scan) => (one.config.identities ?? []).map((identity) => identity.label);
  const [now, ...earlier] = await Promise.all([scan, ...olderScans].map((one) => seenBy(db, { id: one.id, identities: labels(one) })));
  if (!now) return null;
  const ids = [...new Set([now, ...earlier].flatMap((one) => one.sightings.map((sighting) => sighting.findingId)))];
  const rows = ids.length === 0 ? [] : await db.select().from(findings).where(inArray(findings.id, ids));
  const compared: Compared = compareScans(now, earlier, new Map(rows.map((row) => [row.id, row.firstSeenScanId])));

  // Left out: a finding behind another of the same weakness, when the scan that saw it saw the one in front too.
  const links = ids.length === 0 ? [] : await db.select({ behind: findingLinks.findingId, front: findingLinks.relatedFindingId }).from(findingLinks).where(and(eq(findingLinks.kind, "duplicates"), inArray(findingLinks.findingId, ids)));
  const sawNow = new Set(now.sightings.map((one) => one.findingId));
  // For a finding this scan did not see: the scan that saw it last.
  const sawThen = (id: string) => new Set(earlier.find((one) => one.sightings.some((sighting) => sighting.findingId === id))?.sightings.map((sighting) => sighting.findingId) ?? []);
  const hidden = (id: string, saw: Set<string> | ((id: string) => Set<string>)) => links.some((link) => link.behind === id && (typeof saw === "function" ? saw(id) : saw).has(link.front));

  // Marked fixed by a person, and found again by this scan: the scan reopened it (lib/scan/persist.ts).
  const reopened =
    ids.length === 0 || !scan.startedAt
      ? []
      : await db
          .select({ findingId: findingStatusHistory.findingId })
          .from(findingStatusHistory)
          .where(and(inArray(findingStatusHistory.findingId, ids), eq(findingStatusHistory.fromStatus, "fixed"), eq(findingStatusHistory.toStatus, "new"), isNull(findingStatusHistory.userId), gte(findingStatusHistory.at, scan.startedAt), ...(scan.finishedAt ? [lte(findingStatusHistory.at, scan.finishedAt)] : [])));
  const wasFixed = new Set(reopened.map((one) => one.findingId));

  const byId = new Map(rows.map((row) => [row.id, row]));
  const shown = (list: string[], saw: Set<string> | ((id: string) => Set<string>), why?: Map<string, string>): ComparedRow[] =>
    list
      .filter((id) => !hidden(id, saw))
      .flatMap((id) => {
        const row = byId.get(id);
        if (!row) return [];
        const reason = why?.get(id);
        return [{ id, title: row.title, severity: row.severity, status: row.status, verification: row.verification, location: row.location, ...(reason ? { why: reason } : {}), ...(wasFixed.has(id) ? { reopened: true } : {}) }];
      })
      .sort((a, b) => rank(b.severity) - rank(a.severity) || a.title.localeCompare(b.title) || a.id.localeCompare(b.id));

  return {
    ...head,
    before: { id: before.id, queuedAt: before.queuedAt, profile: before.profile },
    followed: earlier.length,
    fresh: shown(compared.fresh, sawNow),
    back: shown(compared.back, sawNow),
    still: shown(compared.still, sawNow),
    gone: shown(compared.gone, sawThen),
    notLooked: shown(compared.notLooked.map((one) => one.findingId), sawThen, new Map(compared.notLooked.map((one) => [one.findingId, one.why]))),
  };
}
