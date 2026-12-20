import { and, desc, eq, gte, inArray, isNull, lt, lte } from "drizzle-orm";
import type { Db } from "@/db/client";
import { findingLinks, findings, findingStatusHistory, observations, scans, scanStepPlaces, scanSteps } from "@/db/schema";
import { type Compared, compareScans, placeOf, type ScanSeen } from "@/lib/engine/diff";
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
  /** The last scan of the same target that ended before this one was queued, or the one that was chosen. Null: there is none. */
  before: { id: string; queuedAt: Date; profile: string | null; status: string } | null;
  /** How many earlier scans each finding was followed back through. */
  followed: number;
  /** True when a person chose `before`: the scan is compared with that one alone. */
  chosen: boolean;
  /** The earlier scans of the target that it can be compared with, the newest first. */
  earlier: { id: string; queuedAt: Date; profile: string | null; status: string }[];
  fresh: ComparedRow[];
  back: ComparedRow[];
  still: ComparedRow[];
  gone: ComparedRow[];
  notLooked: ComparedRow[];
}

const rank = (severity: Severity): number => SEVERITIES.indexOf(severity);

/** A scan that ended, however it ended, says what its finished steps saw. */
const ENDED = ["done", "failed", "cancelled"] as const;

/** No finding is followed back through more earlier scans of the target than this. */
export const MOST_EARLIER = 20;

/**
 * What the scans saw, as the engine reads it: each observation with the tool of the step that stored
 * it, the steps that ran to their end and who each ran as, and where those steps asked, as far as `places` goes. Three
 * queries for all the scans together.
 */
export async function seenBy(db: Db, list: { id: string; identities: string[] }[], places: string[]): Promise<ScanSeen[]> {
  const ids = list.map((one) => one.id);
  if (ids.length === 0) return [];
  const [sightings, steps, asked] = await Promise.all([
    db.select({ scanId: observations.scanId, findingId: observations.findingId, step: scanSteps.tool, identity: observations.identity }).from(observations).leftJoin(scanSteps, eq(scanSteps.id, observations.stepId)).where(inArray(observations.scanId, ids)),
    db.select({ scanId: scanSteps.scanId, tool: scanSteps.tool, identity: scanSteps.identity, status: scanSteps.status, places: scanSteps.places }).from(scanSteps).where(inArray(scanSteps.scanId, ids)),
    places.length === 0
      ? []
      : db.select({ scanId: scanStepPlaces.scanId, tool: scanSteps.tool, place: scanStepPlaces.place }).from(scanStepPlaces).innerJoin(scanSteps, eq(scanSteps.id, scanStepPlaces.stepId)).where(and(inArray(scanStepPlaces.scanId, ids), inArray(scanStepPlaces.place, places), eq(scanSteps.status, "done"))),
  ]);
  return list.map((scan) => {
    const all = steps.filter((one) => one.scanId === scan.id);
    const done = all.filter((one) => one.status === "done");
    // Known of a tool only when the places of every step of it were kept.
    const known = [...new Set(done.map((one) => one.tool))].filter((tool) => done.every((one) => one.tool !== tool || one.places !== null));
    return {
      id: scan.id,
      sightings: sightings.filter((one) => one.scanId === scan.id).map((one) => ({ findingId: one.findingId, step: one.step, identity: one.identity })),
      done: [...new Set(done.map((one) => one.tool))],
      ran: all.map((one) => ({ tool: one.tool, identity: one.identity, done: one.status === "done" })),
      identities: scan.identities,
      asked: new Map(known.map((tool) => [tool, new Set(asked.filter((one) => one.scanId === scan.id && one.tool === tool).map((one) => one.place))])),
    };
  });
}

/**
 * A scan compared with the scans of the same target that ended before it (`lib/engine/diff.ts`), or,
 * when `withId` names one of them, with that one alone. Null when the scan is not one of a target. A
 * finding that stands behind another one of the same weakness is left out, as it is in the list, when
 * the one in front was seen by the same scan.
 */
export async function scanComparison(db: Db, scanId: string, withId?: string): Promise<ScanComparison | null> {
  const [scan] = await db.select().from(scans).where(and(eq(scans.id, scanId), eq(scans.kind, "scan"))).limit(1);
  if (!scan?.targetId) return null;
  const head = { scan: { id: scan.id, status: scan.status, queuedAt: scan.queuedAt } };
  const before = and(eq(scans.targetId, scan.targetId), eq(scans.kind, "scan"), inArray(scans.status, [...ENDED]), lt(scans.queuedAt, scan.queuedAt));
  const recent = await db.select().from(scans).where(before).orderBy(desc(scans.queuedAt)).limit(MOST_EARLIER);
  // The chosen one may be older than the ones that are followed back through.
  const [picked] = withId ? await db.select().from(scans).where(and(before, eq(scans.id, withId))).limit(1) : [];
  const olderScans = picked ? [picked] : recent;
  const brief = (one: typeof scan) => ({ id: one.id, queuedAt: one.queuedAt, profile: one.profile, status: one.status });
  const earlierScans = recent.map(brief);
  const [first] = olderScans;
  if (!first) return { ...head, before: null, followed: 0, chosen: false, earlier: earlierScans, fresh: [], back: [], still: [], gone: [], notLooked: [] };

  const labels = (one: typeof scan) => (one.config?.identities ?? []).map((identity) => identity.label);
  const all = [scan, ...olderScans];
  // The findings first, for their places. Then what the scans saw, with what was asked at those places.
  const seenIds = await db.selectDistinct({ id: observations.findingId }).from(observations).where(inArray(observations.scanId, all.map((one) => one.id)));
  const ids = seenIds.map((one) => one.id);
  const rows = ids.length === 0 ? [] : await db.select().from(findings).where(inArray(findings.id, ids));
  const places = new Map(rows.flatMap((row): [string, string][] => {
    const place = row.location.kind === "url" ? placeOf(row.location.value) : null;
    return place === null ? [] : [[row.id, place]];
  }));
  const [now, ...earlier] = await seenBy(db, all.map((one) => ({ id: one.id, identities: labels(one) })), [...new Set(places.values())]);
  if (!now) return null;
  // Against a chosen scan, "new" is what that scan did not see. Otherwise: what this scan saw first.
  const sawBase = new Set(earlier.flatMap((one) => one.sightings.map((sighting) => sighting.findingId)));
  const firstSeenIn = picked ? new Map(now.sightings.filter((one) => !sawBase.has(one.findingId)).map((one) => [one.findingId, now.id])) : new Map(rows.map((row) => [row.id, row.firstSeenScanId]));
  const compared: Compared = compareScans(now, earlier, firstSeenIn, places);

  // Left out: a finding behind another of the same weakness, when the scan that saw it saw the one in front too.
  const links = ids.length === 0 ? [] : await db.select({ behind: findingLinks.findingId, front: findingLinks.relatedFindingId }).from(findingLinks).where(and(inArray(findingLinks.kind, ["duplicates", "correlates"]), inArray(findingLinks.findingId, ids)));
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
    before: brief(first),
    followed: earlier.length,
    chosen: picked !== undefined,
    earlier: earlierScans,
    fresh: shown(compared.fresh, sawNow),
    back: shown(compared.back, sawNow),
    still: shown(compared.still, sawNow),
    gone: shown(compared.gone, sawThen),
    notLooked: shown(compared.notLooked.map((one) => one.findingId), sawThen, new Map(compared.notLooked.map((one) => [one.findingId, one.why]))),
  };
}
