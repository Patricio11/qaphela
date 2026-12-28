import { and, asc, count, desc, eq, getTableColumns, gt, ilike, inArray, isNull, not, or, type SQL, sql } from "drizzle-orm";
import { CATEGORIES, type Category, FINDING_STATUSES, type FindingStatus, type LinkKind, SEVERITIES, type Severity, type SiteMapEntry } from "@/lib/engine/types";
import { trendCount } from "@/lib/findings/trend";
import type { FindingFilters, FindingView } from "@/lib/findings/view";
import { whatWouldProve } from "@/lib/engine/link-tests";
import { witness } from "@/lib/engine/paths";
import { seenCounts } from "@/lib/scan/counts";
import { type Declared, reportedFindings } from "@/lib/scan/paths";
import type { Db } from "./client";
import { type ScanSummary, accessRoutes, accessRules, exchanges, findingLinks, findings, findingStatusHistory, observations, projects, scanIdentities, scans, scanSboms, scanStepLogs, scanSteps, scanUrls, targets, trafficImports, users } from "./schema";

/** Statuses that still need someone's attention. Suppressed and fixed findings are not "open". */
export const OPEN_STATUSES = ["new", "triaged", "confirmed"] as const;

/**
 * True for a finding that stands behind another one of the same weakness (`lib/engine/same-weakness.ts`), or behind
 * the finding of the running target whose code it is (`lib/engine/correlate.ts`).
 * It is shown under that one and not counted by itself. `inScan`: only when the one in front was seen
 * by that scan too, so the page of an older scan never loses a weakness to a finding it did not make.
 */
const BEHIND: LinkKind[] = ["duplicates", "correlates", "grouped"];

function standsBehind(inScan?: string): SQL {
  const seen = inScan ? sql` and ${findingLinks.relatedFindingId} in (select ${observations.findingId} from ${observations} where ${observations.scanId} = ${inScan})` : sql``;
  return sql`exists (select 1 from ${findingLinks} where ${findingLinks.findingId} = ${findings.id} and ${findingLinks.kind} in ('duplicates', 'correlates')${seen})`;
}

const emptyCounts = () => Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;

/** Open findings by severity for a project, or zeroes when there is no project yet. */
export async function openSeverityCounts(db: Db, projectId: string | null): Promise<Record<Severity, number>> {
  const counts = emptyCounts();
  if (!projectId) return counts;
  const rows = await db
    .select({ severity: findings.severity, n: count() })
    .from(findings)
    .where(and(eq(findings.projectId, projectId), inArray(findings.status, [...OPEN_STATUSES]), not(standsBehind())))
    .groupBy(findings.severity);
  for (const row of rows) counts[row.severity] = row.n;
  return counts;
}

export async function projectCounts(db: Db, projectId: string): Promise<{ targets: number; scans: number }> {
  const [[t], [s]] = await Promise.all([
    db.select({ n: count() }).from(targets).where(eq(targets.projectId, projectId)),
    db.select({ n: count() }).from(scans).where(and(eq(scans.projectId, projectId), eq(scans.kind, "scan"))),
  ]);
  return { targets: t?.n ?? 0, scans: s?.n ?? 0 };
}

export function listProjects(db: Db) {
  return db
    .select({
      id: projects.id,
      name: projects.name,
      stack: projects.stack,
      repoPath: projects.repoPath,
      images: projects.images,
      targets: sql<number>`(select count(*)::int from ${targets} where ${targets.projectId} = ${projects.id})`,
    })
    .from(projects)
    .orderBy(asc(projects.createdAt));
}

/** A project's targets, each with its most recent scan and its open findings by severity. */
export async function listTargets(db: Db, projectId: string) {
  const rows = await db.select().from(targets).where(eq(targets.projectId, projectId)).orderBy(asc(targets.createdAt));
  if (rows.length === 0) return [];
  const ids = rows.map((t) => t.id);
  const [identityRows, lastScans, live, severityRows] = await Promise.all([
    db.select({ targetId: scanIdentities.targetId, label: scanIdentities.label }).from(scanIdentities).where(inArray(scanIdentities.targetId, ids)).orderBy(asc(scanIdentities.createdAt)),
    // The last scan. A retest of one finding is no scan of the target, and is not shown as one.
    db
      .selectDistinctOn([scans.targetId], { targetId: scans.targetId, id: scans.id, status: scans.status, queuedAt: scans.queuedAt })
      .from(scans)
      .where(and(inArray(scans.targetId, ids), eq(scans.kind, "scan")))
      .orderBy(scans.targetId, desc(scans.queuedAt)),
    // Anything that runs against the target now, a retest too: one run of a target at a time.
    db.select({ targetId: scans.targetId }).from(scans).where(and(inArray(scans.targetId, ids), inArray(scans.status, ["queued", "running"]))),
    db
      .select({ targetId: findings.targetId, severity: findings.severity, n: count() })
      .from(findings)
      .where(and(inArray(findings.targetId, ids), inArray(findings.status, [...OPEN_STATUSES])))
      .groupBy(findings.targetId, findings.severity),
  ]);
  return rows.map((target) => {
    const open = emptyCounts();
    for (const row of severityRows) if (row.targetId === target.id) open[row.severity] = row.n;
    return { ...target, lastScan: lastScans.find((s) => s.targetId === target.id) ?? null, busy: live.some((one) => one.targetId === target.id), identities: identityRows.filter((i) => i.targetId === target.id).map((i) => i.label), open };
  });
}

/** A target with its identities and imports. The credential columns are left out here, so no page can be handed it. */
export async function targetDetail(db: Db, targetId: string) {
  const [target] = await db.select().from(targets).where(eq(targets.id, targetId)).limit(1);
  if (!target) return null;
  const { id, label, role, kind, settings, enabled, checkRequestedAt, lastLoginAt, lastLoginOk, lastLoginNote, handSignIn, updatedAt } = getTableColumns(scanIdentities);
  const [identities, imports, [lastScan]] = await Promise.all([
    db
      .select({ id, label, role, kind, settings, enabled, checkRequestedAt, lastLoginAt, lastLoginOk, lastLoginNote, handSignIn, updatedAt, hasOtp: sql<boolean>`${scanIdentities.otpSecret} is not null` })
      .from(scanIdentities)
      .where(eq(scanIdentities.targetId, targetId))
      .orderBy(asc(scanIdentities.createdAt)),
    db.select().from(trafficImports).where(eq(trafficImports.targetId, targetId)).orderBy(desc(trafficImports.createdAt)),
    db.select({ status: scans.status }).from(scans).where(eq(scans.targetId, targetId)).orderBy(desc(scans.queuedAt)).limit(1),
  ]);
  return { target, identities, imports, lastScan: lastScan ?? null };
}

/** The access table from the latest scan that made one, with the decisions as they are now. */
export async function accessTable(db: Db, targetId: string) {
  const [target] = await db.select({ id: targets.id, name: targets.name }).from(targets).where(eq(targets.id, targetId)).limit(1);
  if (!target) return null;
  const [[scan], rules, identities] = await Promise.all([
    db.select({ id: scans.id, queuedAt: scans.queuedAt, summary: scans.summary }).from(scans).where(and(eq(scans.targetId, targetId), sql`exists (select 1 from ${accessRoutes} where ${accessRoutes.scanId} = ${scans.id})`)).orderBy(desc(scans.queuedAt)).limit(1),
    db.select({ route: accessRules.route, subject: accessRules.identityId, expected: accessRules.expected }).from(accessRules).where(eq(accessRules.targetId, targetId)),
    db.select({ id: scanIdentities.id }).from(scanIdentities).where(eq(scanIdentities.targetId, targetId)),
  ]);
  const rows = scan ? await db.select().from(accessRoutes).where(eq(accessRoutes.scanId, scan.id)) : [];
  const prints = [...new Set(rows.flatMap((row) => row.cells.flatMap((cell) => (cell.finding ? [cell.finding] : []))))];
  const found = prints.length > 0 ? await db.select({ id: findings.id, fingerprint: findings.fingerprint }).from(findings).where(and(eq(findings.targetId, targetId), inArray(findings.fingerprint, prints))) : [];
  return { target, scan: scan ?? null, rows, rules, findingIds: new Map(found.map((f) => [f.fingerprint, f.id])), identityIds: new Set(identities.map((i) => i.id)) };
}

/** The requests a scan recorded. `as`: an identity's label, or "" for signed out. */
export async function scanExchanges(db: Db, scanId: string, options: { as?: string; limit: number; offset: number }) {
  const byIdentity = await db.select({ label: exchanges.identityLabel, n: count() }).from(exchanges).where(eq(exchanges.scanId, scanId)).groupBy(exchanges.identityLabel).orderBy(sql`${exchanges.identityLabel} nulls first`);
  const who = options.as === undefined ? undefined : options.as === "" ? isNull(exchanges.identityLabel) : eq(exchanges.identityLabel, options.as);
  const rows = await db.select().from(exchanges).where(and(eq(exchanges.scanId, scanId), who)).orderBy(asc(exchanges.id)).limit(options.limit).offset(options.offset);
  const total = byIdentity.filter((group) => options.as === undefined || (group.label ?? "") === options.as).reduce((n, group) => n + group.n, 0);
  return { rows, total, byIdentity };
}

export function listScans(db: Db, projectId: string, limit = 100) {
  return db
    .select({
      id: scans.id,
      status: scans.status,
      profile: scans.profile,
      queuedAt: scans.queuedAt,
      startedAt: scans.startedAt,
      finishedAt: scans.finishedAt,
      summary: scans.summary,
      targetName: targets.name,
      baseUrl: targets.baseUrl,
    })
    .from(scans)
    .innerJoin(targets, eq(targets.id, scans.targetId))
    .where(and(eq(scans.projectId, projectId), eq(scans.kind, "scan")))
    .orderBy(desc(scans.queuedAt))
    .limit(limit);
}

export async function scanWithTarget(db: Db, scanId: string) {
  const [row] = await db
    .select({ scan: scans, targetName: targets.name })
    .from(scans)
    .leftJoin(targets, eq(targets.id, scans.targetId))
    .where(eq(scans.id, scanId))
    .limit(1);
  return row ?? null;
}

export async function latestSelfTest(db: Db) {
  const [scan] = await db.select().from(scans).where(eq(scans.kind, "selftest")).orderBy(desc(scans.queuedAt)).limit(1);
  return scan ?? null;
}

/** A scan, its steps, and the log lines after `afterLogId`. The scan page polls this while a scan runs. */
export async function scanProgress(db: Db, scanId: string, afterLogId: number) {
  const [scan] = await db.select().from(scans).where(eq(scans.id, scanId)).limit(1);
  if (!scan) return null;
  const [steps, logs] = await Promise.all([
    db.select().from(scanSteps).where(eq(scanSteps.scanId, scanId)).orderBy(asc(scanSteps.position)),
    db
      .select({ id: scanStepLogs.id, stepId: scanStepLogs.stepId, stream: scanStepLogs.stream, line: scanStepLogs.line })
      .from(scanStepLogs)
      .where(and(eq(scanStepLogs.scanId, scanId), gt(scanStepLogs.id, afterLogId)))
      .orderBy(asc(scanStepLogs.id))
      .limit(2000),
  ]);
  return { scan, steps, logs };
}

/** Highest severity first, then the order they were first stored. */
const SEVERITY_RANK = sql`array_position(array['critical','high','medium','low','info'], ${findings.severity})`;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The filter bar's choices as SQL. Anything that is not a known word is ignored, never passed through. */
function filterConditions(filters: FindingFilters | undefined): (SQL | undefined)[] {
  if (!filters) return [];
  const severity = SEVERITIES.find((s) => s === filters.severity);
  const category = CATEGORIES.find((c) => c === filters.category);
  const status = FINDING_STATUSES.find((st) => st === filters.status);
  const q = filters.q?.trim();
  const like = q ? `%${q.replace(/[\\%_]/g, (c) => `\\${c}`)}%` : null;
  return [
    severity ? eq(findings.severity, severity) : undefined,
    category ? eq(findings.category, category) : undefined,
    filters.status === "open" ? inArray(findings.status, [...OPEN_STATUSES]) : status ? eq(findings.status, status) : undefined,
    filters.targetId && UUID.test(filters.targetId) ? eq(findings.targetId, filters.targetId) : undefined,
    // A tool also counts for the finding that its own finding stands behind: the weakness is one line, and that tool reported it.
    filters.tool
      ? sql`(${findings.id} in (select ${observations.findingId} from ${observations} where ${observations.tool} = ${filters.tool}) or ${findings.id} in (select ${findingLinks.relatedFindingId} from ${findingLinks} inner join ${observations} on ${observations.findingId} = ${findingLinks.findingId} where ${findingLinks.kind} in ('duplicates', 'correlates') and ${observations.tool} = ${filters.tool}))`
      : undefined,
    like
      ? or(ilike(findings.title, like), ilike(findings.description, like), ilike(sql`${findings.location}->>'value'`, like), ilike(sql`coalesce(${findings.cwe}, '')`, like))
      : undefined,
  ];
}

const SORTS = {
  // What is known to be used in attacks comes first, whatever its severity (CISA's catalogue, Phase 4A).
  // Within a severity, a package that the source does not import comes after the rest. It is never left out.
  // A refuted one is not: a second method did not find it.
  // Then, within a severity: the higher EPSS score first, then what a visitor who is not signed in reached (Phase 5).
  severity: [
    sql`(${findings.knownExploited} is null or ${findings.verification} = 'refuted')`,
    SEVERITY_RANK,
    sql`(coalesce(${findings.imported}->>'state', '') = 'not-imported')`,
    sql`coalesce((${findings.epss}->>'score')::float, -1) desc`,
    sql`(not exists (select 1 from ${observations} where ${observations.findingId} = ${findings.id} and ${observations.identity} is null))`,
    asc(findings.createdAt),
  ],
  newest: [desc(findings.createdAt)],
  updated: [desc(findings.updatedAt)],
  title: [asc(findings.title)],
} as const;

/**
 * Which of several observations a finding shows: the one its text was written from. That is
 * `persistObservations`' rule, read backwards: in the last scan that saw it, the last one made
 * signed out, or else the first one made signed in. Any other order puts one record's evidence
 * under a sentence about another.
 */
const shownFirst = [
  desc(scans.queuedAt),
  sql`(${observations.identity} is null) desc`,
  sql`case when ${observations.identity} is null then ${observations.createdAt} end desc`,
  asc(observations.createdAt),
];

/**
 * Findings as the list shows them. With `scanId`: the findings that scan observed, each with that
 * scan's evidence. Without: every finding of the project, each with its most recent evidence.
 */
export async function findingViews(db: Db, filter: { projectId: string; scanId?: string; filters?: FindingFilters; /** A report holds every finding of its scan. A list on a page holds 500. */ limit?: number }): Promise<FindingView[]> {
  const seenInScan = filter.scanId
    ? inArray(findings.id, db.select({ id: observations.findingId }).from(observations).where(eq(observations.scanId, filter.scanId)))
    : undefined;
  const sort = SORTS[(filter.filters?.sort ?? "severity") as keyof typeof SORTS] ?? SORTS.severity;
  const rows = await db
    .select({ finding: findings, targetName: targets.name })
    .from(findings)
    .innerJoin(targets, eq(targets.id, findings.targetId))
    .where(and(eq(findings.projectId, filter.projectId), seenInScan, not(standsBehind(filter.scanId)), ...filterConditions(filter.filters)))
    .orderBy(...sort)
    .limit(filter.limit ?? 500);
  if (rows.length === 0) return [];
  const behind = await sameWeaknessBehind(db, rows.map((r) => r.finding.id), filter.scanId);

  // One piece of evidence per tool rule: from the scan being shown, or else from the last scan that saw the finding.
  const evidenceRows = await db
    .selectDistinctOn([observations.findingId, observations.tool, observations.ruleId], {
      findingId: observations.findingId,
      tool: observations.tool,
      ruleId: observations.ruleId,
      evidence: observations.evidence,
      identity: observations.identity,
    })
    .from(observations)
    .innerJoin(scans, eq(scans.id, observations.scanId))
    .where(
      and(
        inArray(observations.findingId, rows.map((r) => r.finding.id)),
        filter.scanId ? eq(observations.scanId, filter.scanId) : undefined,
      ),
    )
    .orderBy(observations.findingId, observations.tool, observations.ruleId, ...shownFirst);

  return rows.map(({ finding, targetName }) => ({
    id: finding.id,
    title: finding.title,
    category: finding.category,
    cwe: finding.cwe,
    severity: finding.severity,
    severityReasons: finding.severityReasons,
    // Read in the source and seen on the running target: each says what the other could not (`lib/engine/correlate.ts`).
    confidence: behind.some((b) => b.leaderId === finding.id && b.kind === "correlates") ? "high" : finding.confidence,
    verification: finding.verification,
    location: finding.location,
    description: finding.description,
    remediation: finding.remediation,
    references: finding.references,
    status: finding.status,
    knownExploited: finding.knownExploited,
    imported: finding.imported,
    targetName,
    isNew: filter.scanId ? finding.firstSeenScanId === filter.scanId : null,
    alsoReportedBy: [...new Set(behind.filter((b) => b.leaderId === finding.id).flatMap((b) => b.tools))].sort(),
    evidence: evidenceRows.filter((e) => e.findingId === finding.id).map(({ tool, ruleId, evidence, identity }) => ({ tool, ruleId, evidence, identity })),
  }));
}

/** The findings that stand behind these, each with the tools that reported it. With `scanId`: only those that scan saw. */
async function sameWeaknessBehind(db: Db, leaderIds: string[], scanId?: string) {
  const rows = await db
    .selectDistinct({ leaderId: findingLinks.relatedFindingId, id: findingLinks.findingId, about: findingLinks.about, kind: findingLinks.kind, tool: observations.tool })
    .from(findingLinks)
    .innerJoin(observations, eq(observations.findingId, findingLinks.findingId))
    .where(and(inArray(findingLinks.kind, BEHIND), inArray(findingLinks.relatedFindingId, leaderIds), scanId ? eq(observations.scanId, scanId) : undefined));
  const out = new Map<string, { leaderId: string; id: string; about: string | null; kind: LinkKind; tools: string[] }>();
  for (const row of rows) {
    const key = `${row.leaderId} ${row.id}`;
    const one = out.get(key) ?? { leaderId: row.leaderId, id: row.id, about: row.about, kind: row.kind, tools: [] };
    one.tools.push(row.tool);
    out.set(key, one);
  }
  return [...out.values()];
}

/** What the filter bar can offer for this project: only values that have at least one finding. */
export async function findingFacets(db: Db, projectId: string) {
  const [toolRows, targetRows, categoryRows, [total]] = await Promise.all([
    db.selectDistinct({ tool: observations.tool }).from(observations).where(eq(observations.projectId, projectId)).orderBy(asc(observations.tool)),
    db.selectDistinct({ id: targets.id, name: targets.name }).from(targets).innerJoin(findings, eq(findings.targetId, targets.id)).where(eq(targets.projectId, projectId)).orderBy(asc(targets.name)),
    db.selectDistinct({ category: findings.category }).from(findings).where(eq(findings.projectId, projectId)),
    db.select({ n: count() }).from(findings).where(and(eq(findings.projectId, projectId), not(standsBehind()))),
  ]);
  return {
    tools: toolRows.map((r) => r.tool),
    targets: targetRows,
    categories: categoryRows.map((r) => r.category as Category),
    total: total?.n ?? 0,
  };
}

/** Everything the finding page shows: the finding, each tool's latest evidence, the scans that bound it, and its status history. */
export async function findingDetail(db: Db, findingId: string) {
  const [row] = await db
    .select({ finding: findings, targetName: targets.name, targetUrl: targets.baseUrl })
    .from(findings)
    .innerJoin(targets, eq(targets.id, findings.targetId))
    .where(eq(findings.id, findingId))
    .limit(1);
  if (!row) return null;
  const [evidence, history, scanRows, [seen], behind, inFront, leadsTo, ledFrom, fixedTogether] = await Promise.all([
    db
      .selectDistinctOn([observations.tool, observations.ruleId], {
        tool: observations.tool,
        ruleId: observations.ruleId,
        toolSeverity: observations.toolSeverity,
        evidence: observations.evidence,
        identity: observations.identity,
        scanId: observations.scanId,
        at: observations.createdAt,
      })
      .from(observations)
      .innerJoin(scans, eq(scans.id, observations.scanId))
      .where(eq(observations.findingId, findingId))
      .orderBy(observations.tool, observations.ruleId, ...shownFirst),
    db
      .select({ id: findingStatusHistory.id, from: findingStatusHistory.fromStatus, to: findingStatusHistory.toStatus, note: findingStatusHistory.note, at: findingStatusHistory.at, userName: users.name })
      .from(findingStatusHistory)
      .leftJoin(users, eq(users.id, findingStatusHistory.userId))
      .where(eq(findingStatusHistory.findingId, findingId))
      .orderBy(desc(findingStatusHistory.at)),
    db.select({ id: scans.id, queuedAt: scans.queuedAt }).from(scans).where(inArray(scans.id, [row.finding.firstSeenScanId, row.finding.lastSeenScanId])),
    db.select({ scans: sql<number>`count(distinct ${observations.scanId})::int` }).from(observations).where(eq(observations.findingId, findingId)),
    sameWeaknessBehind(db, [findingId]),
    db
      .select({ id: findings.id, title: findings.title, about: findingLinks.about, kind: findingLinks.kind })
      .from(findingLinks)
      .innerJoin(findings, eq(findings.id, findingLinks.relatedFindingId))
      .where(and(inArray(findingLinks.kind, BEHIND), eq(findingLinks.findingId, findingId)))
      .orderBy(asc(findings.createdAt)),
    db
      .select({ id: findings.id, title: findings.title, severity: findings.severity, location: findings.location, about: findingLinks.about, state: findingLinks.state })
      .from(findingLinks)
      .innerJoin(findings, eq(findings.id, findingLinks.relatedFindingId))
      .where(and(eq(findingLinks.kind, "leads_to"), eq(findingLinks.findingId, findingId)))
      .orderBy(asc(findings.createdAt)),
    db
      .select({ id: findings.id, title: findings.title, severity: findings.severity, location: findings.location, about: findingLinks.about, state: findingLinks.state })
      .from(findingLinks)
      .innerJoin(findings, eq(findings.id, findingLinks.findingId))
      .where(and(eq(findingLinks.kind, "leads_to"), eq(findingLinks.relatedFindingId, findingId)))
      .orderBy(asc(findings.createdAt)),
    db
      .select({ id: findings.id, title: findings.title, severity: findings.severity, status: findings.status, location: findings.location, about: findingLinks.about })
      .from(findingLinks)
      .innerJoin(findings, eq(findings.id, findingLinks.relatedFindingId))
      .where(and(eq(findingLinks.kind, "fixed_together"), eq(findingLinks.findingId, findingId)))
      .orderBy(asc(findings.createdAt)),
  ]);
  // What the other tools said of the same weakness: their own words, their own severity and their own evidence.
  const others = behind.length === 0 ? [] : await db.select({ id: findings.id, title: findings.title, severity: findings.severity }).from(findings).where(inArray(findings.id, behind.map((b) => b.id))).orderBy(asc(findings.createdAt));
  const otherEvidence =
    behind.length === 0
      ? []
      : await db
          .selectDistinctOn([observations.findingId, observations.tool, observations.ruleId], { findingId: observations.findingId, tool: observations.tool, ruleId: observations.ruleId, evidence: observations.evidence })
          .from(observations)
          .innerJoin(scans, eq(scans.id, observations.scanId))
          .where(inArray(observations.findingId, behind.map((b) => b.id)))
          .orderBy(observations.findingId, observations.tool, observations.ruleId, ...shownFirst);
  return {
    ...row,
    /** The findings this one stands behind. When there is one, this finding is not in the list by itself. */
    inFront,
    /** Attack paths: the findings that need what this one gives, and the ones that give what this one needs. */
    leadsTo,
    ledFrom,
    /** Other weaknesses of the same piece of code, each a finding of its own in the list (`lib/engine/fixed-together.ts`). */
    fixedTogether,
    /** The findings that stand behind this one. */
    sameWeakness: others.map((other) => ({
      ...other,
      about: behind.find((b) => b.id === other.id)?.about ?? null,
      kind: behind.find((b) => b.id === other.id)?.kind ?? ("duplicates" as LinkKind),
      tools: [...new Set(behind.find((b) => b.id === other.id)?.tools ?? [])].sort(),
      evidence: otherEvidence.filter((e) => e.findingId === other.id),
    })),
    evidence,
    history,
    firstSeen: scanRows.find((s) => s.id === row.finding.firstSeenScanId) ?? null,
    lastSeen: scanRows.find((s) => s.id === row.finding.lastSeenScanId) ?? null,
    scansSeenIn: seen?.scans ?? 0,
  };
}

export type FindingDetail = NonNullable<Awaited<ReturnType<typeof findingDetail>>>;

/**
 * The attack paths of a project: every link between two findings, and what a page needs to show the
 * findings they join. The paths themselves are put together by `pathsOf` (`lib/engine/paths.ts`).
 */
export async function attackPaths(db: Db, projectId: string) {
  const rows = await db
    .select({ fromId: findingLinks.findingId, toId: findingLinks.relatedFindingId, state: findingLinks.state, about: findingLinks.about })
    .from(findingLinks)
    .where(and(eq(findingLinks.projectId, projectId), eq(findingLinks.kind, "leads_to")));
  const links = rows.map((row) => ({ ...row, state: row.state ?? ("unproven" as const), about: row.about ?? "" }));
  const ids = [...new Set(links.flatMap((link) => [link.fromId, link.toId]))];
  if (ids.length === 0) return { links: [], steps: [] };
  const found = await db
    .select({ id: findings.id, title: findings.title, severity: findings.severity, verification: findings.verification, status: findings.status, location: findings.location, targetName: targets.name, targetId: findings.targetId, lastSeenAt: scans.queuedAt })
    .from(findings)
    .innerJoin(targets, eq(targets.id, findings.targetId))
    .innerJoin(scans, eq(scans.id, findings.lastSeenScanId))
    .where(inArray(findings.id, ids));
  // The same reading as when the links were made, so that the page shows the two observations that the sentence of a link is about.
  const reported = (await Promise.all([...new Set(found.map((one) => one.targetId))].map((targetId) => reportedFindings(db, targetId)))).flat();
  const shown = (one: Declared | undefined) => (one ? { evidence: one.evidence, reader: one.reader, ruleId: one.ruleId } : null);
  return {
    links: links.map((link) => {
      const [from, to] = [reported.find((one) => one.id === link.fromId), reported.find((one) => one.id === link.toId)];
      const pair = from && to ? witness(from, to) : null;
      // What would prove a link that is not proven: a test that the verification stage runs, or that none exists.
      return { ...link, gave: shown(pair?.gave), needed: shown(pair?.needed), test: pair ? whatWouldProve(pair.fact.kind, link.state) : null };
    }),
    steps: found,
  };
}

export type AttackPaths = Awaited<ReturnType<typeof attackPaths>>;

/** A scan's site map, in the order it was stored. */
export async function scanSiteMap(db: Db, scanId: string): Promise<SiteMapEntry[]> {
  return db
    .select({ method: scanUrls.method, url: scanUrls.url, kind: scanUrls.kind, source: scanUrls.source, statusCode: scanUrls.statusCode, params: scanUrls.params, identity: scanUrls.identity })
    .from(scanUrls)
    .where(eq(scanUrls.scanId, scanId))
    .orderBy(asc(scanUrls.id))
    .limit(5000);
}

/** What a scan's list of packages (SBOM) says about itself, without the document. Null: the scan has none. */
export async function scanSbomInfo(db: Db, scanId: string) {
  const [row] = await db
    .select({ specVersion: scanSboms.specVersion, tool: scanSboms.tool, packages: scanSboms.packages, files: scanSboms.files, createdAt: scanSboms.createdAt })
    .from(scanSboms)
    .where(eq(scanSboms.scanId, scanId))
    .limit(1);
  return row ?? null;
}

/** A scan's SBOM, the document itself. Null: the scan has none. */
export async function scanSbomDocument(db: Db, scanId: string): Promise<Record<string, unknown> | null> {
  const [row] = await db.select({ document: scanSboms.document }).from(scanSboms).where(eq(scanSboms.scanId, scanId)).limit(1);
  return row?.document ?? null;
}

export type { FindingStatus };

/** Open findings of a project by category, the most first. A finding behind another of the same weakness is not counted. */
export async function openByCategory(db: Db, projectId: string): Promise<{ category: Category; n: number }[]> {
  const rows = await db
    .select({ category: findings.category, n: count() })
    .from(findings)
    .where(and(eq(findings.projectId, projectId), inArray(findings.status, [...OPEN_STATUSES]), not(standsBehind())))
    .groupBy(findings.category);
  return rows.sort((a, b) => b.n - a.n || a.category.localeCompare(b.category));
}

/** How many of its last finished scans a target's line on the Dashboard shows. */
export const TREND_SCANS = 10;

/**
 * For each target of a project: its last finished scans, oldest first, with how many findings each saw
 * and how many of those were rated High or Critical, as the scan kept it when it ended. A finding behind
 * another of the same weakness that the same scan saw is not counted, as in the list. A scan that kept
 * nothing is counted as of today and marked (`trendCount`).
 */
export async function targetTrends(db: Db, projectId: string) {
  const all = await db
    .select({ id: scans.id, targetId: scans.targetId, at: scans.queuedAt, profile: scans.profile, kept: sql<ScanSummary["seen"] | null>`${scans.summary}->'seen'` })
    .from(scans)
    .where(and(eq(scans.projectId, projectId), eq(scans.kind, "scan"), eq(scans.status, "done")))
    .orderBy(desc(scans.queuedAt));
  const kept = new Map<string, typeof all>();
  for (const scan of all) {
    if (!scan.targetId) continue;
    const list = kept.get(scan.targetId) ?? [];
    if (list.length < TREND_SCANS) kept.set(scan.targetId, [...list, scan]);
  }
  // Only a scan that kept no counts is counted now, as its findings are rated and joined today.
  const today = await seenCounts(db, [...kept.values()].flat().filter((scan) => !scan.kept).map((scan) => scan.id));
  return [...kept.entries()].map(([targetId, list]) => ({
    targetId,
    scans: [...list].reverse().map((scan) => ({ id: scan.id, at: scan.at, profile: scan.profile, ...trendCount(scan.kept, today.get(scan.id) ?? {}) })),
  }));
}

/** Every tool rule that reported a finding, with each identity it was seen as. For the words on how it was found (lib/engine/impact.ts). */
export const sightingsOf = (db: Db, findingId: string) =>
  db.selectDistinct({ tool: observations.tool, ruleId: observations.ruleId, identity: observations.identity }).from(observations).where(eq(observations.findingId, findingId));
