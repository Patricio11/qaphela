import { and, count, countDistinct, eq, inArray } from "drizzle-orm";
import type Docker from "dockerode";
import type { Db } from "@/db/client";
import { findings, type IdentityRef, observations, projects, type ScanConfig, scanIdentities, type ScanSummary, scans, type SourceSummary, scanStepPlaces, scanSteps, scanUrls, targets } from "@/db/schema";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { approvalProblem, approve, checkProblem, outsideRefusal, paymentContainmentProblem } from "@/lib/containment/approval";
import type { ApprovalInput } from "@/lib/containment/approval-words";
import { changePlanOf } from "@/lib/containment/check";
import { routeTo, RouteError, verifyContainment } from "@/lib/containment/verify";
import { cleanupScan, createScanNetwork } from "@/lib/docker/run";
import type { ObservationDraft, SiteMapEntry } from "@/lib/engine/types";
import { asWritten } from "@/lib/runners/address";
import { selectChanges, selectTemplates } from "@/lib/runners/nuclei-reviewed";
import { inScope } from "@/lib/scope";
import { PROFILE_INFO } from "@/lib/targets/validate";
import { cleanUrl, isSecretName } from "@/lib/traffic/clean";
import { cleanUpCanaries } from "@/lib/writes/canaries";
import { changeLedger } from "@/lib/writes/changes";
import { disposableProblem, recoveryProblemOn, readsTraffic, recoveryRefusal, writePermission } from "@/lib/writes/permission";
import { confirmedPayment, identitiesOf } from "@/lib/writes/payment";
import { paymentProblemOn, paymentRefusal } from "@/lib/writes/payment-permission";
import { confirmedRecovery, leftToken, signInNames } from "@/lib/writes/recovery";
import { confirmedRecipes } from "@/lib/writes/store";
import { ownershipProblem, ownershipProblemOutside, type ProofDeps } from "@/lib/ownership/check";
import { NOT_PROVEN } from "@/lib/ownership/proof";
import { isLocalHost } from "@/scanner-images/egress-proxy/recipes";
import { placesAsked } from "@/lib/engine/diff";
import { buildSiteMap } from "@/lib/engine/sitemap";
import type { ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import { BUDGET_SKIP, budgetFor, SENDS_NOTHING } from "./budget";
import { type EgressProxy, INTRUSIVE_METHODS, READ_METHODS, startEgressProxy } from "./egress";
import { pruneExchanges, storeExchanges } from "./exchanges";
import { seenCounts } from "./counts";
import { recordImages } from "./images";
import { persistObservations } from "./persist";
import { linkFixedTogether } from "./fixed-together";
import { linkPaths } from "./paths";
import { linkSourceToRunning } from "./correlate";
import { linkSameWeakness } from "./same-weakness";
import { comparePlans, imagesFor, planFor, stepsFor } from "./plan";
import { startTraffic } from "./traffic";
import { readSourceKept, sayKept } from "./source-kept";
import type { SourceReading } from "./source-routes";
import { routeCoverage } from "@/lib/engine/route-coverage";
import type { SourceRoute } from "@/lib/engine/routes";
import { ensureEpss, loadKev, readEpss } from "./vuln-db";
import { markExploited } from "@/lib/engine/kev";
import { markEpss } from "@/lib/engine/epss";
import { allowancesOf } from "./allowances";
import { sayPlace, sayPlaces, sayWay, sourceSentences } from "./source-sentences";
import { type Allowance, mayAllow, sayWrites } from "@/lib/engine/source-changes";
import { createStepLogger, planSteps, runStep, type ScanContext, skipRemainingSteps, StepError, type StepLogger, StepSkip } from "./steps";
import { linkedKey } from "./tools/katana";
import { type Kind, sensitiveValues } from "@/lib/engine/sensitive";
import { maskAnswer, maskSeen, seenPattern } from "./clean-draft";
import { heldByFloor } from "./held";
import { refusalKind, type RefusalKind, type ScanState, targetWentQuiet, type ToolEnv, upstreamAnswered } from "./tool-env";

export { upstreamAnswered };

/**
 * A scan of a registered target: a scan network, the egress proxy, then the tools the profile
 * names (lib/scan/plan.ts), one step each. Every tool reaches the target only through the proxy,
 * and everything a tool reports is scope-filtered, normalised and fingerprinted before it is stored.
 */

export class ScanRequestError extends Error {}

/**
 * Called by the dashboard. Snapshots the target as it is now, plans the steps, and audits who asked.
 * `approval`: the person's yes to the changes of this scan. Without one it only reads.
 */
export async function createScan(db: Db, clock: Clock, input: { targetId: string; userId: string; approval?: ApprovalInput; /** For tests: how the proof of ownership is asked for. */ proof?: ProofDeps }): Promise<string> {
  const [target] = await db.select().from(targets).where(eq(targets.id, input.targetId)).limit(1);
  if (!target) throw new ScanRequestError("No such target.");
  // Rule 1, checked again at the moment of scanning: the base URL must sit inside the target's own scope.
  const decision = inScope(target.scope, target.baseUrl);
  if (!decision.allowed) throw new ScanRequestError(`Blocked: the base URL is out of scope (${decision.reason}). Edit the target.`);

  const [active] = await db
    .select({ id: scans.id })
    .from(scans)
    .where(and(eq(scans.targetId, target.id), inArray(scans.status, ["queued", "running"])))
    .limit(1);
  if (active) throw new ScanRequestError("A scan of this target is already queued or running.");

  // Rule 1, where the platform asks for it: the target is proven to be the person's own, each time.
  const unproven = await ownershipProblem(db, clock, target, input.proof);
  if (unproven) throw new ScanRequestError(NOT_PROVEN(new URL(target.baseUrl).host, unproven));

  // Only what names them. The credentials stay in the vault until the worker signs in.
  const identities: IdentityRef[] = await db
    .select({ id: scanIdentities.id, label: scanIdentities.label, role: scanIdentities.role })
    .from(scanIdentities)
    .where(and(eq(scanIdentities.targetId, target.id), eq(scanIdentities.enabled, true)))
    .orderBy(scanIdentities.createdAt);

  // Rule 7: off by default. A target that is marked but may not be is refused out loud, and not scanned as if nothing were wrong.
  const writeProblem = target.disposableConfirmedAt ? disposableProblem(target) : null;
  if (writeProblem) throw new ScanRequestError(`Blocked: ${writeProblem} Edit the target.`);
  const recipes = target.disposableConfirmedAt ? await confirmedRecipes(db, target.id) : [];
  const recovery = target.disposableConfirmedAt ? await confirmedRecovery(db, target.id) : null;
  const recoveryProblem = recovery ? recoveryProblemOn(target, recovery, await signInNames(db, target.id)) : null;
  if (recoveryProblem) throw new ScanRequestError(`Blocked: ${recoveryProblem} Edit or remove the recovery check of the target.`);
  // Phase 6B: settings that no longer fit the target are refused out loud. Whether its containment and the place of the stand-in hold is for the approval and for the worker.
  const payment = target.disposableConfirmedAt ? await confirmedPayment(db, target.id) : null;
  const paymentProblem = payment ? paymentProblemOn(target, payment.settings, await identitiesOf(db, target.id)) : null;
  if (paymentProblem) throw new ScanRequestError(`Blocked: ${paymentProblem} Edit or remove the payment checks of the target.`);
  const approved = input.approval ? approve(input.approval, { at: clock.now(), by: input.userId, plan: await changePlanOf(db, target), containment: target.containment }) : null;
  if (approved && !approved.ok) throw new ScanRequestError(approved.error);
  // Level 3: before anything is changed outside a container, the target is proven to be the person's own, whatever the platform asks of a scan that reads.
  const notOwn = approved?.ok && approved.value.uncontained ? await ownershipProblemOutside(db, clock, target, input.proof) : null;
  if (notOwn) throw new ScanRequestError(NOT_PROVEN(new URL(target.baseUrl).host, notOwn));
  // Level 2: only on Deep, only with the yes of a person on this target, and only where somebody signs in.
  const activeSignedIn = PROFILE_INFO[target.profile].intrusive && target.activeSignedInAt !== null && identities.length > 0;
  const config: ScanConfig = { ...(approved ? { approval: approved.value } : {}), identities, ...(activeSignedIn ? { activeSignedIn: true as const } : {}), ...(readsTraffic(target) ? { traffic: true as const } : {}), ...(recipes.length > 0 ? { writeRecipes: recipes } : {}), ...(recovery ? { recovery } : {}), ...(payment ? { paymentFlow: payment.settings } : {}) };
  if (target.profile !== "recon") {
    const { templates, digest } = selectTemplates(target.profile, target.scope);
    config.probes = { templates: templates.length, digest };
    const changeTemplates = target.disposableConfirmedAt ? selectChanges(target.profile) : [];
    if (changeTemplates.length > 0) config.changeTemplates = changeTemplates;
  }

  const [scan] = await db
    .insert(scans)
    .values({
      kind: "scan",
      projectId: target.projectId,
      targetId: target.id,
      status: "queued",
      profile: target.profile,
      targetSnapshot: { baseUrl: target.baseUrl, scope: target.scope, ...(target.disposableConfirmedAt ? { disposable: { confirmedAt: target.disposableConfirmedAt.toISOString() } } : {}), ...(target.uncontainedAt ? { uncontained: { at: target.uncontainedAt.toISOString() } } : {}), ...(target.containerName ? { containerName: target.containerName } : {}), requestBudget: budgetFor(target.profile, target.requestBudget) },
      config,
      startedBy: input.userId,
      queuedAt: clock.now(),
    })
    .returning({ id: scans.id });
  if (!scan) throw new Error("Could not create the scan.");
  await planSteps({ db, scanId: scan.id, projectId: target.projectId }, stepsFor(target.profile, config));
  await logAction(db, clock, {
    action: "scan.started",
    subjectType: "scan",
    subjectId: scan.id,
    userId: input.userId,
    projectId: target.projectId,
    detail: { targetId: target.id, baseUrl: target.baseUrl, profile: target.profile, ...(identities.length > 0 ? { identities: identities.map((i) => i.label) } : {}), ...(activeSignedIn ? { activeSignedIn: true } : {}), ...(target.disposableConfirmedAt ? { disposable: true, writeRecipes: recipes.length, recoveryCheck: recovery !== null, paymentChecks: payment !== null } : {}) },
  });
  if (approved)
    await logAction(db, clock, {
      action: "scan.changes_approved",
      subjectType: "scan",
      subjectId: scan.id,
      userId: input.userId,
      projectId: target.projectId,
      detail: { targetId: target.id, baseUrl: target.baseUrl, container: approved.value.container, ...(approved.value.uncontained ? { uncontained: true, declaredAt: target.uncontainedAt?.toISOString() } : {}), recipes: recipes.map((one) => one.name), recoveryCheck: recovery !== null, paymentChecks: payment ? { provider: payment.settings.provider, savedAt: payment.savedAt } : null, templates: (config.changeTemplates ?? []).map(({ id, sha256, class: of }) => ({ id, sha256, class: of })), plan: approved.value.plan, fingerprint: approved.value.fingerprint, endsAt: approved.value.endsAt, noRealData: true },
    });
  return scan.id;
}

/**
 * Called by the dashboard. A queued scan is cancelled on the spot. A running scan is flagged, and
 * the worker, which polls the flag, kills the scan's containers and ends it as cancelled.
 */
export async function requestCancel(db: Db, clock: Clock, input: { scanId: string; userId: string }): Promise<void> {
  const [scan] = await db.select().from(scans).where(eq(scans.id, input.scanId)).limit(1);
  if (!scan) throw new ScanRequestError("No such scan.");
  if (scan.status !== "queued" && scan.status !== "running") throw new ScanRequestError("This scan has already ended.");
  const now = clock.now();
  const cancelledWhileQueued = await db
    .update(scans)
    .set({ status: "cancelled", cancelRequestedAt: now, finishedAt: now })
    .where(and(eq(scans.id, scan.id), eq(scans.status, "queued")))
    .returning({ id: scans.id });
  if (cancelledWhileQueued.length > 0) {
    await db.update(scanSteps).set({ status: "skipped", summary: "Not run: the scan was cancelled." }).where(eq(scanSteps.scanId, scan.id));
  } else {
    await db.update(scans).set({ cancelRequestedAt: now }).where(eq(scans.id, scan.id));
  }
  await logAction(db, clock, {
    action: "scan.cancelled",
    subjectType: "scan",
    subjectId: scan.id,
    userId: input.userId,
    projectId: scan.projectId ?? undefined,
  });
}

/**
 * Keep where a step asked and was let through (`scan_step_places`), and how many places that is. A
 * step that asked at more places than are kept keeps none: its count stays empty, which reads as
 * "not known".
 */
export async function keepPlaces(db: Db, scanId: string, stepId: string, places: string[] | null): Promise<void> {
  if (places === null) return;
  for (let from = 0; from < places.length; from += 1000) {
    await db.insert(scanStepPlaces).values(places.slice(from, from + 1000).map((place) => ({ scanId, stepId, place }))).onConflictDoNothing();
  }
  await db.update(scanSteps).set({ places: places.length }).where(eq(scanSteps.id, stepId));
}

/** `turns`: where in the list each step began, and whether it asks for addresses of its own making. */
export function summariseEgress(entries: ProxyLogEntry[], turns: { from: number; probes: boolean }[] = [], limit?: number): ScanSummary["egress"] {
  // "Refused" alone means: it was going somewhere that is not the target. The other refusals are listed for what they are.
  const of = (kind: RefusalKind) => entries.filter((e) => refusalKind(e) === kind);
  const address = of("address");
  const hostHeaders = of("host-header").length;
  const overrides = of("override").length;
  const paths = of("path").length;
  const refusedMethods: Record<string, number> = {};
  for (const e of of("method")) refusedMethods[e.method] = (refusedMethods[e.method] ?? 0) + 1;
  const guarded = { target: new Set<string>(), probes: new Set<string>() };
  for (const [index, e] of entries.entries()) {
    if (refusalKind(e) !== "signed-in") continue;
    const made = turns.findLast((turn) => turn.from <= index)?.probes ?? false;
    guarded[made ? "probes" : "target"].add(cleanUrl(`http://path.invalid${e.path ?? "/"}`).replace("http://path.invalid", ""));
  }
  const guardedPaths = [...guarded.target].sort().slice(0, 50);
  const guardedProbes = [...guarded.probes].filter((path) => !guarded.target.has(path)).length;
  const certError = entries.find((e) => e.certError)?.certError;
  return {
    allowed: entries.filter((e) => e.decision === "allow").length,
    refused: address.length,
    refusedHosts: [...new Set(address.map((e) => `${e.host}:${e.port}`))].sort().slice(0, 50),
    ...(Object.keys(refusedMethods).length > 0 ? { refusedMethods } : {}),
    ...(hostHeaders > 0 ? { refusedHostHeaders: hostHeaders } : {}),
    ...(overrides > 0 ? { refusedOverrides: overrides } : {}),
    ...(paths > 0 ? { refusedPaths: paths } : {}),
    ...(guardedPaths.length > 0 ? { guardedPaths } : {}),
    ...(guardedProbes > 0 ? { guardedProbes } : {}),
    ...(certError ? { certError } : {}),
    ...(limit === undefined ? {} : { budget: { limit, refused: of("budget").length } }),
  };
}

const MOST_LISTED = 50;
/** The ways to a write that are kept for one place. */
const MOST_WAYS = 3;

/** For the scan page: what the guard knew from the source, and what it did not. */
export function summariseSource(reading: SourceReading | undefined): SourceSummary {
  if (!reading) return { state: "none", routes: 0, changing: 0, changingRoutes: [], unread: 0, unreadFiles: [], cut: false };
  const { routes, places, allowed, lapsed, rewrites, laravel, yii, unread, packages, cut } = reading;
  const ok = new Set(allowed.map((one) => one.place));
  const refused = places.filter((one) => one.writes.length > 0 && !ok.has(one.place));
  // What every page shares comes first: allowing or changing it there settles the most.
  const listed = [...refused].sort((a, b) => Number(b.place === b.file) - Number(a.place === a.file) || b.routes.length - a.routes.length || a.place.localeCompare(b.place));
  const through = new Map<string, string[]>();
  for (const one of places) if (!refused.includes(one)) for (const write of one.passed) through.set(write, [...(through.get(write) ?? []), one.place]);
  const short = (list: Allowance[]) => list.slice(0, MOST_LISTED).map(({ place, reason }) => ({ place, reason }));
  return {
    state: routes.length === 0 ? "no-routes" : "read",
    routes: routes.length,
    changing: routes.filter((one) => one.changes).length,
    changingRoutes: listed.slice(0, MOST_LISTED).map((one) => {
      // The way to a write, for the writes that are told first, so that a person can judge why the route is refused.
      const ways = one.writes.flatMap((write) => (one.trails?.[write] ? [{ write, by: one.trails[write] ?? [] }] : [])).slice(0, MOST_WAYS);
      return { route: one.place, file: one.file, why: sayWrites(one.writes), covers: one.routes.length, writes: one.writes, allowable: one.writes.every(mayAllow), ...(ways.length > 0 ? { ways } : {}) };
    }),
    places: refused.length,
    letThrough: [...through].sort(([a, x], [b, y]) => y.length - x.length || a.localeCompare(b)).slice(0, MOST_LISTED).map(([write, at]) => ({ write, covers: at.length, places: at.slice(0, 5) })),
    letThroughTotal: through.size,
    allowed: short(allowed),
    lapsed: short(lapsed),
    unfinished: places.filter((one) => one.cut).map((one) => one.place).slice(0, MOST_LISTED),
    rewrites,
    ...(laravel ? { laravel: { missed: laravel.missed.length, missedList: laravel.missed.slice(0, 10), elsewhere: laravel.elsewhere, packages: laravel.packages, crowded: laravel.crowded } } : {}),
    ...(yii ? { yii: { missed: yii.missed.length, missedList: yii.missed.slice(0, 10), elsewhere: yii.elsewhere, packages: yii.packages, crowded: yii.crowded, apps: yii.apps } } : {}),
    packages: { read: packages.read.length, unread: packages.unread.slice(0, MOST_LISTED) },
    unread: unread.length,
    unreadFiles: unread.slice(0, MOST_LISTED),
    cut,
  };
}

/** Routes in the source against routes tested, from the proxy's own record of what it let through to the target. */
export function testedRoutes(routes: SourceRoute[], entries: ProxyLogEntry[]): NonNullable<SourceSummary["tested"]> {
  const asked = entries.filter((e) => e.decision === "allow" && e.kind !== "mailbox" && e.kind !== "provider" && e.kind !== "connect" && e.path !== undefined).map((e) => e.path as string);
  const { never, ...counts } = routeCoverage(routes, asked);
  return { ...counts, never: never.slice(0, MOST_LISTED) };
}

/** Store the site map. Called once, when the scan ends, with whatever the scan had mapped by then. */
async function storeSiteMap(db: Db, scanId: string, projectId: string, entries: SiteMapEntry[]): Promise<void> {
  for (let i = 0; i < entries.length; i += 500) {
    const batch = entries.slice(i, i + 500).map((entry) => ({ ...entry, scanId, projectId }));
    await db.insert(scanUrls).values(batch).onConflictDoNothing();
  }
}

/** The scan's numbers, counted from what was stored and not added up along the way: two tools reporting one finding is one finding. */
async function countStored(db: Db, scanId: string): Promise<Pick<ScanSummary, "observations" | "findingsNew" | "findingsSeenBefore">> {
  const [[seen], [fresh]] = await Promise.all([
    db.select({ observations: count(), findings: countDistinct(observations.findingId) }).from(observations).where(eq(observations.scanId, scanId)),
    db.select({ n: count() }).from(findings).where(eq(findings.firstSeenScanId, scanId)),
  ]);
  const findingsNew = fresh?.n ?? 0;
  return { observations: seen?.observations ?? 0, findingsNew, findingsSeenBefore: Math.max(0, (seen?.findings ?? 0) - findingsNew) };
}

export interface ScanDeps {
  db: Db;
  clock: Clock;
  docker: Docker;
  /** How often the worker looks for a cancel request. */
  cancelPollMs?: number;
  /** The check of the containment. Only a test that has no container of its own gives another one. */
  verify?: typeof verifyContainment;
}

/**
 * Called by the worker. The outcome of the scan is written to the scan row. "outdated": nothing was
 * run or written, because the scan was planned by a newer version than this worker. It is still queued.
 * `workerStartedAt` tells a scan from before an update from a worker that missed one.
 */
export async function runScan(deps: ScanDeps & { workerStartedAt: Date }, scanId: string): Promise<"finished" | "outdated"> {
  const { db, clock, docker } = deps;
  const [scan] = await db.select().from(scans).where(eq(scans.id, scanId)).limit(1);
  // Cancelled while it waited in the queue, or not a real scan: nothing to do.
  if (!scan || scan.status !== "queued" || !scan.projectId || !scan.targetId || !scan.targetSnapshot || !scan.profile) return "finished";
  const { projectId, targetId, profile } = scan;
  const { baseUrl, scope } = scan.targetSnapshot;
  /** The most requests this scan may send to its target, as it was queued. A scan queued before there was a limit has none. */
  const budget = scan.targetSnapshot.requestBudget;
  /** True once the proxy has refused a request for the budget. */
  let spent = false;

  const ctx: ScanContext = { db, clock, scanId, projectId };
  const stored = () => db.select().from(scanSteps).where(eq(scanSteps.scanId, scanId)).orderBy(scanSteps.position);
  const ownSteps = stepsFor(profile, scan.config);
  const compared = comparePlans(await stored(), ownSteps, { queued: scan.queuedAt, workerStarted: deps.workerStartedAt });
  if (compared === "outdated") return "outdated";
  const claimed = await db.transaction(async (tx) => {
    // In one statement, so a scan that was just cancelled, or handed to the queue twice, is not run.
    const taken = await tx.update(scans).set({ status: "running", startedAt: clock.now() }).where(and(eq(scans.id, scanId), eq(scans.status, "queued"))).returning({ id: scans.id });
    if (taken.length === 0) return false;
    if (compared === "replan") {
      await tx.delete(scanSteps).where(eq(scanSteps.scanId, scanId));
      await planSteps({ db: tx, scanId, projectId }, ownSteps);
    }
    return true;
  });
  if (!claimed) return "finished";
  const steps = await stored();
  // What a tool prints loses the sensitive values this scan saw in the answers of the target. Set further down.
  let cleanLog = (line: string) => line;
  const loggers = new Map<string, StepLogger>(steps.map((step) => [step.id, createStepLogger(ctx, step.id, (line) => cleanLog(line))]));
  const plan = planFor(profile, scan.config);
  // By position, because a tool can run more than once.
  const stepAt = (position: number, tool: string) => {
    const step = steps[position];
    const logger = step ? loggers.get(step.id) : undefined;
    return step && logger && step.tool === tool ? { id: step.id, logger } : null;
  };
  const proxyStep = stepAt(0, "egress-proxy");
  if (!proxyStep) {
    await db.update(scans).set({ status: "failed", error: "The steps of this scan could not be read. Start it again.", finishedAt: clock.now() }).where(eq(scans.id, scanId));
    return "finished";
  }
  if (compared === "replan") proxyStep.logger.system("This scan was queued before Qaphela was updated. Its steps were planned again, by the version that runs it.");

  // Cancellation: the dashboard sets a flag, we see it here and abort whatever container is running.
  const abort = new AbortController();
  const watcher = setInterval(() => {
    void db
      .select({ at: scans.cancelRequestedAt })
      .from(scans)
      .where(eq(scans.id, scanId))
      .then(([row]) => {
        if (row?.at) abort.abort();
      })
      .catch(() => {});
  }, deps.cancelPollMs ?? 1000);
  const stopIfCancelled = () => {
    if (abort.signal.aborted) throw new StepError("Cancelled.");
  };

  let error: string | null = null;
  let stepsFailed = 0;
  let egress: ProxyLogEntry[] = [];
  const turns: { from: number; probes: boolean }[] = [];
  let source: SourceSummary | undefined;
  let running: EgressProxy | undefined;
  let changes: ReturnType<typeof changeLedger> | undefined;
  const recordings: EgressProxy["exchanges"][] = [];
  const state: ScanState = { siteMap: [], sessions: new Map(), reached: [], imported: new Set(), linked: new Set(), roles: new Map(), holding: [], writes: { recipes: [], refused: "It is not allowed on this target." }, recoveryCheck: { recovery: null, refused: "It is not allowed on this target." }, paymentFlow: { config: null, refused: "It is not allowed on this target." }, changeTemplates: { templates: [], refused: "It is not allowed on this target." }, stillContained: () => Promise.resolve("Containment is not checked.") };
  // A retest also starts its crawl from the address of its finding. The scope is asked here, as for every address.
  const again = scan.config?.retest?.seed;
  if (again) {
    state.again = again;
    // Handed to the crawl, like an address a person imported: nobody came to it by a link, so the access step counts it as reached by nobody.
    state.imported.add(again);
    state.siteMap = buildSiteMap(scope, [{ method: "GET", url: again, source: "retest" }]).entries;
  }
  // The sensitive values in the answers of the target, so that no finding quotes one. In memory only, for this scan.
  const told = new Map<string, Kind>();
  const heard = new WeakSet<object>();
  const listen = () => {
    for (const e of recordings.flat()) {
      if (heard.has(e) || e.body === null) continue;
      heard.add(e);
      for (const [value, kind] of sensitiveValues(e.body)) told.set(value, kind);
    }
  };
  let pattern: { size: number; all: RegExp | null } = { size: -1, all: null };
  let listened = 0;
  cleanLog = (line) => {
    // A tool can print thousands of lines a second: the answers are looked through once a second at most.
    if (performance.now() - listened > 1000) {
      listen();
      listened = performance.now();
    }
    if (pattern.size !== told.size) pattern = { size: told.size, all: seenPattern(told, true) };
    return pattern.all ? line.replace(pattern.all, "****") : line;
  };
  const keepExchanges = async () => {
    listen();
    const recorded = recordings.flatMap((list) => list.splice(0));
    for (const e of recorded) {
      // A header that could be a credential is not passed on.
      const headers = Object.fromEntries(Object.entries(e.requestHeaders).filter(([name]) => !isSecretName(name)));
      // The crawler follows an address it read out of a script with the escapes still in it. What was sent is stored as it was
      // sent, and the access step is given the address the page meant, as the site map is.
      const url = asWritten(e.url);
      if (e.method === "GET" && url) state.reached.push({ by: e.identity, url, status: e.status, contentType: String(e.responseHeaders["content-type"] ?? ""), headers, handed: state.imported.has(e.url) && !state.linked.has(linkedKey(e.identity, e.url)) });
    }
    if (recorded.length > 0) await storeExchanges(db, { projectId, targetId, scanId }, recorded);
  };

  try {
    await recordImages(db, docker, scanId, imagesFor(profile, scan.config ?? {}));

    const proxy = await runStep(ctx, proxyStep.id, proxyStep.logger, async () => {
      const network = await createScanNetwork(scanId, docker);
      proxyStep.logger.system(`Created internal network ${network}.`);
      const intrusive = PROFILE_INFO[profile].intrusive;
      // Asked again now: the target may have been changed while the scan waited.
      const [now] = scan.targetSnapshot?.disposable ? await db.select().from(targets).where(eq(targets.id, targetId)).limit(1) : [];
      // Level 2 is asked again too: the yes may have been taken back while the scan waited.
      const [active] = scan.config.activeSignedIn ? await db.select({ at: targets.activeSignedInAt, rules: targets.activeRules, deepAt: targets.activeDeepAt }).from(targets).where(eq(targets.id, targetId)).limit(1) : [];
      const activeSignedIn = intrusive && active?.at != null;
      const activeDeep = activeSignedIn && active?.deepAt != null;
      if (scan.config.activeSignedIn && !activeSignedIn) proxyStep.logger.system("Attack requests as the signed-in identities were allowed when the scan was queued, and are not any more. Signed in, this scan only reads.");
      const { approval } = scan.config;
      const look = (own: string[]) => (deps.verify ?? verifyContainment)(docker, { container: approval?.container ?? "", baseUrl, runId: scanId, own, now: clock.now() });
      // First what costs nothing, then the check itself. A reason here closes the write tests, the recovery check and the templates alike.
      let closed: string | null = null;
      // What the worker's own check found, for the payment checks, which ask more of it.
      let checked: Awaited<ReturnType<typeof look>> | null = null;
      if (scan.targetSnapshot?.disposable && (scan.config.writeRecipes?.length || scan.config.recovery || scan.config.paymentFlow || scan.config.changeTemplates?.length)) {
        closed = approvalProblem(approval, { at: clock.now(), plan: now ? await changePlanOf(db, now) : null });
        if (!closed && approval?.uncontained) {
          // Level 3: there is no container to look at. What can be asked again is asked: the declaration, which the plan holds, and that the target is still declared.
          if (!now?.uncontainedAt) closed = "The target is no longer declared a test system outside Docker.";
          else proxyStep.logger.system("Containment: NOT CHECKED. A person declared this target a test system outside Docker, which holds only test data and can be reset, and approved the write tests and the payment checks for this scan. Qaphela cannot check that nothing these tests cause leaves that system.");
        } else if (!closed && approval) {
          const found = await look([]);
          checked = found;
          for (const one of found.checks) proxyStep.logger.system(`Containment: ${one.ok ? "yes" : "NO"}, ${one.detail}`);
          closed = checkProblem(approval, found);
        }
      }
      const permission = closed ? { ok: false as const, reason: closed } : scan.targetSnapshot?.disposable ? writePermission({ snapshot: scan.targetSnapshot, config: scan.config }, { target: now ?? null, confirmed: await confirmedRecipes(db, targetId) }) : null;
      if (permission) {
        state.writes = permission.ok ? { recipes: permission.writes.recipes, refused: null } : { recipes: [], refused: permission.reason };
        proxyStep.logger.system(
          permission.ok
            ? `Write tests: allowed for ${permission.writes.recipes.length} confirmed recipe(s), at most ${permission.writes.maxWrites} changes.`
            : `Write tests: not allowed. ${permission.reason} The proxy will refuse every change.`,
        );
      }
      const route = scan.targetSnapshot ? await routeTo(docker, { baseUrl, containerName: scan.targetSnapshot.containerName }).catch((e: unknown) => Promise.reject(e instanceof RouteError ? new StepError(e.message) : e)) : null;
      if (route) proxyStep.logger.system(`The target is a container. The proxy stands on its network (${route.networks.join(", ")}) and on no other, so it has no way out either.`);
      const { recovery = null } = scan.config;
      if (recovery && scan.targetSnapshot) {
        const beside = route ? route.names[new URL(recovery.mailbox).hostname.toLowerCase()] !== undefined : isLocalHost(new URL(recovery.mailbox).hostname);
        const refused = closed ?? outsideRefusal(approval) ?? (beside ? null : `The mailbox ${recovery.mailbox} is not on the network of the target.`) ?? recoveryRefusal({ snapshot: scan.targetSnapshot, config: scan.config }, { target: now ?? null, confirmed: await confirmedRecovery(db, targetId), signInNames: await signInNames(db, targetId) });
        state.recoveryCheck = { recovery: refused ? null : recovery, refused };
        proxyStep.logger.system(refused ? `Account recovery: not allowed. ${refused}` : `Account recovery: allowed for ${recovery.email}, with the mailbox at ${recovery.mailbox}.`);
      }
      const { paymentFlow = null } = scan.config;
      if (paymentFlow) {
        // `closed`: the yes of a person, bound to these settings and to when the secrets were saved, and the worker's own check of the containment. Then the target, and where Docker says the stand-in is now.
        const loose = approval?.uncontained ? null : approval && checked ? paymentContainmentProblem(paymentFlow, approval.container, checked, clock.now()) : "containment is not checked";
        const refused = closed ?? (loose ? `The payment checks need more than the other changes: ${loose}.` : null) ?? (scan.targetSnapshot ? paymentRefusal({ snapshot: scan.targetSnapshot, config: scan.config }, { target: now ?? null, confirmed: (await confirmedPayment(db, targetId))?.settings ?? null, identities: await identitiesOf(db, targetId), route }) : "The target is not known as it was when the scan was queued.");
        state.paymentFlow = { config: refused ? null : paymentFlow, refused };
        proxyStep.logger.system(refused ? `Payment checks: not allowed. ${refused}` : approval?.uncontained ? `Payment checks: allowed, with the stand-in provider at ${paymentFlow.provider}. Where the target itself sends its payments cannot be checked outside a container.` : `Payment checks: allowed, with the stand-in provider at ${paymentFlow.provider} on the network of the target.`);
      }
      const { changeTemplates = [] } = scan.config;
      if (changeTemplates.length > 0) {
        // `closed` has compared each of them, with its hash, to what a person approved and to what is reviewed now.
        const refused = closed ?? outsideRefusal(approval) ?? (route && scan.targetSnapshot?.disposable ? null : "The target is not a container that was checked.");
        state.changeTemplates = { templates: refused ? [] : changeTemplates, refused };
        proxyStep.logger.system(refused ? `Templates that change the target: not allowed. ${refused}` : `Templates that change the target: allowed for this scan are ${changeTemplates.map((one) => `${one.id} (${one.class}, ${one.sha256.slice(0, 12)})`).join(", ")}.`);
      }
      // Before the first request: the guard must know these routes before anything can open one.
      const [project] = await db.select({ repoPath: projects.repoPath, images: projects.images }).from(projects).where(eq(projects.id, projectId)).limit(1);
      if (project?.images) state.images = project.images;
      // Read now and not when the scan was queued: what a person took back meanwhile no longer counts.
      if (project?.repoPath) state.repoPath = project.repoPath;
      if (project?.repoPath) {
        // A reading that was kept is used again only while every file and folder it asked about answers as it did (`source-kept.ts`).
        const read = await readSourceKept(clock, project.repoPath, await allowancesOf(db, targetId), new URL(baseUrl).pathname, { sends: activeSignedIn });
        state.source = read.reading;
        proxyStep.logger.system(sayKept(read.kept));
      }
      source = summariseSource(state.source);
      for (const sentence of sourceSentences(source)) proxyStep.logger.system(sentence);
      for (const one of source.changingRoutes) proxyStep.logger.system(`Will not be opened: ${sayPlace(one)} (${one.why}).${(one.ways ?? []).map((way) => ` ${sayWay(way)}`).join("")}`);
      for (const one of source.letThrough ?? []) proxyStep.logger.system(`Let through: ${one.write} (${sayPlaces(one)}).`);
      if (state.source?.sends) proxyStep.logger.system(state.source.sends.length === 0 ? "Signed-in attack requests: the source names no route that sends a message or asks another system when something is sent to it." : `Signed-in attack requests: ${new Set(state.source.sends.map((one) => one.route.replace(/^(.*)\/index\.php(?=\/)/, "$1"))).size} routes stay shut for them, because their source sends a message or asks another system when something is sent there. A path can be opened by name on the page of the target.`);
      for (const one of source.allowed ?? []) proxyStep.logger.system(`Allowed by a person: ${one.place}. Reason: ${one.reason}`);
      // Every scan has a ledger: a sign-in is written down too, and what the scanners send on Deep. Without one the proxy sends nothing but reads.
      const [named] = await db.select({ name: targets.name }).from(targets).where(eq(targets.id, targetId)).limit(1);
      if (named) changes = changeLedger(db, clock, { projectId, targetId, scanId, targetName: named.name, baseUrl, templates: state.changeTemplates.templates });
      const earlier = state.recoveryCheck.recovery ? await leftToken(db, targetId) : null;
      const started = await startEgressProxy({ scanId, network, scope, intrusive, activeSignedIn, ...(approval?.uncontained && !closed ? { outside: true } : {}), ...(activeSignedIn && active?.rules ? { activeRules: active.rules } : {}), ...(activeDeep ? { activeDeep: true } : {}), ...(budget === undefined ? {} : { budget }), ...(permission?.ok ? { writes: permission.writes } : {}), ...(state.recoveryCheck.recovery ? { recovery: { ...state.recoveryCheck.recovery, ...(earlier ? { earlier } : {}) }, origin: new URL(baseUrl).origin } : {}), ...(state.paymentFlow.config ? { payment: state.paymentFlow.config, origin: new URL(baseUrl).origin } : {}), templates: state.changeTemplates.templates, sourceChanges: state.source?.changes, ...(state.source?.sends ? { sourceSends: state.source.sends } : {}), changes, route, onLog: proxyStep.logger.sink }, docker);
      running = started;
      // Level 3 has no container to look at again. The declaration is asked again instead, before each step that changes something.
      if (approval?.uncontained && !closed) {
        state.stillContained = async () => {
          const [still] = await db.select({ at: targets.uncontainedAt }).from(targets).where(eq(targets.id, targetId)).limit(1);
          return still?.at?.toISOString() === scan.targetSnapshot?.uncontained?.at ? null : "The declaration that this is a test system outside Docker was taken back or changed while the scan ran.";
        };
      } else if (approval && !closed)
        state.stillContained = async () => {
          // The check sends probes from inside the container of the target. They are not what the target sends.
          const reading = state.traffic && "id" in state.traffic ? state.traffic : null;
          await reading?.hold();
          try {
            return checkProblem(approval, await look([started.service.id, ...(reading ? [reading.id] : [])]));
          } finally {
            await reading?.goOn();
          }
        };
      if (scan.config.traffic) {
        // Asked again now: the target may have been changed while the scan waited.
        state.traffic = !route ? { refused: "The target is not reached as a container." } : !now || !readsTraffic(now) ? { refused: "The target is no longer a container that is marked as disposable." } : await startTraffic({ docker, scanId, route, proxyId: started.service.id });
        proxyStep.logger.system("refused" in state.traffic ? `Traffic of the target: not read. ${state.traffic.refused}` : "Traffic of the target: read from now on, from inside its own network. Only what it sends is looked at, passwords and contents never leave the container that reads them, and the packets are not kept.");
      }
      if (started.localNames.length > 0) proxyStep.logger.system(`${started.localNames.join(", ")}: this computer, as its hosts file says. Fixed for this scan.`);
      egress = started.entries;
      recordings.push(started.exchanges);
      const allowed = scope.origins.map((o) => `${o.host}:${o.port}`).join(", ");
      return { summary: `Proxy listening. Allowed: ${allowed}, paths ${scope.pathPrefixes.join(", ")}, methods ${(intrusive ? INTRUSIVE_METHODS : READ_METHODS).join(", ")}.`, value: { ...started, network } };
    });

    for (const [index, tool] of plan.entries()) {
      stopIfCancelled();
      const step = stepAt(index + 1, tool.tool);
      if (!step) continue;
      // Send less: once the proxy has refused a request for the budget, no step that sends to the target is started. What it would have looked for is not looked for.
      if (spent && budget !== undefined && !SENDS_NOTHING.has(tool.tool)) {
        await runStep(ctx, step.id, step.logger, () => Promise.reject(new StepSkip(BUDGET_SKIP(budget)))).catch((caught: unknown) => {
          if (!(caught instanceof StepSkip)) throw caught;
        });
        continue;
      }
      // What the crawl and each identity request is recorded for replay. What the scanners make up is not.
      const ofTheTarget = tool.identity !== undefined || tool.tool === "httpx" || tool.tool === "katana";
      proxy.record(ofTheTarget);
      turns.push({ from: egress.length, probes: !ofTheTarget });
      if (state.traffic && "id" in state.traffic) state.traffic.during({ title: tool.title, madeUp: !ofTheTarget && !SENDS_NOTHING.has(tool.tool) });
      let looked: string[] | null = null;
      const env: ToolEnv = {
        ctx,
        docker,
        scanId,
        projectId,
        targetId,
        stepId: step.id,
        baseUrl,
        scope,
        profile,
        probes: scan.config?.probes,
        network: proxy.network,
        proxy,
        log: step.logger,
        signal: abort.signal,
        state,
        identity: tool.identity,
        looked: (places) => {
          looked = places;
        },
        store: async (drafts: ObservationDraft[]) => {
          // Rule 9, for every tool: no finding keeps a record of a person that the target handed out.
          listen();
          let marked = drafts.map((one) => maskSeen(maskAnswer(one), told));
          if (drafts.some((one) => one.cves?.length)) {
            // Once for the scan, by the first step that names a CVE. That step's log says what it was compared with.
            state.kev ??= loadKev({ docker, clock, scanId, signal: abort.signal, say: (line) => step.logger.system(line) }).catch(() => null);
            const list = await state.kev;
            if (list) marked = markExploited(marked, list);
            // The EPSS scores too: fetched once for the scan, and searched for the CVE numbers of this step.
            const feeds = { docker, clock, scanId, signal: abort.signal, say: (line: string) => step.logger.system(line) };
            state.epss ??= ensureEpss(feeds).catch(() => null);
            const scores = (await state.epss) ? await readEpss(feeds, marked.flatMap((one) => one.cves ?? [])).catch(() => null) : null;
            if (scores) marked = markEpss(marked, scores);
          }
          return persistObservations(db, clock, { scanId, stepId: step.id, projectId, targetId, identity: tool.identity?.label }, marked);
        },
      };
      const mark = egress.length;
      try {
        await runStep(ctx, step.id, step.logger, () => tool.run(env));
      } catch (caught) {
        if (abort.signal.aborted) throw caught;
        if (caught instanceof StepSkip) continue;
        // Without the first probe there is no target to scan. Any other tool failing costs only its own results.
        if (tool.critical) throw caught;
        stepsFailed++;
      }
      stopIfCancelled();
      // If the target was answering and has now stopped, stop too. Carrying on would only add load.
      await new Promise((resolve) => setTimeout(resolve, 400));
      await keepExchanges();
      // Where the step asked, for the comparison with other scans. A scan does not fail for it.
      await keepPlaces(db, scanId, step.id, looked ?? placesAsked(egress.slice(mark))).catch((e) => console.error("[scan] places", e));
      // Rule 7, detect and report: what the proxy held back because it would move money or reach a person is a finding of the step that asked.
      const held = heldByFloor(egress.slice(mark), state.siteMap);
      if (held.drafts.length > 0 || held.other > 0) {
        const kept = held.drafts.length > 0 ? await env.store(held.drafts.map((draft) => ({ ...draft, seenAs: tool.identity?.label ?? null }))).catch((e) => (console.error("[scan] held", e), null)) : null;
        if (kept) step.logger.system(`${held.drafts.length} form(s) or call(s) of the target that move money, reach a person or change another system were held back by the proxy. Each is a finding for information: the route is there and was not tested.`);
        if (held.other > 0) step.logger.system(`The proxy also held back requests to ${held.other} such address(es) where the crawl saw no form: a scanner tried them of its own accord, so they say nothing of the target and are not reported.`);
        await step.logger.flush();
      }
      if (!spent && egress.slice(mark).some((entry) => refusalKind(entry) === "budget")) {
        spent = true;
        step.logger.system(`The scan has sent the ${budget?.toLocaleString("en-US")} requests it may send to this target. The steps that would send more do not run. Signing in and removing test records still work.`);
        await step.logger.flush();
      }
      if (targetWentQuiet(egress.slice(mark))) {
        throw new StepError(`The target stopped answering during the step "${tool.title}", so the scan was stopped. Check that the target is still running before scanning it again.`);
      }
    }
  } catch (caught) {
    error = caught instanceof Error ? caught.message : String(caught);
    await skipRemainingSteps(ctx, abort.signal.aborted ? "Not run: the scan was cancelled." : "Not run: the scan stopped at an earlier step.");
  } finally {
    clearInterval(watcher);
    // While the proxy still runs, and on a cancelled or failed scan too. Nothing to do unless the scan made records.
    const cleaned = await cleanUpCanaries(deps, scanId, running).catch((e) => {
      console.error("[scan] canaries", e);
      return null;
    });
    if (cleaned && cleaned.removed + cleaned.left > 0) proxyStep.logger.system(`Test records: ${cleaned.removed} removed, ${cleaned.left} left. The scan page lists them.`);
    // Before the proxy is stopped: what was sent may still get its answer.
    await changes?.finish().catch((e) => console.error("[scan] changes", e));
    await cleanupScan(scanId, docker).catch((e) => console.error("[scan] cleanup", e));
    await Promise.all([...loggers.values()].map((logger) => logger.flush()));
    const cancelled = abort.signal.aborted;
    // A retest asks at one address, so what it did not ask for says nothing.
    if (source && state.source && state.source.routes.length > 0 && !scan.config?.retest) source = { ...source, tested: testedRoutes(state.source.routes, egress) };
    let summary: ScanSummary = { egress: summariseEgress(egress, turns, budget), observations: 0, findingsNew: 0, findingsSeenBefore: 0, urls: 0, stepsFailed, ...(state.writeTests ? { writeTests: state.writeTests } : {}), ...(state.recovery ? { recovery: state.recovery } : {}), ...(source ? { source } : {}), ...(state.roles.size > 0 ? { roles: [...state.roles.values()] } : {}), ...(state.packs ? { packs: state.packs } : {}), ...(state.payment ? { payment: state.payment } : {}), ...(state.paymentFacts ? { paymentFlow: state.paymentFacts } : {}) };
    try {
      await keepExchanges();
      await pruneExchanges(db, targetId);
      await storeSiteMap(db, scanId, projectId, state.siteMap);
      // Also after a scan that failed or was stopped: what it stored is in the list all the same.
      await linkSameWeakness(db, clock, { projectId, targetId });
      // After the links of one weakness: a source finding goes behind the finding that is in front.
      await linkSourceToRunning(db, clock, { projectId, targetId }, state.source?.routes);
      await linkPaths(db, clock, { projectId, targetId });
      // No finding goes behind another for this one, so it changes no count.
      await linkFixedTogether(db, clock, { projectId, targetId });
      summary = { ...summary, ...(await countStored(db, scanId)), urls: state.siteMap.length };
      // After the findings were joined: the counts as they are now, which no later rating changes.
      const seen = (await seenCounts(db, [scanId])).get(scanId);
      if (seen) summary = { ...summary, seen };
    } catch (caught) {
      console.error("[scan] summary", caught);
      error ??= "The scan ran, but its summary could not be stored.";
    }
    await db
      .update(scans)
      .set({
        status: cancelled ? "cancelled" : error === null ? "done" : "failed",
        error: cancelled ? null : error,
        summary,
        finishedAt: clock.now(),
      })
      .where(eq(scans.id, scanId));
    await logAction(db, clock, {
      action: cancelled ? "scan.stopped" : error === null ? "scan.finished" : "scan.failed",
      subjectType: "scan",
      subjectId: scanId,
      projectId,
      detail: cancelled || error === null ? { ...summary, egress: undefined, writeTests: undefined, recovery: undefined, paymentFlow: undefined, source: undefined, roles: undefined } : { error },
    });
  }
  return "finished";
}
