/**
 * The accuracy scorecard: scans every known-answer target and counts what was found, missed and
 * reported wrongly (ROADMAP.md, Phase 10). Needs Docker and the database, about 10 GB of free memory
 * for three scans at a time, and the internet once a day for the lists of advisories.
 *
 *   npm run accuracy                         every target, compared with the accepted results
 *   npm run accuracy -- --only shop,headers  some groups or targets
 *   npm run accuracy -- --at-once 1          one group at a time, for a small computer
 *   npm run accuracy -- --accept             take the last results as the accepted ones, without a scan
 *
 * It ends with an error when a planted mistake is no longer found, when there is a new false alarm, or
 * when a scan did not finish. The scans run in this process, by the same function the worker calls.
 * Do not start the worker while it runs: a worker that starts clears away the scans of others.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { and, eq, inArray, sql } from "drizzle-orm";
import { closeDb, getDb } from "@/db/client";
import { findings, observations, projects, scans, scanSteps, targets } from "@/db/schema";
import { LOCAL_USER_ID } from "@/db/seed";
import { logAction } from "@/lib/audit";
import { systemClock } from "@/lib/clock";
import { getDocker } from "@/lib/docker/client";
import { cleanupScan } from "@/lib/docker/run";
import { saveIdentity } from "@/lib/identities/store";
import type { IdentityInput } from "@/lib/identities/validate";
import { createScan, runScan } from "@/lib/scan/run-scan";
import { KNOWN, type KnownGroup, type KnownTarget, NOT_MEASURED, writeSource } from "./known-answers";
import { report } from "./report";
import { percent, recall, byCategory, total, type Reported, type Result, type Results, score, worse } from "./score";

const ACCEPTED = "tests/accuracy/accepted.json";
/** Real applications of others have a file of their own, with a day of its own. */
const ACCEPTED_APART = "tests/accuracy/accepted-apart.json";
const LATEST = "scan-output/accuracy-latest.json";
const PAGE = "docs/ACCURACY.md";
const say = (message: string) => console.log(message);
const read = (file: string): { day: string; results: Results } => (existsSync(file) ? (JSON.parse(readFileSync(file, "utf8")) as { day: string; results: Results }) : { day: "", results: {} });
const option = (name: string) => {
  const at = process.argv.indexOf(`--${name}`);
  return at < 0 ? undefined : (process.argv[at + 1] ?? "");
};

const BLANK: IdentityInput = { label: "", role: "", kind: "json", username: "", secret: "", headerName: "", loginPath: "", usernameField: "email", passwordField: "password", tokenField: "", otp: false, otpSecret: "", otpField: "", otpPath: "", checkPath: "", checkText: "", avoidPaths: "", logoutPath: "", logoutMethod: "POST", markers: "", enabled: true, testAccount: true };

/** The place of a finding as the answers read it: without the host, and with the line of a file. */
export function placeOf(location: { kind: string; value: string; line?: number }): string {
  if (/^https?:\/\//.test(location.value)) {
    const url = new URL(location.value);
    return url.pathname + url.search;
  }
  return location.line === undefined ? location.value : `${location.value}:${location.line}`;
}

async function scanOne(known: KnownTarget): Promise<Result> {
  const db = getDb();
  const now = systemClock.now();
  const name = `Accuracy: ${known.id}`;
  const source = writeSource(known);
  try {
    // Only what an earlier run of this command made. A fresh target has no decisions and no history that could change the result.
    await db.delete(projects).where(eq(projects.name, name));
    const [project] = await db.insert(projects).values({ name, repoPath: source?.root ?? null, createdBy: LOCAL_USER_ID, createdAt: now, updatedAt: now }).returning();
    const { hostname, port } = new URL(known.baseUrl);
    const [target] = await db
      .insert(targets)
      .values({ projectId: project!.id, name: known.id, baseUrl: known.baseUrl, scope: { origins: [{ host: hostname, port: Number(port || 80) }], pathPrefixes: ["/"] }, profile: known.profile, containerName: known.container ?? null, disposableConfirmedAt: known.readsTraffic ? now : null, ...(known.attacksSignedIn ? { activeSignedInAt: now, activeSignedInBy: LOCAL_USER_ID } : {}), createdBy: LOCAL_USER_ID, createdAt: now, updatedAt: now })
      .returning();
    await logAction(db, systemClock, { action: "target.created", subjectType: "target", subjectId: target!.id, userId: LOCAL_USER_ID, projectId: project!.id, detail: { baseUrl: known.baseUrl, accuracy: true, ...(known.attacksSignedIn ? { activeSignedIn: true } : {}) } });
    for (const identity of known.identities ?? []) {
      const saved = await saveIdentity(db, systemClock, { targetId: target!.id, userId: LOCAL_USER_ID, input: { ...BLANK, ...identity } });
      if (!saved.ok) throw new Error(`${known.id}: the identity ${identity.label} was refused: ${JSON.stringify(saved)}`);
    }
    const scanId = await createScan(db, systemClock, { targetId: target!.id, userId: LOCAL_USER_ID });
    try {
      await runScan({ db, clock: systemClock, docker: getDocker(), workerStartedAt: systemClock.now() }, scanId);
    } finally {
      await cleanupScan(scanId);
    }

    const [scan] = await db.select().from(scans).where(eq(scans.id, scanId));
    const steps = await db.select().from(scanSteps).where(and(eq(scanSteps.scanId, scanId), inArray(scanSteps.status, ["failed", "queued", "running"])));
    const problems = [
      ...(scan?.status === "done" ? [] : [`the scan ended as ${scan?.status}: ${scan?.error ?? "no reason given"}`]),
      ...steps.map((step) => `the step "${step.title}" ended as ${step.status}: ${step.summary ?? ""}`),
      ...((scan?.summary?.egress.budget?.refused ?? 0) > 0 ? ["the scan ran out of requests, so parts of the target were not looked at"] : []),
    ];
    const rows = await db
      .select({ title: findings.title, category: findings.category, severity: findings.severity, verification: findings.verification, location: findings.location, rules: sql<string[]>`array_agg(distinct ${observations.ruleId})` })
      .from(findings)
      .innerJoin(observations, eq(observations.findingId, findings.id))
      .where(eq(observations.scanId, scanId))
      .groupBy(findings.id);
    const reported: Reported[] = rows
      .map(({ location, ...row }) => ({ ...row, at: placeOf(location) }))
      // An application on localhost shares its address with every other service of this computer. They are not part of it.
      .filter((row) => !(hostname === "localhost" && row.rules.every((rule) => rule.startsWith("network:"))));
    const seconds = Math.round(((scan?.finishedAt?.getTime() ?? 0) - (scan?.startedAt?.getTime() ?? 0)) / 1000);
    // Everything that was reported, to be read by a person: of an application of others nobody has the whole list.
    if (known.attacksSignedIn) writeFileSync(`scan-output/accuracy-${known.id}-reported.json`, JSON.stringify(reported, null, 1));
    return { score: score(known, reported), problems, seconds: Math.max(0, seconds) };
  } finally {
    source?.remove();
  }
}

async function scanGroup(group: KnownGroup, results: Results): Promise<void> {
  const failed = (known: KnownTarget, error: unknown): Result => ({ score: score(known, []), problems: [`it could not be scanned: ${error instanceof Error ? error.message : String(error)}`], seconds: 0 });
  let stop: (() => Promise<void>) | null = null;
  try {
    stop = await group.start();
    for (const known of group.targets) {
      say(`  ${known.id}: started`);
      const result = await scanOne(known).catch((error: unknown) => failed(known, error));
      results[known.id] = result;
      const { found, missed, falseAlarms } = result.score;
      say(`  ${known.id}: ${found.length} of ${found.length + missed.length} found, ${falseAlarms.length} false alarms, ${result.seconds} s${result.problems.length > 0 ? ", NOT FINISHED AS IT SHOULD" : ""}`);
    }
  } catch (error) {
    for (const known of group.targets) results[known.id] ??= failed(known, error);
  } finally {
    await stop?.();
  }
}

const everyTarget = KNOWN.filter((group) => !group.apart).flatMap((group) => group.targets);
const apartTargets = KNOWN.filter((group) => group.apart).flatMap((group) => group.targets);

function accept(): void {
  const latest = read(LATEST);
  if (Object.keys(latest.results).length === 0) throw new Error("There is no result to accept. Run `npm run accuracy` first.");
  const broken = Object.entries(latest.results).filter(([, one]) => one.problems.length > 0);
  if (broken.length > 0) throw new Error(`Not accepted: ${broken.map(([id]) => id).join(", ")} did not finish, and a scan that did not look proves nothing.`);
  // In the order of the list, and only what is still on it. A file that this run says nothing about keeps its day.
  const take = (file: string, targets: KnownTarget[]) => {
    const before = read(file);
    if (!targets.some(({ id }) => latest.results[id])) return before;
    const merged = { ...before.results, ...latest.results };
    const results: Results = Object.fromEntries(targets.flatMap(({ id }) => (merged[id] ? [[id, merged[id]]] : [])));
    writeFileSync(file, `${JSON.stringify({ day: latest.day, results }, null, 2)}\n`);
    return { day: latest.day, results };
  };
  const planted = take(ACCEPTED, everyTarget);
  const apart = take(ACCEPTED_APART, apartTargets);
  writeFileSync(PAGE, report(planted.results, everyTarget, NOT_MEASURED, planted.day, { ...apart, targets: apartTargets }));
  say(`Accepted ${Object.keys(latest.results).length} of ${everyTarget.length + apartTargets.length} targets. ${PAGE} is written.`);
}

async function main(): Promise<number> {
  if (process.argv.includes("--accept")) {
    accept();
    return 0;
  }
  const only = option("only")?.split(",").map((one) => one.trim()).filter(Boolean);
  const unknown = only?.filter((one) => !KNOWN.some((group) => group.id === one || group.targets.some((target) => target.id === one))) ?? [];
  if (unknown.length > 0 || only?.length === 0) throw new Error(`No such target or group: ${unknown.join(", ") || "none was named"}. There are: ${KNOWN.map((group) => `${group.id} (${group.targets.map((target) => target.id).join(", ")})`).join("; ")}.`);
  const atOnce = Number(option("at-once") ?? 3);
  if (!Number.isInteger(atOnce) || atOnce < 1 || atOnce > 6) throw new Error("--at-once takes a number from 1 to 6.");
  const groups = KNOWN.map((group) => ({ ...group, targets: group.targets.filter((target) => (only ? only.includes(group.id) || only.includes(target.id) : !group.apart)) })).filter((group) => group.targets.length > 0);

  const results: Results = {};
  const waiting = groups.filter((group) => !group.apart);
  say(`Scanning ${groups.flatMap((group) => group.targets).length} known-answer targets, ${atOnce} at a time.`);
  await Promise.all(
    Array.from({ length: atOnce }, async () => {
      for (let group = waiting.shift(); group; group = waiting.shift()) await scanGroup(group, results);
    }),
  );
  // One at a time: they stand on one port, and Juice Shop alone may take 6 GB.
  for (const group of groups.filter((one) => one.apart)) await scanGroup(group, results);
  const day = systemClock.now().toISOString().slice(0, 10);
  mkdirSync("scan-output", { recursive: true });
  writeFileSync(LATEST, JSON.stringify({ day, results }, null, 2));

  const lines = byCategory(Object.values(results).map((one) => one.score));
  for (const [category, line] of lines) say(`${category.padEnd(16)} ${line.found} of ${line.planted} found (${percent(recall(line))}), ${line.falseAlarms} false alarms`);
  const all = total(lines.values());
  say(`${"all".padEnd(16)} ${all.found} of ${all.planted} found (${percent(recall(all))}), ${all.falseAlarms} false alarms`);
  const wrong = worse({ ...read(ACCEPTED).results, ...read(ACCEPTED_APART).results }, results);
  if (wrong.length === 0) say("Nothing is worse than the accepted results.");
  else say(`\n${wrong.length} thing(s) to look at that are not in the accepted results:\n${wrong.map((one) => `  ${one}`).join("\n")}`);
  return wrong.length === 0 ? 0 : 1;
}

main()
  .catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : error);
    return 1;
  })
  .then(async (code) => {
    await closeDb();
    process.exit(code);
  });
