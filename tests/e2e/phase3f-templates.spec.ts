import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import { and, asc, eq, inArray } from "drizzle-orm";
import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { Pool } from "pg";
import * as schema from "@/db/schema";
import { ensureLocalUser, LOCAL_USER_ID } from "@/db/seed";
import { systemClock } from "@/lib/clock";
import { planDigest } from "@/lib/containment/approval";
import { changeOffer, changePlanOf, runContainmentCheck } from "@/lib/containment/check";
import { getDocker } from "@/lib/docker/client";
import { IMAGES } from "@/lib/docker/images";
import { nucleiChangeCommand } from "@/lib/runners/nuclei";
import { NUCLEI_QUARANTINED } from "@/lib/runners/nuclei-quarantine";
import { templatePolicy } from "@/lib/runners/nuclei-policy";
import { type Review, REVIEWS, selectTemplates } from "@/lib/runners/nuclei-reviewed";
import { createScan, runScan } from "@/lib/scan/run-scan";
import { cleanUrl } from "@/lib/traffic/clean";
import { whatToDo } from "@/lib/writes/change-words";
import { reportSettled } from "@/lib/writes/changes";
import { ContainedGroup, docker, insideJson } from "./contained";
import { leftovers, query } from "./helpers";

/**
 * Phase 3F, steps 5 and 6: the templates that make something new and those that change what is there, with the real
 * nuclei, the real proxy and a target whose containment is checked for real. The reviews are made here and in memory, and only in this process. Nothing in
 * this file approves a template for anybody: nuclei-reviewed.json is not touched, and the last test says so.
 */

const APP = "qaphela-e2e-flawed";
const GROUP = new ContainedGroup("qaphela-e2e-flawed-net");
const BASE = `http://${APP}:8080`;
const COCKPIT = "CVE-2026-4631";
const RAISECOM = "raisecom-rce";
/** Writes over config_application.txt, which the flawed app has from the start. */
const TOPSEC = "topsec-topacm-rce";
/** After TOPSEC in the order of the files, so it shows whether the step went on. */
const WEAVER = "weaver-group-xml-sqli";
const CONFIG = "mode=production\n";
const OVERWRITES = "Overwrites config_application.txt in the web folder with a random text";
const reviewedBefore = readFileSync("lib/runners/nuclei-reviewed.json", "utf8");

const review = (id: string, over: Partial<Review["templates"][number]> = {}, about: Partial<Review> = {}): Review => {
  const held = NUCLEI_QUARANTINED.find((one) => one.id === id);
  if (!held) throw new Error(id);
  return { id: `test-${id}`, class: "additive", reason: "Writes a harmless text under a random name.", reviewer: "A test", date: "2026-12-17", leavesBehind: `A text file with a random name, made by ${id}`, uat: false, templates: [{ id, path: held.path, sha256: held.sha256, standard: held.standard, posts: false, ...over }], ...about };
};
const modifying = (id: string) => review(id, {}, { class: "state-modifying", reason: "Writes over a file that has a fixed name.", leavesBehind: OVERWRITES });
const seen = () => insideJson<{ arrived: string[]; files: string[]; config: string }>(APP, "http://127.0.0.1:9900/");
const isOfTemplate = (one: string) => /vpn_template_style|cockpit|\/tmp\/|static_convert|config_application/.test(one);
async function fresh(options: object = {}) {
  GROUP.start();
  GROUP.fixture(APP, "flawed-app.mjs", "8080", JSON.stringify(options));
  await expect
    .poll(() => {
      try {
        return seen().arrived.length;
      } catch {
        return -1;
      }
    }, { timeout: 60_000 })
    .toBe(0);
}

test.describe.configure({ mode: "serial" });
const NAME = "qaphela_templates_test";
const url = new URL(process.env.DATABASE_URL ?? "");
url.pathname = `/${NAME}`;
const engine = getDocker();
let pool: Pool;
let db: NodePgDatabase<typeof schema>;
const own = REVIEWS.splice(0);

test.beforeAll(async () => {
  await query(`drop database if exists ${NAME} with (force)`);
  await query(`create database ${NAME}`);
  pool = new Pool({ connectionString: url.toString() });
  db = drizzle(pool, { schema });
  await migrate(db, { migrationsFolder: "db/migrations" });
  await ensureLocalUser(db, systemClock);
});
test.beforeEach(() => void REVIEWS.splice(0, REVIEWS.length, review(COCKPIT), review(RAISECOM)));
test.afterAll(async () => {
  REVIEWS.splice(0, REVIEWS.length, ...own);
  GROUP.stop();
  await pool?.end();
  await query(`drop database if exists ${NAME} with (force)`);
});

async function register(name: string, over: Partial<typeof schema.targets.$inferInsert> = {}) {
  const now = systemClock.now();
  const [project] = await db.insert(schema.projects).values({ name, createdAt: now, updatedAt: now }).returning({ id: schema.projects.id });
  const [target] = await db
    .insert(schema.targets)
    .values({ projectId: project?.id ?? "", name, baseUrl: `${BASE}/`, scope: { origins: [{ host: APP, port: 8080 }], pathPrefixes: ["/"] }, profile: "standard", containerName: APP, disposableConfirmedAt: now, createdAt: now, updatedAt: now, ...over })
    .returning();
  if (!target) throw new Error("no target");
  return target;
}
/** The check for real, what a person is shown, and their yes to it. */
async function approve(targetId: string) {
  await runContainmentCheck({ db, clock: systemClock, docker: engine }, targetId);
  const [target] = await db.select().from(schema.targets).where(eq(schema.targets.id, targetId));
  if (!target) throw new Error("no target");
  expect(target.containment?.checks.filter((one) => !one.ok)).toEqual([]);
  return { target, approval: { plan: planDigest(await changePlanOf(db, target)), fingerprint: target.containment?.fingerprint ?? "", noRealData: true, approved: true } };
}
async function queued(name: string) {
  const { target, approval } = await approve((await register(name)).id);
  return { target, scanId: await createScan(db, systemClock, { targetId: target.id, userId: LOCAL_USER_ID, approval }) };
}
const run = (scanId: string) => runScan({ db, clock: systemClock, docker: engine, workerStartedAt: systemClock.now() }, scanId);
const step = async (scanId: string) => (await db.select().from(schema.scanSteps).where(eq(schema.scanSteps.scanId, scanId))).find((one) => one.tool === "change-templates");
const entries = (scanId: string) => db.select().from(schema.changeAttempts).where(and(eq(schema.changeAttempts.scanId, scanId), eq(schema.changeAttempts.kind, "template"))).orderBy(asc(schema.changeAttempts.createdAt));

test("both run on a flawed target: every request is in the ledger first, and a person is told what is left", async () => {
  test.setTimeout(15 * 60_000);
  await fresh();
  const { target, approval } = await approve((await register("Flawed")).id);
  const offered = await changeOffer(db, target, systemClock.now());
  expect(offered && "offer" in offered ? offered.offer.tests : offered).toMatchObject([{ name: `nuclei template ${COCKPIT}`, leaves: expect.stringContaining(`made by ${COCKPIT}. Qaphela does not remove it.`) }, { name: `nuclei template ${RAISECOM}` }]);
  const scanId = await createScan(db, systemClock, { targetId: target.id, userId: LOCAL_USER_ID, approval });
  await run(scanId);

  const done = await step(scanId);
  expect(done, done?.summary ?? "").toMatchObject({ status: "done", summary: expect.stringContaining(`2 of 2 approved templates run, 5 requests sent. 2 findings reported, 2 of them new. A match, so what it leaves is probably on the target: ${COCKPIT}, ${RAISECOM}.`) });
  const saved = await entries(scanId);
  expect(saved.map((one) => [one.template?.id, one.state, one.responseStatus])).toEqual([[COCKPIT, "response_received", 401], [COCKPIT, "response_received", 200], [RAISECOM, "response_received", 200], [RAISECOM, "response_received", 200], [RAISECOM, "response_received", 200]]);
  // The step is the last one, so the last to arrive is what it sent: all of it in the ledger, one for one, and nothing like it before.
  const { arrived, files } = seen();
  const clean = (one: string) => `${one.split(" ")[0]} ${cleanUrl(BASE + one.slice(one.indexOf(" ") + 1))}`;
  expect(arrived.slice(-saved.length).map(clean)).toEqual(saved.map((one) => `${one.method} ${one.url}`));
  expect(arrived.slice(0, -saved.length).filter(isOfTemplate)).toEqual([]);
  expect(files).toHaveLength(2);

  const left = saved.filter((one) => one.cleanup !== "none");
  expect(left.map((one) => [one.template?.id, one.cleanup, one.template?.leaves])).toEqual([COCKPIT, RAISECOM].map((id) => [id, "manual", `A text file with a random name, made by ${id}`]));
  for (const one of left) expect(one.note).toContain("The template reported a match at http");
  const found = await db.select({ rule: schema.observations.ruleId }).from(schema.observations).where(eq(schema.observations.scanId, scanId));
  for (const id of [COCKPIT, RAISECOM]) expect(found.some((one) => one.rule?.includes(id)), id).toBe(true);
  const audited = await db.select({ detail: schema.auditLog.detail }).from(schema.auditLog).where(eq(schema.auditLog.action, "scan.changes_approved"));
  expect(audited[0]?.detail).toMatchObject({ templates: [{ id: COCKPIT }, { id: RAISECOM }] });
  expect(leftovers()).toBe("");
});

test("on a repaired target nothing is made, and no match is not called proof", async () => {
  test.setTimeout(15 * 60_000);
  await fresh({ fixed: true });
  const { scanId } = await queued("Repaired");
  await run(scanId);
  expect(await step(scanId)).toMatchObject({ status: "done", summary: expect.stringContaining("2 templates reported no match. That does not prove that nothing was made.") });
  expect((await entries(scanId)).filter((one) => one.cleanup !== "none" || one.state !== "response_received")).toEqual([]);
  expect(seen().files).toEqual([]);
});

test("without a yes for the scan, or with a review taken back while it waited, nothing is sent", async () => {
  test.setTimeout(20 * 60_000);
  await fresh();
  const target = await register("No yes");
  const without = await createScan(db, systemClock, { targetId: target.id, userId: LOCAL_USER_ID });
  await run(without);
  expect(await step(without)).toMatchObject({ status: "skipped", summary: expect.stringContaining("Nobody approved") });

  const { scanId } = await queued("Taken back");
  REVIEWS.pop();
  await run(scanId);
  expect(await step(scanId)).toMatchObject({ status: "skipped", summary: expect.stringContaining("the reviewed templates were changed after the scan was approved") });
  expect([await entries(without), await entries(scanId), seen().arrived.filter(isOfTemplate)]).toEqual([[], [], []]);
});

test("an application on this computer cannot be approved for it, disposable or not", async () => {
  const target = await register("Local", { baseUrl: "http://localhost:8080/", scope: { origins: [{ host: "localhost", port: 8080 }], pathPrefixes: ["/"] }, containerName: null });
  expect(await changeOffer(db, target, systemClock.now())).toEqual({ why: "no container is named for this target, so its containment cannot be checked" });
  const approval = { plan: planDigest(await changePlanOf(db, target)), fingerprint: "a".repeat(64), noRealData: true, approved: true };
  await expect(createScan(db, systemClock, { targetId: target.id, userId: LOCAL_USER_ID, approval })).rejects.toThrow("no container is named");
});

test("a lost answer stops the next template and the next scan, until a person settles it", async () => {
  test.setTimeout(25 * 60_000);
  await fresh({ lose: "cockpit+=" });
  const { target, scanId } = await queued("Lost");
  await run(scanId);
  expect(await step(scanId)).toMatchObject({ status: "failed", summary: expect.stringContaining(`Stopped before ${RAISECOM}: An earlier change on this target is unresolved.`) });
  const [lost, ...rest] = await entries(scanId);
  expect([lost?.template?.id, lost?.state, rest.length]).toEqual([COCKPIT, "unresolved", 0]);
  // Sent once. It was not tried again.
  expect(seen().arrived.filter(isOfTemplate)).toHaveLength(1);

  const again = async () => {
    const { approval } = await approve(target.id);
    const id = await createScan(db, systemClock, { targetId: target.id, userId: LOCAL_USER_ID, approval });
    await run(id);
    return step(id);
  };
  expect(await again()).toMatchObject({ status: "skipped", summary: expect.stringContaining("unresolved") });
  expect(seen().arrived.filter(isOfTemplate)).toHaveLength(1);
  expect(await reportSettled(db, systemClock, { id: lost?.id ?? "", userId: LOCAL_USER_ID, note: "Removed the file." })).toMatchObject({ ok: true });
  expect((await again())?.status).toBe("failed");
  expect(seen().arrived.filter(isOfTemplate)).toHaveLength(2);
  // This one was lost too, and it would stop every other target at this address. So it is settled for the tests that follow.
  const open = (await db.select().from(schema.changeAttempts).where(and(eq(schema.changeAttempts.targetId, target.id), eq(schema.changeAttempts.state, "unresolved")))).filter((one) => one.id !== lost?.id);
  expect(open).toHaveLength(1);
  expect(await reportSettled(db, systemClock, { id: open[0]?.id ?? "", userId: LOCAL_USER_ID, note: "Removed the file." })).toMatchObject({ ok: true });
});

test("a way out that opens while one runs stops the next one", async () => {
  test.setTimeout(15 * 60_000);
  await fresh({ slow: 4000 });
  const { scanId } = await queued("Way out");
  let ended = false;
  const scanning = run(scanId).finally(() => void (ended = true));
  await expect.poll(() => ended || seen().arrived.some(isOfTemplate), { timeout: 10 * 60_000, intervals: [200] }).toBe(true);
  expect(ended, (await step(scanId))?.summary ?? "The scan ended before a template sent anything.").toBe(false);
  docker("network", "connect", "bridge", APP);
  await scanning;
  expect(await step(scanId)).toMatchObject({ status: "failed", summary: expect.stringContaining(`Stopped before ${RAISECOM}: Containment is not verified.`) });
  expect(seen().arrived.filter((one) => one.includes("vpn_template_style"))).toEqual([]);
  expect(leftovers()).toBe("");
});

test("a file that is not the one that was reviewed sends nothing", async () => {
  test.setTimeout(15 * 60_000);
  await fresh();
  REVIEWS.splice(0, REVIEWS.length, review(COCKPIT, { sha256: "0".repeat(64) }));
  const { scanId } = await queued("Another file");
  await run(scanId);
  expect(await step(scanId)).toMatchObject({ status: "failed", summary: expect.stringContaining("Nothing was sent") });
  expect([await entries(scanId), seen().arrived.filter(isOfTemplate)]).toEqual([[], []]);
});

test("one that changes what is there: named apart, run after a yes, every request in the ledger first, and a person is told what to put back", async () => {
  test.setTimeout(15 * 60_000);
  REVIEWS.splice(0, REVIEWS.length, review(COCKPIT), modifying(TOPSEC));
  await fresh();
  expect(seen().config).toBe(CONFIG);
  const { target, approval } = await approve((await register("Flawed config")).id);
  const offered = await changeOffer(db, target, systemClock.now());
  const tests = offered && "offer" in offered ? offered.offer.tests : [];
  expect(tests.map((one) => [one.name, one.modifies])).toEqual([[`nuclei template ${COCKPIT}`, undefined], [`nuclei template ${TOPSEC}`, `${OVERWRITES}.`]]);
  expect(tests[1]?.leaves).toContain("Qaphela does not revert this automatically.");
  const scanId = await createScan(db, systemClock, { targetId: target.id, userId: LOCAL_USER_ID, approval });
  await run(scanId);

  const done = await step(scanId);
  expect(done, done?.summary ?? "").toMatchObject({ status: "done", summary: expect.stringContaining(`what it changes or deletes is probably changed or gone: ${TOPSEC}. Qaphela does not revert it.`) });
  // It was really overwritten, and nothing put it back.
  const { arrived, config } = seen();
  expect(config).not.toBe(CONFIG);
  const saved = await entries(scanId);
  expect(saved.map((one) => [one.template?.id, one.template?.class, one.state, one.responseStatus])).toEqual([[COCKPIT, "additive", "response_received", 401], [COCKPIT, "additive", "response_received", 200], [TOPSEC, "state-modifying", "response_received", 200], [TOPSEC, "state-modifying", "response_received", 200]]);
  const clean = (one: string) => `${one.split(" ")[0]} ${cleanUrl(BASE + one.slice(one.indexOf(" ") + 1))}`;
  expect(arrived.slice(-saved.length).map(clean)).toEqual(saved.map((one) => `${one.method} ${one.url}`));
  expect(arrived.slice(0, -saved.length).filter(isOfTemplate)).toEqual([]);
  const left = saved.filter((one) => one.template?.id === TOPSEC && one.cleanup !== "none");
  expect(left).toHaveLength(1);
  expect(left[0]).toMatchObject({ cleanup: "manual", note: expect.stringContaining("what it changes or deletes is probably changed or gone") });
  expect(left[0] && whatToDo(left[0])).toContain(`${OVERWRITES}. If it was changed or is gone, put back what was there`);
  const [audited] = await db.select({ detail: schema.auditLog.detail }).from(schema.auditLog).where(and(eq(schema.auditLog.action, "scan.changes_approved"), eq(schema.auditLog.subjectId, scanId)));
  expect(audited?.detail).toMatchObject({ templates: [{ id: COCKPIT, class: "additive" }, { id: TOPSEC, class: "state-modifying" }] });
  expect(leftovers()).toBe("");
});

test("on a repaired target one that changes what is there changes nothing, and no match is not called proof", async () => {
  test.setTimeout(15 * 60_000);
  REVIEWS.splice(0, REVIEWS.length, modifying(TOPSEC));
  await fresh({ fixed: true });
  const { scanId } = await queued("Repaired config");
  await run(scanId);
  expect(await step(scanId)).toMatchObject({ status: "done", summary: expect.stringContaining("1 template reported no match. That does not prove that nothing was made, changed or deleted.") });
  expect((await entries(scanId)).map((one) => [one.template?.id, one.state, one.cleanup])).toEqual([[TOPSEC, "response_received", "none"], [TOPSEC, "response_received", "none"]]);
  expect(seen().config).toBe(CONFIG);
});

test("one that changes what is there sends nothing without a yes, or when it was approved as one that only adds", async () => {
  test.setTimeout(20 * 60_000);
  await fresh();
  REVIEWS.splice(0, REVIEWS.length, modifying(TOPSEC));
  const without = await createScan(db, systemClock, { targetId: (await register("No yes for config")).id, userId: LOCAL_USER_ID });
  await run(without);
  expect(await step(without)).toMatchObject({ status: "skipped", summary: expect.stringContaining("Nobody approved") });

  // The same file and the same words. Only the class is another one.
  REVIEWS.splice(0, REVIEWS.length, { ...modifying(TOPSEC), class: "additive" });
  const { scanId } = await queued("Another class");
  REVIEWS.splice(0, REVIEWS.length, modifying(TOPSEC));
  await run(scanId);
  expect(await step(scanId)).toMatchObject({ status: "skipped", summary: expect.stringContaining("the reviewed templates were changed after the scan was approved") });
  expect([await entries(without), await entries(scanId), seen().arrived.filter(isOfTemplate), seen().config]).toEqual([[], [], [], CONFIG]);
});

test("one that changes what is there is blocked on every target that is not a checked container, a test system as well", async () => {
  // Also with the mark that lets an additive one be fit for a test system.
  REVIEWS.splice(0, REVIEWS.length, { ...modifying(TOPSEC), uat: true });
  for (const [name, host, kind] of [["Public", "shop.example.com", "public"], ["Private", "10.1.2.3", "private"], ["This computer", "localhost", "this-computer"], ["UAT", "uat.example.com", "uat"]] as const) {
    for (const profile of ["standard", "deep"] as const) expect(templatePolicy({ class: "state-modifying", current: true, standard: true, uat: true }, kind, profile).decision, `${name}, ${profile}`).toBe("blocked");
    const scope = { origins: [{ host, port: 8080 }], pathPrefixes: ["/"] };
    expect(selectTemplates("deep", scope).templates, name).toEqual([]);
    // Marked disposable straight in the database, which the form refuses for a remote one. And with the name of a container that is contained.
    for (const containerName of [null, APP]) {
      const target = await register(`${name} ${containerName ?? "alone"}`, { baseUrl: `http://${host}:8080/`, scope, containerName });
      if (containerName) await runContainmentCheck({ db, clock: systemClock, docker: engine }, target.id);
      const [now] = await db.select().from(schema.targets).where(eq(schema.targets.id, target.id));
      if (!now) throw new Error("no target");
      if (containerName) expect(now.containment, name).toMatchObject({ ok: false });
      expect(await changeOffer(db, now, systemClock.now()), name).toEqual({ why: containerName ? "containment is not verified" : "no container is named for this target, so its containment cannot be checked" });
      const approval = { plan: planDigest(await changePlanOf(db, now)), fingerprint: now.containment?.fingerprint ?? "a".repeat(64), noRealData: true, approved: true };
      await expect(createScan(db, systemClock, { targetId: target.id, userId: LOCAL_USER_ID, approval }), name).rejects.toThrow(/^Blocked: |^The changes were not approved: /);
    }
  }
  expect(await db.select().from(schema.changeAttempts).where(inArray(schema.changeAttempts.origin, ["http://shop.example.com:8080", "http://10.1.2.3:8080", "http://localhost:8080", "http://uat.example.com:8080"]))).toEqual([]);
});

test("a lost answer of one that changes what is there stops the step, and a person has to settle it", async () => {
  test.setTimeout(15 * 60_000);
  REVIEWS.splice(0, REVIEWS.length, modifying(TOPSEC), modifying(WEAVER));
  await fresh({ lose: "static_convert" });
  const { scanId } = await queued("Lost config");
  await run(scanId);
  expect(await step(scanId)).toMatchObject({ status: "failed", summary: expect.stringContaining(`Stopped before ${WEAVER}: An earlier change on this target is unresolved.`) });
  const saved = await entries(scanId);
  expect(saved.map((one) => [one.template?.id, one.state])).toEqual([[TOPSEC, "unresolved"]]);
  expect(seen().arrived.filter(isOfTemplate)).toHaveLength(1);
  // It was lost after it had worked.
  expect(seen().config).not.toBe(CONFIG);
  expect(saved[0] && whatToDo(saved[0])).toContain("put back what was there");
  expect(await reportSettled(db, systemClock, { id: saved[0]?.id ?? "", userId: LOCAL_USER_ID, note: "Put the file back." })).toMatchObject({ ok: true });
});

test("a way out that opens stops one that changes what is there before it sends anything", async () => {
  test.setTimeout(15 * 60_000);
  REVIEWS.splice(0, REVIEWS.length, review(COCKPIT), modifying(TOPSEC));
  await fresh({ slow: 4000 });
  const { scanId } = await queued("Way out, config");
  let ended = false;
  const scanning = run(scanId).finally(() => void (ended = true));
  await expect.poll(() => ended || seen().arrived.some(isOfTemplate), { timeout: 10 * 60_000, intervals: [200] }).toBe(true);
  expect(ended, (await step(scanId))?.summary ?? "The scan ended before a template sent anything.").toBe(false);
  docker("network", "connect", "bridge", APP);
  await scanning;
  expect(await step(scanId)).toMatchObject({ status: "failed", summary: expect.stringContaining(`Stopped before ${TOPSEC}: Containment is not verified.`) });
  expect((await entries(scanId)).filter((one) => one.template?.id === TOPSEC)).toEqual([]);
  expect([seen().arrived.filter((one) => /static_convert|config_application/.test(one)), seen().config]).toEqual([[], CONFIG]);
  expect(leftovers()).toBe("");
});

test("the command of the step loads the one template it is for, and no other", () => {
  test.setTimeout(15 * 60_000);
  for (const one of NUCLEI_QUARANTINED) {
    // All twenty are in the list on purpose: the exclusions alone must leave one.
    const args = nucleiChangeCommand({ url: "http://target:80/", proxyUrl: "", list: "/tmp/list.txt", template: one }).filter((arg) => arg !== "-silent" && arg !== "-jsonl");
    args.splice(args.indexOf("-proxy"), 2);
    args.splice(args.indexOf("-u"), 2);
    const script = `printf '%s\\n' ${NUCLEI_QUARANTINED.map((held) => held.path).join(" ")} > /tmp/list.txt; exec nuclei "$@" -tl`;
    const result = spawnSync("docker", ["run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp", "--user", "65534:65534", "-e", "HOME=/tmp", "--entrypoint", "sh", IMAGES.nuclei.ref, "-c", script, "nuclei", ...args], { encoding: "utf8", timeout: 3 * 60_000 });
    const loaded = result.stdout.split(/\r?\n/).filter((line) => line.endsWith(".yaml"));
    expect(loaded.map((line) => line.trim().replace(/^.*\//, "")), one.id).toEqual([`${one.id}.yaml`]);
  }
});

test("a file name is not rolled twice, so what a template wrote is also what it looks for", async () => {
  test.setTimeout(10 * 60_000);
  const inImage = (script: string, network: string, ...args: string[]) =>
    spawnSync("docker", ["run", "--rm", "--network", network, "--read-only", "--tmpfs", "/tmp", "--user", "65534:65534", "-e", "HOME=/tmp", "--entrypoint", "sh", IMAGES.nuclei.ref, "-c", script, "nuclei", ...args], { encoding: "utf8", timeout: 3 * 60_000 }).stdout;
  const command = (template: { id: string; path: string }) => {
    const args = nucleiChangeCommand({ url: `${BASE}/`, proxyUrl: "", list: "/tmp/list.txt", template });
    args.splice(args.indexOf("-proxy"), 2);
    return args;
  };
  // Every held template in which nuclei could do it has its name from us: one with `{{randstr}}` and a function that rolls.
  for (const one of NUCLEI_QUARANTINED) {
    const text = inImage('cat "$1"', "none", one.path);
    expect(text, one.id).toContain(`id: ${one.id}`);
    const variables = /^variables:\r?\n((?:[ \t].*\r?\n|\r?\n)*)/m.exec(text)?.[1] ?? "";
    const rolls = variables.includes("{{randstr") ? [...variables.matchAll(/^\s+(\w+):.*\brand_\w+\(/gm)].map((match) => match[1]) : [];
    const args = command(one);
    expect(args.flatMap((arg, at) => (arg === "-var" ? [args[at + 1]?.split("=")[0]] : [])), one.id).toEqual(rolls);
  }
  // With a text that makes nuclei do it every time. Without the name from us it misses the file that it wrote.
  await fresh();
  const raisecom = NUCLEI_QUARANTINED.find((one) => one.id === RAISECOM);
  if (!raisecom) throw new Error(RAISECOM);
  const script = `sed 's/{{randstr}}/3NbbDNiiiNIBVIv/' ${raisecom.path} > /tmp/t.yaml; echo /tmp/t.yaml > /tmp/list.txt; exec nuclei "$@"`;
  const args = command(raisecom);
  const without = args.filter((_, at) => at !== args.indexOf("-var") && at !== args.indexOf("-var") + 1);
  expect(inImage(script, GROUP.name, ...without)).not.toContain(`"template-id":"${RAISECOM}"`);
  expect(seen().files).toHaveLength(1);
  expect(inImage(script, GROUP.name, ...args)).toContain(`"template-id":"${RAISECOM}"`);
});

test("the review tool shows a template in quarantine, and never takes it for read-only", () => {
  const tool = (...args: string[]) => spawnSync(process.execPath, ["--import", "tsx", "scripts/nuclei-review.ts", ...args], { encoding: "utf8" });
  test.setTimeout(4 * 60_000);
  expect(tool("show", COCKPIT).stdout).toContain("What it does: Runs a command");
  const refused = tool("decide", COCKPIT, "read-only", "--by", "A test", "--reason", "It only opens a page, it seems.");
  expect([refused.status, refused.stderr]).toEqual([1, expect.stringContaining("It is in quarantine, because it writes")]);
  expect(tool("decide", COCKPIT, "additive", "--by", "A test", "--reason", "Writes a harmless text file.").stderr).toContain("Say what it leaves on the target");
  expect(tool("decide", TOPSEC, "state-modifying", "--by", "A test", "--reason", "Writes over a file that is there.").stderr).toContain("Say what it changes or deletes on the target");
  expect(readFileSync("lib/runners/nuclei-reviewed.json", "utf8")).toBe(reviewedBefore);
});
