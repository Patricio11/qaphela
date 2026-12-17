import { randomUUID } from "node:crypto";
import { expect, type Page, test } from "@playwright/test";
import { eq } from "drizzle-orm";
import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { Pool } from "pg";
import * as schema from "@/db/schema";
import { ensureLocalUser, LOCAL_USER_ID } from "@/db/seed";
import { type Clock, systemClock } from "@/lib/clock";
import { planDigest } from "@/lib/containment/approval";
import { changePlanOf, runContainmentCheck } from "@/lib/containment/check";
import { routeTo } from "@/lib/containment/verify";
import { getDocker } from "@/lib/docker/client";
import { cleanupScan, createScanNetwork } from "@/lib/docker/run";
import { saveIdentity } from "@/lib/identities/store";
import { startEgressProxy } from "@/lib/scan/egress";
import { createScan, runScan } from "@/lib/scan/run-scan";
import { WRITE_USERS } from "../fixtures/write-app.mjs";
import { KNOWN_RECIPES } from "../fixtures/write-recipes";
import { ContainedGroup, docker, insideJson } from "./contained";
import { checkContainment, createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 3F, step 4: verified containment and the yes for one scan, with real containers and real networks.
 * First through the interface with the worker, then with `runScan` itself, for what changes at the wrong moment.
 */

const SHOTS = "screenshots/phase-3";
const APP = "qaphela-e2e-shop";
const GROUP = new ContainedGroup("qaphela-e2e-shop-net");
const BASE = `http://${APP}:8080`;
const RECIPES = KNOWN_RECIPES.slice(0, 2);

const seen = () => insideJson<{ planted: { changes: string[]; strangerChanges: number }; records: { made: boolean }[] }>(APP, "http://127.0.0.1:9900/");
const ready = () =>
  expect
    .poll(() => {
      try {
        return seen().planted.strangerChanges;
      } catch {
        return -1;
      }
    }, { timeout: 60_000 })
    .toBe(0);
/** The app, made again from nothing. */
async function fresh(isolated = true, options: object = {}) {
  GROUP.start(isolated);
  GROUP.fixture(APP, "contained-write-app.mjs", "8080", JSON.stringify({ fixed: true, ...options }));
  await ready();
}

type Database = NodePgDatabase<typeof schema>;
async function prepare(db: Database, projectId: string, targetId: string) {
  const now = systemClock.now();
  for (const [label, user] of Object.entries(WRITE_USERS)) {
    const saved = await saveIdentity(db, systemClock, {
      targetId,
      userId: LOCAL_USER_ID,
      input: { label, role: user.role, kind: "json", username: label, loginPath: "/api/login", usernameField: "email", passwordField: "password", tokenField: "", otp: false, otpSecret: "", otpField: "", otpPath: "", headerName: "", secret: user.password, checkPath: "/me", checkText: "", avoidPaths: "", logoutPath: "", logoutMethod: "", markers: user.note, enabled: true, testAccount: true },
    });
    expect(saved.ok, JSON.stringify(saved)).toBe(true);
  }
  for (const [index, recipe] of RECIPES.entries()) {
    const id = randomUUID();
    await db.insert(schema.writeRecipes).values({ id, projectId, targetId, source: "traffic", recipe: { ...recipe, id }, confirmedAt: now, confirmedBy: LOCAL_USER_ID, createdAt: new Date(now.getTime() + index), updatedAt: now });
  }
}

test.describe.configure({ mode: "serial" });
test.afterAll(() => GROUP.stop());

test.describe("in the interface", () => {
  const PROJECT = "E2E Phase 3F containment";
  const NAME = "Shop";
  const targetOf = async () => (await query<{ id: string; project: string }>("select t.id, t.project_id as project from targets t join projects p on p.id = t.project_id where p.name = $1", [PROJECT]))[0] ?? { id: "", project: "" };
  const stepOf = async (scanId: string) => (await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'writes'", [scanId]))[0];
  const audited = async (action: string) => (await query<{ detail: Record<string, unknown> }>("select a.detail from audit_log a join projects p on p.id = a.project_id where p.name = $1 and a.action = $2 order by a.at", [PROJECT, action])).map((row) => row.detail);
  const fits = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
  test.beforeEach(async ({ context }) => useProject(context, PROJECT));
  test.afterAll(() => removeProject(PROJECT));

  test("disposable and a container's name are not containment: the next scan only reads", async ({ page }) => {
    test.setTimeout(5 * 60_000);
    await removeProject(PROJECT);
    await fresh(false);
    await createProject(page, PROJECT);
    await registerTarget(page, { name: NAME, baseUrl: BASE, profile: "Recon" });
    await page.getByRole("button", { name: `Edit target ${NAME}` }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Docker container (optional)").fill(APP);
    await dialog.getByRole("checkbox", { name: /holds only test data/ }).check();
    await page.screenshot({ path: `${SHOTS}/p3f4-form.png` });
    await dialog.getByRole("button", { name: "Save target" }).click();
    await expect(dialog).toBeHidden();
    const { id, project } = await targetOf();
    const pool = new Pool({ connectionString: process.env.DATABASE_URL });
    await prepare(drizzle(pool, { schema }), project, id);
    await pool.end();
    await page.goto(`/targets/${id}`);
    await expect(page.getByText("It only reads: containment is not checked.")).toBeVisible();

    // Internal, and it still reaches this computer through the gateway.
    await checkContainment(page, id, "Not verified");
    await expect(page.getByText("It only reads: containment is not verified.")).toBeVisible();
    await expect(page.getByRole("list", { name: "What was checked" }).getByRole("listitem").first()).toContainText("No.");
    await page.screenshot({ path: `${SHOTS}/p3f4-not-verified.png`, fullPage: true });
    await page.getByRole("button", { name: `Scan ${NAME}`, exact: true }).click();
    // Nothing to approve, so nothing is asked.
    await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
    await expect(scanStatus(page)).toContainText("Done", { timeout: 4 * 60_000 });
    expect(await stepOf(page.url().split("/").pop() ?? "")).toMatchObject({ status: "skipped", summary: expect.stringContaining("Nobody approved") });
    expect(seen().planted.changes).toEqual([]);
  });

  test("the yes is asked for each scan, with no box ticked, and without it the scan only reads", async ({ page }) => {
    test.setTimeout(12 * 60_000);
    await fresh();
    const { id } = await targetOf();
    await checkContainment(page, id, "Verified");
    await page.screenshot({ path: `${SHOTS}/p3f4-verified.png`, fullPage: true });
    await page.setViewportSize({ width: 360, height: 800 });
    expect(await fits(page)).toBe(true);
    await page.screenshot({ path: `${SHOTS}/p3f4-verified-360.png`, fullPage: true });
    await page.setViewportSize({ width: 1280, height: 900 });

    const open = page.getByRole("button", { name: `Scan ${NAME}`, exact: true });
    const dialog = page.getByRole("dialog", { name: "This scan can change the target" });
    const boxes = dialog.getByRole("checkbox");
    await open.click();
    await expect(dialog).toContainText(BASE);
    await expect(dialog.getByRole("list", { name: "Tests that change something" }).getByRole("listitem")).toHaveCount(RECIPES.length);
    await expect(boxes).toHaveCount(2);
    for (const box of await boxes.all()) await expect(box).not.toBeChecked();
    await expect(dialog.getByRole("button", { name: "Scan without them" })).toBeFocused();
    await page.screenshot({ path: `${SHOTS}/p3f4-dialog.png` });
    await boxes.first().check();
    await dialog.getByRole("button", { name: "Run these tests" }).click();
    await expect(dialog.getByText("Tick this, or scan without the changes.")).toHaveCount(1);
    await page.setViewportSize({ width: 360, height: 800 });
    await page.screenshot({ path: `${SHOTS}/p3f4-dialog-360.png` });
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await open.click();
    for (const box of await boxes.all()) await expect(box).not.toBeChecked();

    await dialog.getByRole("button", { name: "Scan without them" }).click();
    await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
    await expect(scanStatus(page)).toContainText("Done", { timeout: 4 * 60_000 });
    await expect(page.getByText("Not approved, so this scan ran no test that changes something.")).toBeVisible();
    expect(await stepOf(page.url().split("/").pop() ?? "")).toMatchObject({ status: "skipped" });
    expect(seen().planted.changes).toEqual([]);
    expect(await audited("scan.changes_approved")).toEqual([]);

    const scanId = await startScan(page, NAME, true);
    await expect(scanStatus(page)).toContainText("Done", { timeout: 6 * 60_000 });
    expect(await stepOf(scanId)).toMatchObject({ status: "done" });
    const { planted, records } = seen();
    expect(planted.changes.length).toBeGreaterThan(0);
    expect(planted.strangerChanges).toBe(0);
    expect(records.filter((one) => one.made)).toEqual([]);
    await expect(page.getByText(/Approved for this scan by/)).toBeVisible();
    expect(await query("select id from observations where scan_id = $1 and rule_id = 'httpx:plain-http'", [scanId])).toEqual([]);
    await page.screenshot({ path: `${SHOTS}/p3f4-scan.png`, fullPage: true });
    expect(await audited("scan.changes_approved")).toMatchObject([{ container: APP, baseUrl: `${BASE}/`, noRealData: true, recipes: RECIPES.map((one) => one.name) }]);
    expect((await audited("target.containment_checked")).map((one) => one.verified)).toEqual([false, true]);

    // The yes was for that scan. The next one asks again.
    await page.goto(`/targets/${id}`);
    await open.click();
    for (const box of await boxes.all()) await expect(box).not.toBeChecked();
    // What was read here is not what is there any more: the answer does not count.
    await query("update targets set scope = jsonb_set(scope, '{pathPrefixes}', '[\"/\", \"/admin\"]') where id = $1", [id]);
    for (const box of await boxes.all()) await box.check();
    await dialog.getByRole("button", { name: "Run these tests" }).click();
    await expect(page.getByText(/changed after this was shown/).first()).toBeVisible();
    expect(await audited("scan.changes_approved")).toHaveLength(1);
    expect(leftovers()).toBe("");
  });

  test("another container for the target takes the check and the confirmations away", async ({ page }) => {
    const { id } = await targetOf();
    await page.goto("/targets");
    await page.getByRole("button", { name: `Edit target ${NAME}` }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Docker container (optional)").fill(`${APP}-2`);
    const box = dialog.getByRole("checkbox", { name: /holds only test data/ });
    await box.uncheck();
    await box.check();
    await dialog.getByRole("button", { name: "Save target" }).click();
    await expect(dialog).toBeHidden();
    const [stored] = await query<{ containment: unknown; confirmed: number }>("select t.containment, (select count(*)::int from write_recipes r where r.target_id = t.id and r.confirmed_at is not null) as confirmed from targets t where t.id = $1", [id]);
    expect(stored).toEqual({ containment: null, confirmed: 0 });
  });
});

/** In a database of its own, like worker.spec.ts, and without a worker: here the moment matters. */
test.describe("when something changes at the wrong moment", () => {
  const NAME = "qaphela_containment_test";
  const url = new URL(process.env.DATABASE_URL ?? "");
  url.pathname = `/${NAME}`;
  const engine = getDocker();
  let pool: Pool;
  let db: Database;

  test.beforeAll(async () => {
    await query(`drop database if exists ${NAME} with (force)`);
    await query(`create database ${NAME}`);
    pool = new Pool({ connectionString: url.toString() });
    db = drizzle(pool, { schema });
    await migrate(db, { migrationsFolder: "db/migrations" });
    await ensureLocalUser(db, systemClock);
  });
  test.afterAll(async () => {
    await pool?.end();
    await query(`drop database if exists ${NAME} with (force)`);
  });

  /** A target that is checked for real, and a scan that a person approved. */
  async function approvedScan(name: string) {
    const now = systemClock.now();
    const [project] = await db.insert(schema.projects).values({ name, createdAt: now, updatedAt: now }).returning({ id: schema.projects.id });
    const projectId = project?.id ?? "";
    const [made] = await db
      .insert(schema.targets)
      .values({ projectId, name, baseUrl: `${BASE}/`, scope: { origins: [{ host: APP, port: 8080 }], pathPrefixes: ["/"] }, profile: "recon", containerName: APP, disposableConfirmedAt: now, createdAt: now, updatedAt: now })
      .returning({ id: schema.targets.id });
    const targetId = made?.id ?? "";
    await prepare(db, projectId, targetId);
    await runContainmentCheck({ db, clock: systemClock, docker: engine }, targetId);
    const [target] = await db.select().from(schema.targets).where(eq(schema.targets.id, targetId));
    expect(target?.containment?.checks.filter((one) => !one.ok)).toEqual([]);
    if (!target) throw new Error("no target");
    const scanId = await createScan(db, systemClock, { targetId, userId: LOCAL_USER_ID, approval: { plan: planDigest(await changePlanOf(db, target)), fingerprint: target.containment?.fingerprint ?? "", noRealData: true, approved: true } });
    return { target, scanId };
  }
  const run = (scanId: string, clock: Clock = systemClock) => runScan({ db, clock, docker: engine, workerStartedAt: systemClock.now() }, scanId);
  const writes = async (scanId: string) => (await db.select().from(schema.scanSteps).where(eq(schema.scanSteps.scanId, scanId))).find((step) => step.tool === "writes");
  const statusOf = async (scanId: string) => (await db.select({ status: schema.scans.status, error: schema.scans.error }).from(schema.scans).where(eq(schema.scans.id, scanId)))[0];

  test("a container that was started again after the yes is another one", async () => {
    test.setTimeout(6 * 60_000);
    await fresh();
    const { scanId } = await approvedScan("Started again");
    docker("restart", "-t", "1", APP);
    await ready();
    await run(scanId);
    expect(await writes(scanId)).toMatchObject({ status: "skipped", summary: expect.stringContaining("changed after this was approved") });
    // Already before the proxy started, which so was never allowed to change anything. The step asks once more by itself.
    const lines = (await db.select({ line: schema.scanStepLogs.line }).from(schema.scanStepLogs).where(eq(schema.scanStepLogs.scanId, scanId))).map((row) => row.line);
    expect(lines.filter((line) => line.startsWith("Write tests: not allowed. The containers, networks or volumes"))).toHaveLength(1);
    expect(await statusOf(scanId)).toMatchObject({ status: "done" });
    expect(seen().planted.changes).toEqual([]);
  });

  test("a yes that waited for more than 30 minutes has ended", async () => {
    test.setTimeout(6 * 60_000);
    const { scanId } = await approvedScan("Waited");
    await run(scanId, { now: () => new Date(systemClock.now().getTime() + 31 * 60_000) });
    expect(await writes(scanId)).toMatchObject({ status: "skipped", summary: expect.stringContaining("longer than 30 minutes") });
    expect(seen().planted.changes).toEqual([]);
  });

  test("a way out that opens during the tests stops them before the next recipe, and what was made is removed", async () => {
    test.setTimeout(8 * 60_000);
    await fresh(true, { delay: 400 });
    const { scanId } = await approvedScan("Way out");
    const scanning = run(scanId);
    await expect.poll(() => seen().planted.changes.length, { timeout: 4 * 60_000, intervals: [100] }).toBeGreaterThan(0);
    docker("network", "connect", "bridge", APP);
    await scanning;
    const step = await writes(scanId);
    expect(step?.status).toBe("failed");
    expect(step?.summary).toContain("Stopped before the next recipe: Containment is not verified.");
    const { planted, records } = seen();
    expect(planted.changes.includes(`create ${RECIPES[0]?.name}`)).toBe(true);
    expect(planted.changes.filter((one) => one.endsWith(` ${RECIPES[1]?.name}`))).toEqual([]);
    expect(records.filter((one) => one.made)).toEqual([]);
    expect(leftovers()).toBe("");
  });

  test("the target cannot use the proxy that stands on its network, and the proxy has no way out", async () => {
    test.setTimeout(3 * 60_000);
    await fresh();
    const runId = randomUUID();
    const target = { baseUrl: `${BASE}/`, containerName: APP };
    try {
      const network = await createScanNetwork(runId, engine);
      const proxy = await startEgressProxy({ scanId: runId, network, scope: { origins: [{ host: APP, port: 8080 }], pathPrefixes: ["/"] }, route: await routeTo(engine, target) }, engine);
      const at = JSON.parse(docker("inspect", "-f", "{{json .NetworkSettings.Networks}}", proxy.service.id)) as Record<string, { IPAddress: string }>;
      expect(Object.keys(at).sort()).toEqual([network, GROUP.name].sort());
      const ports = docker("exec", proxy.service.id, "node", "-e", `const t=require("fs").readFileSync("/proc/net/tcp","utf8")+require("fs").readFileSync("/proc/net/tcp6","utf8");console.log([...new Set(t.split("\\n").filter(l=>l.trim().split(/\\s+/)[3]==="0A").map(l=>parseInt(l.trim().split(/\\s+/)[1].split(":").pop(),16)))].join(" "))`).split(" ").map(Number);
      expect(ports.length).toBeGreaterThan(0);
      const ask = (container: string, ip: string, port: number) => docker("exec", container, "node", "-e", `require("http").get({host:"${ip}",port:${port},path:"${BASE}/",headers:{host:"${APP}:8080"},timeout:5000},r=>{console.log(r.statusCode);process.exit()}).on("error",e=>{console.log(e.code);process.exit()}).on("timeout",()=>{console.log("timeout");process.exit()})`);
      for (const port of ports) expect(ask(APP, at[GROUP.name]?.IPAddress ?? "", port), String(port)).not.toMatch(/^\d+$/);
      // The same question from the side of the scanners is answered, so the silence above is the refusal.
      expect(ports.map((port) => ask(proxy.service.id, at[network]?.IPAddress ?? "", port))).toContain("200");
      expect(docker("exec", proxy.service.id, "node", "-e", `require("net").connect({host:"1.1.1.1",port:443,timeout:4000}).on("connect",()=>{console.log("out");process.exit()}).on("error",e=>{console.log(e.code);process.exit()}).on("timeout",()=>{console.log("timeout");process.exit()})`)).not.toBe("out");
    } finally {
      await cleanupScan(runId, engine);
    }
    expect(leftovers()).toBe("");
  });

  test("the name of a container that is gone is looked up nowhere else", async () => {
    test.setTimeout(3 * 60_000);
    const { scanId } = await approvedScan("Gone");
    GROUP.stop();
    await run(scanId);
    expect(await statusOf(scanId)).toMatchObject({ status: "failed", error: expect.stringContaining("is not running") });
    expect(leftovers()).toBe("");
  });
});
