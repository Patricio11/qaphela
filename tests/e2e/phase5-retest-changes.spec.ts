import { randomUUID } from "node:crypto";
import { expect, test } from "@playwright/test";
import { eq } from "drizzle-orm";
import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import * as schema from "@/db/schema";
import { LOCAL_USER_ID } from "@/db/seed";
import { systemClock } from "@/lib/clock";
import { planDigest } from "@/lib/containment/approval";
import { changePlanOf } from "@/lib/containment/check";
import { getDocker } from "@/lib/docker/client";
import { saveIdentity } from "@/lib/identities/store";
import { createRetest } from "@/lib/scan/retest";
import { runScan } from "@/lib/scan/run-scan";
import { WRITE_USERS } from "../fixtures/write-app.mjs";
import { KNOWN_RECIPES } from "../fixtures/write-recipes";
import { ContainedGroup, insideJson } from "./contained";
import { checkContainment, createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5: a finding of a step that changes the target is tested again without a whole scan, under every
 * rule of a scan that changes it. A real container on a network that leads nowhere, the worker, and the
 * interface. Then `runScan` itself, for a yes that ended while the retest waited.
 */

const SHOTS = "screenshots/phase-5";
const PROJECT = "E2E Phase 5 retest changes";
const NAME = "Shop";
const APP = "qaphela-e2e-retest-shop";
const GROUP = new ContainedGroup("qaphela-e2e-retest-net");
const BASE = `http://${APP}:8080`;
const RECIPES = KNOWN_RECIPES.slice(0, 2);

type Database = NodePgDatabase<typeof schema>;
const seen = () => insideJson<{ planted: { changes: string[]; strangerChanges: number }; records: { made: boolean }[] }>(APP, "http://127.0.0.1:9900/");
const targetOf = async () => (await query<{ id: string; project: string }>("select t.id, t.project_id as project from targets t join projects p on p.id = t.project_id where p.name = $1", [PROJECT]))[0] ?? { id: "", project: "" };
const stepsOf = async (scanId: string) => query<{ tool: string; status: string; summary: string | null }>("select tool, status, summary from scan_steps where scan_id = $1 order by position", [scanId]);
const retests = async () => query<{ id: string; status: string }>("select s.id, s.status from scans s join projects p on p.id = s.project_id where p.name = $1 and s.kind = 'retest' order by s.queued_at", [PROJECT]);
const audited = async (action: string) => (await query<{ detail: Record<string, unknown> }>("select a.detail from audit_log a join projects p on p.id = a.project_id where p.name = $1 and a.action = $2 order by a.at", [PROJECT, action])).map((row) => row.detail);
/** A finding that the write tests reported in a scan. */
const writeFinding = async (scanId: string) => (await query<{ id: string }>("select o.finding_id as id from observations o join scan_steps s on s.id = o.step_id where o.scan_id = $1 and s.tool = 'writes' order by o.rule_id limit 1", [scanId]))[0]?.id ?? "";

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
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(async () => {
  GROUP.stop();
  await removeProject(PROJECT);
});

let pool: Pool;
let db: Database;
let findingId = "";
test.beforeAll(() => {
  pool = new Pool({ connectionString: process.env.DATABASE_URL });
  db = drizzle(pool, { schema });
});
test.afterAll(() => pool?.end());

test("a finding of the write tests is tested again only after a yes for that one retest", async ({ page }) => {
  test.setTimeout(20 * 60_000);
  await removeProject(PROJECT);
  // The copy with its checks missing: the write tests have something to report.
  GROUP.start(true);
  GROUP.fixture(APP, "contained-write-app.mjs", "8080", "{}");
  await expect
    .poll(() => {
      try {
        return seen().planted.strangerChanges;
      } catch {
        return -1;
      }
    }, { timeout: 60_000 })
    .toBe(0);
  await createProject(page, PROJECT);
  await registerTarget(page, { name: NAME, baseUrl: BASE, profile: "Recon" });
  await page.getByRole("button", { name: `Edit target ${NAME}` }).click();
  const form = page.getByRole("dialog");
  await form.getByLabel("Docker container (optional)").fill(APP);
  await form.getByRole("checkbox", { name: /holds only test data/ }).check();
  await form.getByRole("button", { name: "Save target" }).click();
  await expect(form).toBeHidden();
  const { id, project } = await targetOf();
  await prepare(db, project, id);
  await checkContainment(page, id, "Verified");

  const scanId = await startScan(page, NAME, true);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 6 * 60_000 });
  findingId = await writeFinding(scanId);
  expect(findingId).not.toBe("");
  const afterScan = seen().planted.changes.length;
  expect(afterScan).toBeGreaterThan(0);

  // The page says what the retest does, and that it asks first.
  await page.goto(`/findings/${findingId}`);
  const panel = page.getByRole("region", { name: "Retest", exact: true });
  await expect(panel).toContainText("and runs the step writes.");
  await expect(panel).toContainText("It changes the target, so it asks for your approval first, as a scan does.");
  const dialog = page.getByRole("dialog", { name: "This retest changes the target" });
  const boxes = dialog.getByRole("checkbox");
  await panel.getByRole("button", { name: "Test this finding again" }).click();
  await expect(dialog).toContainText(BASE);
  await expect(dialog.getByRole("list", { name: "Tests that change something" }).getByRole("listitem")).toHaveCount(RECIPES.length);
  await expect(boxes).toHaveCount(2);
  for (const box of await boxes.all()) await expect(box).not.toBeChecked();
  // The keyboard starts on the way that changes nothing, and there is no retest without the changes.
  await expect(dialog.getByRole("button", { name: "Do not test again" })).toBeFocused();
  await expect(dialog.getByRole("button", { name: "Scan without them" })).toHaveCount(0);
  await page.screenshot({ path: `${SHOTS}/retest-changes-dialog.png` });
  await boxes.first().check();
  await dialog.getByRole("button", { name: "Run these tests" }).click();
  await expect(dialog.getByText("Tick this, or do not start the retest.")).toHaveCount(1);
  await dialog.getByRole("button", { name: "Do not test again" }).click();
  await expect(dialog).toBeHidden();
  await expect(page).toHaveURL(new RegExp(`/findings/${findingId}$`));
  expect(await retests()).toEqual([]);

  // The server asks for itself: no yes, a yes with a box open, and a yes to something else all queue nothing.
  const [target] = await db.select().from(schema.targets).where(eq(schema.targets.id, id));
  if (!target) throw new Error("no target");
  const yes = { plan: planDigest(await changePlanOf(db, target)), fingerprint: target.containment?.fingerprint ?? "", noRealData: true, approved: true };
  await expect(createRetest(db, systemClock, { findingId, userId: LOCAL_USER_ID })).rejects.toThrow(/needs your approval for this one retest/);
  await expect(createRetest(db, systemClock, { findingId, userId: LOCAL_USER_ID, approval: { ...yes, noRealData: false } })).rejects.toThrow(/both boxes have to be ticked/);
  await expect(createRetest(db, systemClock, { findingId, userId: LOCAL_USER_ID, approval: { ...yes, plan: "0".repeat(64) } })).rejects.toThrow(/changed after this was shown/);
  expect(await retests()).toEqual([]);
  expect(seen().planted.changes.length).toBe(afterScan);

  // With the yes: the crawl, the sign-ins and the write tests, and no other step.
  await panel.getByRole("button", { name: "Test this finding again" }).click();
  for (const box of await boxes.all()) await expect(box).not.toBeChecked();
  for (const box of await boxes.all()) await box.check();
  await dialog.getByRole("button", { name: "Run these tests" }).click();
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
  const retestId = page.url().split("/").pop() ?? "";
  await expect(scanStatus(page)).toContainText("Done", { timeout: 6 * 60_000 });
  const steps = await stepsOf(retestId);
  expect([...new Set(steps.map((step) => step.tool))]).toEqual(["egress-proxy", "httpx", "katana", "sign-in", "writes"]);
  expect(steps.find((step) => step.tool === "writes")).toMatchObject({ status: "done" });
  await expect(page.getByText(/Approved for this retest by/)).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/retest-changes-run.png`, fullPage: true });
  const { planted, records } = seen();
  expect(planted.changes.length).toBeGreaterThan(afterScan);
  // What it made is removed, as in a scan.
  expect(records.filter((one) => one.made)).toEqual([]);
  expect(await query("select id from observations where scan_id = $1 and finding_id = $2", [retestId, findingId])).not.toEqual([]);
  const approvals = await audited("scan.changes_approved");
  expect(approvals).toHaveLength(2);
  expect(approvals[1]).toMatchObject({ retestOf: findingId, container: APP, noRealData: true, recipes: RECIPES.map((one) => one.name), recoveryCheck: false, templates: [] });
  expect((await audited("retest.started")).at(-1)).toMatchObject({ steps: ["writes"], changesTheTarget: ["writes"] });

  await page.goto(`/findings/${findingId}`);
  await expect(panel).toContainText("Seen again: the finding is still there.");
  await page.screenshot({ path: `${SHOTS}/retest-changes-finding.png`, fullPage: true });
  // The yes was for that retest. The next one asks again.
  await panel.getByRole("button", { name: "Test this finding again" }).click();
  for (const box of await boxes.all()) await expect(box).not.toBeChecked();
  await page.keyboard.press("Escape");
  expect(leftovers()).toBe("");
});

test("a yes that ended while the retest waited closes the write tests, and an old check is not asked about at all", async ({ page }) => {
  test.setTimeout(8 * 60_000);
  const { id } = await targetOf();
  const [target] = await db.select().from(schema.targets).where(eq(schema.targets.id, id));
  if (!target) throw new Error("no target");
  const before = seen().planted.changes.length;
  // Queued by a person's yes, and then it waits for longer than the yes holds. No worker is told: this test runs it.
  const retestId = await createRetest(db, systemClock, { findingId, userId: LOCAL_USER_ID, approval: { plan: planDigest(await changePlanOf(db, target)), fingerprint: target.containment?.fingerprint ?? "", noRealData: true, approved: true } });
  await runScan({ db, clock: { now: () => new Date(systemClock.now().getTime() + 31 * 60_000) }, docker: getDocker(), workerStartedAt: systemClock.now() }, retestId);
  const steps = await stepsOf(retestId);
  expect(steps.find((step) => step.tool === "writes")).toMatchObject({ status: "skipped", summary: expect.stringContaining("longer than 30 minutes") });
  expect(seen().planted.changes.length).toBe(before);
  // It says nothing about the finding: it was not looked for.
  await page.goto(`/findings/${findingId}`);
  const panel = page.getByRole("region", { name: "Retest", exact: true });
  await expect(panel).toContainText("It says nothing about the finding.");

  // A check of the containment that is too old: nothing is offered, and the server refuses too.
  await query(`update targets set containment = jsonb_set(containment, '{at}', '"2020-01-01T00:00:00.000Z"') where id = $1`, [id]);
  await page.reload();
  await expect(panel).toContainText("It cannot be started now: the check of the containment is older than 30 minutes.");
  await expect(panel.getByRole("button", { name: "Test this finding again" })).toHaveCount(0);
  await expect(createRetest(db, systemClock, { findingId, userId: LOCAL_USER_ID, approval: { plan: planDigest(await changePlanOf(db, target)), fingerprint: target.containment?.fingerprint ?? "", noRealData: true, approved: true } })).rejects.toThrow(/older than 30 minutes/);

  // Not disposable any more: the step is no step of a scan of the target, so there is nothing to run again.
  await query("update targets set disposable_confirmed_at = null where id = $1", [id]);
  await page.reload();
  await expect(panel).toContainText("a scan of the target no longer runs it: the target is not marked as disposable any more");
  await expect(panel.getByRole("button", { name: "Test this finding again" })).toHaveCount(0);
  expect(seen().planted.changes.length).toBe(before);
  expect(leftovers()).toBe("");
});
