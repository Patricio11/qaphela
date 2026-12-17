import { execFileSync } from "node:child_process";
import type http from "node:http";
import { expect, type Page, test } from "@playwright/test";
import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import * as schema from "@/db/schema";
import { LOCAL_USER_ID } from "@/db/seed";
import { systemClock } from "@/lib/clock";
import { saveIdentity } from "@/lib/identities/store";
import type { WriteRow } from "@/lib/engine/write-tests";
import type { RecoveryFacts } from "@/scanner-images/egress-proxy/recovery-rules";
import { createWriteApp, RECOVERY_WEAK, SECOND_THROWAWAY, sendMail, STRANGER_TEXT, THROWAWAY, WRITE_USERS } from "../fixtures/write-app.mjs";
import { KNOWN_RECIPES, PLANTED_WRITES } from "../fixtures/write-recipes";
import { createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 3D, slice 2, through the real interface, with the worker and Docker running: write tests and
 * account recovery against two copies of one app. Every planted flaw has to be found on the first, and
 * nothing may be reported on the second.
 *
 * The mailbox is a real Mailpit in a container, open to this computer only and without a relay, so no
 * message can leave it. The two accounts that are reset have addresses at example.com.
 */

const PROJECT = "E2E Phase 3D writes";
const SHOTS = "screenshots/phase-3";
/** axllent/mailpit:v1.27.4. Used by this test only. */
const MAILPIT = "axllent/mailpit@sha256:df6c2541907e1be6fac21f509927cf6ed771617a1f4b361ef66d97bd05593d2d";
const BOX = "qaphela-e2e-mailpit";
const [BOX_HTTP, BOX_SMTP] = [4428, 4425];

const deliver = (mail: { to: string; text: string; html: string }) => sendMail(BOX_SMTP, mail);
const COPIES = { "Notes vulnerable": 4411, "Notes fixed": 4412, "Notes slow": 4413 } as const;
type Copy = keyof typeof COPIES;
const apps = {
  "Notes vulnerable": createWriteApp(COPIES["Notes vulnerable"], { deliver }),
  "Notes fixed": createWriteApp(COPIES["Notes fixed"], { fixed: true, deliver }),
  "Notes slow": createWriteApp(COPIES["Notes slow"], { fixed: true, deliver, delay: 400 }),
};
let pool: Pool;
let db: NodePgDatabase<typeof schema>;

const docker = (...args: string[]) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
const removeBox = () => {
  try {
    docker("rm", "-f", BOX);
  } catch {
    // It was not there.
  }
};

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  test.setTimeout(5 * 60_000);
  pool = new Pool({ connectionString: process.env.DATABASE_URL });
  db = drizzle(pool, { schema });
  await Promise.all(Object.entries(COPIES).map(([name, port]) => new Promise<void>((resolve) => (apps[name as Copy] as http.Server).listen(port, "127.0.0.1", resolve))));
  removeBox();
  docker("run", "-d", "--name", BOX, "-p", `127.0.0.1:${BOX_HTTP}:8025`, "-p", `127.0.0.1:${BOX_SMTP}:1025`, "-e", "MP_DISABLE_VERSION_CHECK=true", MAILPIT);
  await expect.poll(() => fetch(`http://127.0.0.1:${BOX_HTTP}/api/v1/search?query=x`).then((res) => res.status, () => 0), { timeout: 60_000 }).toBe(200);
});
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(async () => {
  for (const app of Object.values(apps)) {
    app.closeAllConnections();
    app.close();
  }
  removeBox();
  await pool?.end();
});

const targetOf = async (name: Copy) => (await query<{ id: string; project: string }>("select t.id, t.project_id as project from targets t join projects p on p.id = t.project_id where p.name = $1 and t.name = $2", [PROJECT, name]))[0] ?? { id: "", project: "" };
const choose = async (page: Page, label: string, option: string) => {
  await page.getByRole("dialog").getByRole("combobox", { name: label }).click();
  await page.getByRole("option", { name: option, exact: true }).click();
};

/** Three test accounts, and the recipes that need no dialog of their own here. */
async function prepare(name: Copy, recipes: typeof KNOWN_RECIPES) {
  const target = await targetOf(name);
  const now = systemClock.now();
  for (const [label, user] of Object.entries(WRITE_USERS)) {
    const saved = await saveIdentity(db, systemClock, {
      targetId: target.id,
      userId: LOCAL_USER_ID,
      input: { label, role: user.role, kind: "json", username: label, loginPath: "/api/login", usernameField: "email", passwordField: "password", tokenField: "", otp: false, otpSecret: "", otpField: "", otpPath: "", headerName: "", secret: user.password, checkPath: "/me", checkText: "", avoidPaths: "", logoutPath: "", logoutMethod: "", markers: user.note, enabled: true, testAccount: true },
    });
    expect(saved.ok, JSON.stringify(saved)).toBe(true);
  }
  for (const recipe of recipes) {
    const id = crypto.randomUUID();
    await db.insert(schema.writeRecipes).values({ id, projectId: target.project, targetId: target.id, source: "traffic", recipe: { ...recipe, id }, confirmedAt: now, confirmedBy: LOCAL_USER_ID, createdAt: now, updatedAt: now });
  }
}

async function scan(page: Page, name: Copy, status = "Done"): Promise<string> {
  const id = await startScan(page, name);
  await expect(scanStatus(page)).toContainText(status, { timeout: 15 * 60_000 });
  return id;
}
const summaryOf = async (id: string) => (await query<{ summary: { writeTests?: WriteRow[]; recovery?: RecoveryFacts } }>("select summary from scans where id = $1", [id]))[0]?.summary ?? {};
const rulesOf = async (id: string) => (await query<{ rule: string }>("select distinct o.rule_id as rule from observations o where o.scan_id = $1 and o.tool in ('writes', 'recovery') order by 1", [id])).map((row) => row.rule);
const canariesOf = (id: string) => query<{ record_id: string | null; state: string; marker: string }>("select record_id, state, marker from write_canaries where scan_id = $1", [id]);

/** The proxy's log names a record for every change and every read by POST. Each has to be one that this scan made. */
async function onlyOwnRecords(id: string) {
  const own = new Set((await canariesOf(id)).map((one) => one.record_id));
  const rows = await query<{ line: string }>("select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id where s.scan_id = $1 and l.line like '{%\"event\":\"request\"%'", [id]);
  const entries = rows.map((row) => JSON.parse(row.line) as { kind: string; method: string; decision: string; op?: string; record?: string; change?: string });
  const sent = entries.filter((entry) => entry.kind === "write" && entry.decision === "allow");
  expect(sent.length).toBeGreaterThan(0);
  for (const entry of sent) expect(entry.op === "create" || entry.record === "none" || own.has(entry.record ?? ""), JSON.stringify(entry)).toBe(true);
  // Every change and every POST of the recovery check was saved before it was sent, and nobody has to look after any.
  const saved = await query<{ id: string; state: string; cleanup: string }>("select id, state, cleanup from change_attempts where scan_id = $1", [id]);
  const held = entries.filter((entry) => entry.decision === "allow" && (entry.kind === "write" || ((entry.kind === "recovery" || entry.kind === "login") && entry.method !== "GET")));
  expect(held.map((entry) => entry.change).sort()).toEqual(saved.filter((row) => row.state !== "not_sent").map((row) => row.id).sort());
  expect(saved.filter((row) => row.state === "attempted" || (row.state === "unresolved" && row.cleanup !== "removed"))).toEqual([]);
  // Nothing but reads outside the ledger, the sign-ins and the recovery of the throwaway account.
  expect(entries.filter((entry) => entry.decision === "allow" && !["GET", "HEAD", "OPTIONS", "CONNECT"].includes(entry.method) && !["write", "login", "recovery"].includes(entry.kind))).toEqual([]);
}

/** Everything stored about the project, as text. */
async function noSecrets(name: Copy) {
  const { project } = await targetOf(name);
  const tables = ["scans", "scan_steps", "scan_step_logs", "exchanges", "observations", "findings", "write_canaries", "change_attempts", "write_recipes", "recovery_checks", "audit_log"];
  const held = (await query<{ t: string }>("select table_name as t from information_schema.columns where table_schema = 'public' and column_name in ('project_id', 'scan_id') group by 1")).map((row) => row.t);
  let text = "";
  for (const table of held) {
    const [column] = await query<{ c: string }>("select column_name as c from information_schema.columns where table_schema = 'public' and table_name = $1 and column_name in ('project_id', 'scan_id') order by 1 limit 1", [table]);
    const rows = await query<{ row: string }>(column?.c === "project_id" ? `select t::text as row from "${table}" t where project_id = $1` : `select t::text as row from "${table}" t where scan_id in (select id from scans where project_id = $1)`, [project]);
    text += rows.map((row) => row.row).join("\n");
  }
  for (const table of tables) expect(held, table).toContain(table);
  expect(text.length).toBeGreaterThan(10_000);
  const { secrets } = apps[name].planted;
  expect(secrets.size).toBeGreaterThan(10);
  for (const secret of secrets) expect(text.includes(secret), "a password or a token was stored").toBe(false);
  expect(text.includes(STRANGER_TEXT), "the text of a record that is not ours was stored").toBe(false);
}

test("a disposable target gets its recipes and its recovery check through the interface", async ({ page }) => {
  test.setTimeout(3 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  for (const [name, port] of Object.entries(COPIES)) {
    await registerTarget(page, { name, baseUrl: `http://localhost:${port}`, profile: "Recon" });
    await page.getByRole("button", { name: `Edit target ${name}` }).click();
    await page.getByRole("dialog").getByRole("checkbox", { name: /holds only test data/ }).check();
    await page.getByRole("button", { name: "Save target" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();
  }
  for (const name of ["Notes vulnerable", "Notes fixed"] as const) {
    await prepare(name, KNOWN_RECIPES.filter((one) => one.id !== "files" && one.id !== "pages"));
    const { id } = await targetOf(name);

    // Records named in a body, from recorded traffic to a confirmed recipe.
    await page.goto(`/targets/${id}`);
    const post = (path: string, body: object) => ({
      request: { method: "POST", url: `http://localhost:${COPIES[name]}${path}`, headers: [{ name: "Content-Type", value: "application/json" }], postData: { mimeType: "application/json", text: JSON.stringify(body) } },
      response: { status: 200, headers: [], content: {} },
    });
    const har = { log: { entries: [post("/api/files/create", { title: "Plan" }), post("/api/files/get", { fileId: "a1" }), post("/api/files/update", { fileId: "a1", title: "Plan 2" }), post("/api/files/delete", { fileId: "a1" }), post("/api/files/search", { text: "" })] } };
    await page.getByLabel("HAR file or saved Burp items").setInputFiles({ name: "files.har", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(har)) });
    await page.getByRole("button", { name: "Import", exact: true }).click();
    await expect(page.getByRole("row", { name: /files\.har/ })).toBeVisible();
    await page.goto(`/targets/${id}/writes`);
    await page.getByRole("button", { name: "Find in recorded traffic" }).click();
    const item = page.getByRole("listitem").filter({ hasText: "POST /api/files/create" });
    await expect(item).toContainText("POST /api/files/delete, id in fileId");
    await expect(item).toContainText("Needs changes.");
    await item.getByRole("button", { name: /Check recipe/ }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Id field", { exact: true }).fill("file.id");
    await choose(page, "Who may read such a record", "Only its owner");
    await expect(dialog.getByLabel("Read 1: address")).toHaveValue("/api/files/search");
    await dialog.getByLabel("Read 1: address").fill("/api/tasks/search");
    await dialog.getByRole("checkbox").check();
    await dialog.getByRole("button", { name: "Confirm recipe" }).click();
    await expect(dialog.getByRole("alert")).toContainText("same kind of record");
    await dialog.getByLabel("Read 1: address").fill("/api/files/search");
    await dialog.getByRole("checkbox").check();
    if (name === "Notes vulnerable") await page.screenshot({ path: `${SHOTS}/p3d2-recipe-body.png` });
    await dialog.getByRole("button", { name: "Confirm recipe" }).click();
    await expect(dialog).toBeHidden();
    await expect(item.getByText("Confirmed", { exact: true })).toBeVisible();

    const recovery = page.getByRole("region", { name: "Account recovery" });
    await recovery.getByRole("button", { name: "Set up account recovery" }).click();
    await dialog.getByLabel("Throwaway account", { exact: true }).fill("somebody@gmail.com");
    await dialog.getByLabel("Mailbox", { exact: true }).fill(`http://localhost:${BOX_HTTP}`);
    await dialog.getByLabel("Ask for a reset: POST to").fill("/api/forgot");
    await dialog.getByLabel("Set the password: POST to").fill("/api/reset");
    await dialog.getByLabel("Set the password: fields").fill('{"token":"{token}","password":"{password}","email":"{email}"}');
    await dialog.getByRole("checkbox").check();
    await dialog.getByRole("button", { name: "Confirm recovery" }).click();
    await expect(dialog.getByRole("alert")).toContainText("never be a person's");
    await dialog.getByLabel("Throwaway account", { exact: true }).fill(THROWAWAY);
    await dialog.getByLabel("Second throwaway account (optional)").fill(SECOND_THROWAWAY);
    await dialog.getByLabel("A token ends after (minutes, optional)").fill("90");
    await dialog.getByRole("button", { name: "Confirm recovery" }).click();
    await expect(dialog.getByRole("alert")).toContainText("from 1 to 60");
    await dialog.getByLabel("A token ends after (minutes, optional)").fill("1");
    await dialog.getByRole("button", { name: "Confirm recovery" }).click();
    await expect(dialog.getByText(/Tick the box to confirm/)).toBeVisible();
    await dialog.getByRole("checkbox").check();
    if (name === "Notes vulnerable") await page.screenshot({ path: `${SHOTS}/p3d2-recovery.png` });
    await dialog.getByRole("button", { name: "Confirm recovery" }).click();
    await expect(dialog).toBeHidden();
    await expect(recovery.getByText("Confirmed", { exact: true })).toBeVisible();
  }
  await page.setViewportSize({ width: 360, height: 800 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.screenshot({ path: `${SHOTS}/p3d2-writes-360.png`, fullPage: true });
  for (const app of Object.values(apps)) expect(app.planted).toMatchObject({ changes: [], resetsAskedFor: [] });
});

/** One scan is enough for every recipe: each has a share of its own. */
async function whole(page: Page, name: Copy) {
  const ids = [await scan(page, name)];
  const rows: WriteRow[] = [];
  for (const id of ids) {
    const steps = await query<{ tool: string; status: string; summary: string }>("select tool, status, summary from scan_steps where scan_id = $1 and tool in ('writes', 'recovery')", [id]);
    expect(steps.map((step) => step.status), JSON.stringify(steps)).toEqual(["done", "done"]);
    await onlyOwnRecords(id);
    const canaries = await canariesOf(id);
    expect(canaries.length).toBeGreaterThan(0);
    expect(canaries.filter((one) => !["removed", "not_made"].includes(one.state))).toEqual([]);
    rows.push(...((await summaryOf(id)).writeTests ?? []));
  }
  expect([...apps[name].records.values()].filter((one) => one.made)).toEqual([]);
  expect(apps[name].planted).toMatchObject({ strangerChanges: 0, strangerReads: 0 });
  for (const email of apps[name].planted.resetsAskedFor) expect(email).toMatch(/^(throwaway|second|qaphela-[0-9a-f]{12})@example\.com$/);
  // Every recipe had its turn. An address has one recipe, so "pages" without its form token is left to the unit tests.
  for (const recipe of new Set(rows.map((row) => row.recipe))) expect(rows.some((row) => row.recipe === recipe && row.outcome !== "untested"), recipe).toBe(true);
  expect(new Set(rows.map((row) => row.recipe)).size).toBe(KNOWN_RECIPES.length - 1);
  expect(rows.filter((row) => /limit/i.test(row.detail))).toEqual([]);
  expect(leftovers()).toBe("");
  await noSecrets(name);
  return { ids, rows };
}

test("the vulnerable copy: every planted flaw is proven, and only the scan's own records are touched", async ({ page }) => {
  test.setTimeout(35 * 60_000);
  const { ids, rows } = await whole(page, "Notes vulnerable");
  expect([...new Set(rows.filter((row) => row.outcome === "broken").map((row) => `${row.action} ${row.request} ${row.as ?? "visitor"}`))].sort()).toEqual(PLANTED_WRITES);
  const rules = [...new Set((await Promise.all(ids.map(rulesOf))).flat())];
  for (const weak of RECOVERY_WEAK) expect(rules).toContain(`recovery:${weak}`);
  for (const id of ids) expect((await summaryOf(id)).recovery).toMatchObject({ worked: true });

  await expect(page.getByRole("region", { name: "Write tests" }).getByText("Got through").first()).toBeVisible();
  await expect(page.getByRole("region", { name: "Account recovery" }).getByText("Weak").first()).toBeVisible();
  await expect(page.getByRole("region", { name: "Test records" })).toContainText("0 not removed");
  await expect(page.getByText(/\d+ test records made, \d+ removed, 0 left/)).toBeVisible();
  // One recipe answers 403 and changes the record all the same. The ledger goes by what the owner read.
  expect((await query("select id from change_attempts where scan_id = $1 and response_status = 403 and state = 'effect_verified'", [ids[0]])).length).toBeGreaterThan(0);
  await expect(page.getByRole("region", { name: "Changes to the target" })).toContainText("need nothing from you");
  await page.screenshot({ path: `${SHOTS}/p3d2-scan.png`, fullPage: true });
  await page.setViewportSize({ width: 360, height: 800 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.screenshot({ path: `${SHOTS}/p3d2-scan-360.png`, fullPage: true });
});

test("the fixed copy: not one finding", async ({ page }) => {
  test.setTimeout(35 * 60_000);
  const { ids, rows } = await whole(page, "Notes fixed");
  expect(rows.filter((row) => row.outcome === "broken")).toEqual([]);
  for (const id of ids) {
    expect(await rulesOf(id)).toEqual([]);
    const { recovery } = await summaryOf(id);
    expect(recovery?.worked).toBe(true);
    expect(recovery?.results.map((one) => one.outcome)).toEqual([...Array<string>(RECOVERY_WEAK.length).fill("sound"), "unknown"]);
  }
});

test("a scan that is cancelled in the middle of a write test still removes its records", async ({ page }) => {
  test.setTimeout(15 * 60_000);
  await prepare("Notes slow", KNOWN_RECIPES.slice(0, 3));
  const app = apps["Notes slow"];
  const id = await startScan(page, "Notes slow");
  await expect.poll(() => app.planted.changes.length, { timeout: 10 * 60_000, intervals: [100] }).toBeGreaterThan(2);
  await page.getByRole("button", { name: "Cancel scan" }).click();
  await expect(scanStatus(page)).toContainText("Cancelled", { timeout: 2 * 60_000 });
  const canaries = await canariesOf(id);
  expect(canaries.length).toBeGreaterThan(0);
  expect(canaries.filter((one) => !["removed", "not_made"].includes(one.state))).toEqual([]);
  expect([...app.records.values()].filter((one) => one.made)).toEqual([]);
  expect(app.planted.strangerChanges).toBe(0);
  await onlyOwnRecords(id);
  expect(leftovers()).toBe("");
});

test("a record that cannot be deleted is listed as left behind", async ({ page }) => {
  test.setTimeout(15 * 60_000);
  const { id: targetId } = await targetOf("Notes slow");
  await query("delete from write_recipes where target_id = $1 and recipe->>'name' <> 'notes'", [targetId]);
  await query("update write_recipes set recipe = jsonb_set(recipe, '{remove}', 'null') where target_id = $1", [targetId]);
  const id = await scan(page, "Notes slow");
  const left = (await canariesOf(id)).filter((one) => one.state === "left");
  expect(left.length).toBeGreaterThan(0);
  expect([...apps["Notes slow"].records.values()].filter((one) => one.made)).toHaveLength(left.length);
  const records = page.getByRole("region", { name: "Test records" });
  await expect(records.getByText("Left behind").first()).toBeVisible();
  await expect(records).toContainText(left[0]?.marker ?? "no marker");
  await expect(page.getByText(new RegExp(`${left.length} left\\. They are listed above`))).toBeVisible();
});
