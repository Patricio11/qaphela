import { expect, type Page, test } from "@playwright/test";
import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import * as schema from "@/db/schema";
import { LOCAL_USER_ID } from "@/db/seed";
import { systemClock } from "@/lib/clock";
import { saveIdentity } from "@/lib/identities/store";
import type { WriteRow } from "@/lib/engine/write-tests";
import { WRITE_USERS } from "../fixtures/write-app.mjs";
import { PLANTED_VIEWS, VIEW_RECIPES } from "../fixtures/write-recipes";
import { ContainedGroup, insideJson } from "./contained";
import { checkContainment, createProject, leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, useProject } from "./helpers";

/**
 * Phase 5, how a page shows the text of a record, through the real interface, with the worker, Docker and the
 * real browser. Two copies of one app in containers on a network that leads nowhere. On the first a script in
 * the text of a record runs on two pages, one built by the server and one by a script of the page. On the
 * second every page shows the text as text. The first has to give exactly those two findings, the second
 * none, and no record of the scan may be left on either.
 */

const PROJECT = "E2E Phase 5 render";
const GROUP = new ContainedGroup("qaphela-e2e-shown");
const PORT = 8080;
const COPIES = { "Shown vulnerable": "qaphela-e2e-shown-vulnerable", "Shown fixed": "qaphela-e2e-shown-fixed" } as const;
type Copy = keyof typeof COPIES;
const baseOf = (name: Copy) => `http://${COPIES[name]}:${PORT}`;
/** What the copy itself counted. */
const seen = (name: Copy) => insideJson<{ planted: { strangerChanges: number; strangerReads: number; changes: string[] }; records: { made: boolean; title: string }[] }>(COPIES[name], "http://127.0.0.1:9900/");
let pool: Pool;
let db: NodePgDatabase<typeof schema>;

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  test.setTimeout(3 * 60_000);
  pool = new Pool({ connectionString: process.env.DATABASE_URL });
  db = drizzle(pool, { schema });
  GROUP.start();
  for (const name of Object.keys(COPIES) as Copy[]) GROUP.fixture(COPIES[name], "contained-write-app.mjs", String(PORT), JSON.stringify({ fixed: name === "Shown fixed", host: `${COPIES[name]}:${PORT}` }), "no-mailbox");
  const answers = () => {
    try {
      return (Object.keys(COPIES) as Copy[]).every((name) => seen(name).records.length > 0);
    } catch {
      return false;
    }
  };
  await expect.poll(answers, { timeout: 60_000 }).toBe(true);
});
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(async () => {
  GROUP.stop();
  await pool?.end();
});

const targetOf = async (name: Copy) => (await query<{ id: string; project: string }>("select t.id, t.project_id as project from targets t join projects p on p.id = t.project_id where p.name = $1 and t.name = $2", [PROJECT, name]))[0] ?? { id: "", project: "" };
const [first, ...rest] = VIEW_RECIPES;

test("a recipe gets its page through the interface, and a page that Qaphela never opens is refused", async ({ page }) => {
  test.setTimeout(3 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  for (const [name, container] of Object.entries(COPIES)) {
    await registerTarget(page, { name, baseUrl: baseOf(name as Copy), profile: "Recon" });
    await page.getByRole("button", { name: `Edit target ${name}` }).click();
    await page.getByRole("dialog").getByLabel("Docker container (optional)").fill(container);
    await page.getByRole("dialog").getByRole("checkbox", { name: /holds only test data/ }).check();
    await page.getByRole("button", { name: "Save target" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();
  }
  for (const name of Object.keys(COPIES) as Copy[]) {
    const target = await targetOf(name);
    const now = systemClock.now();
    for (const label of ["alice", "bob"] as const) {
      const user = WRITE_USERS[label];
      const saved = await saveIdentity(db, systemClock, {
        targetId: target.id,
        userId: LOCAL_USER_ID,
        input: { label, role: user.role, kind: "json", username: label, loginPath: "/api/login", usernameField: "email", passwordField: "password", tokenField: "", otp: false, otpSecret: "", otpField: "", otpPath: "", headerName: "", secret: user.password, checkPath: "/me", checkText: "", avoidPaths: "", logoutPath: "", logoutMethod: "", markers: user.note, enabled: true, testAccount: true },
      });
      expect(saved.ok, JSON.stringify(saved)).toBe(true);
    }
    // Three are confirmed as they are. The first has no page yet, and gets it in the dialog.
    for (const recipe of rest) {
      const id = crypto.randomUUID();
      await db.insert(schema.writeRecipes).values({ id, projectId: target.project, targetId: target.id, source: "traffic", recipe: { ...recipe, id }, confirmedAt: now, confirmedBy: LOCAL_USER_ID, createdAt: now, updatedAt: now });
    }
    if (!first) throw new Error("no recipe");
    const { view, ...bare } = first;
    const id = crypto.randomUUID();
    await db.insert(schema.writeRecipes).values({ id, projectId: target.project, targetId: target.id, source: "traffic", recipe: { ...bare, id }, createdAt: now, updatedAt: now });

    await page.goto(`/targets/${target.id}/writes`);
    const item = page.getByRole("listitem").filter({ hasText: "POST /api/notes" });
    await item.getByRole("button", { name: /Check recipe/ }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("combobox", { name: "Page that shows the text" }).click();
    await page.getByRole("option", { name: "Another page", exact: true }).click();
    await dialog.getByLabel("Page: address").fill("/admin/notes/{id}");
    await dialog.getByRole("checkbox").check();
    await dialog.getByRole("button", { name: "Confirm recipe" }).click();
    await expect(dialog.getByRole("alert")).toContainText("Never done by Qaphela");
    await dialog.getByLabel("Page: address").fill(view?.path ?? "");
    await dialog.getByRole("checkbox").check();
    if (name === "Shown vulnerable") await page.screenshot({ path: "screenshots/phase-5/p5-render-recipe.png" });
    await dialog.getByRole("button", { name: "Confirm recipe" }).click();
    await expect(dialog).toBeHidden();
    await expect(item.getByText("Confirmed", { exact: true })).toBeVisible();
    const [stored] = await query<{ view: { path?: string } | null }>("select recipe->'view' as view from write_recipes where id = $1 and confirmed_at is not null", [id]);
    expect(stored?.view).toEqual(view);
  }
  for (const name of Object.keys(COPIES) as Copy[]) expect(seen(name).planted.changes).toEqual([]);
});

/** One scan of a copy: approved by a person who is told about the browser, and then everything about what it left. */
async function scan(page: Page, name: Copy) {
  const target = await targetOf(name);
  await checkContainment(page, target.id, "Verified");
  await page.goto("/targets");
  await page.getByRole("button", { name: `Scan ${name}`, exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "This scan can change the target" });
  await expect(dialog).toContainText("One more record holds a harmless mark for a browser in its text, and its owner loads /show/notes/{id} in a browser to see whether the page shows the text as text.");
  if (name === "Shown vulnerable") await page.screenshot({ path: "screenshots/phase-5/p5-render-approval.png" });
  for (const box of await dialog.getByRole("checkbox").all()) await box.check();
  await dialog.getByRole("button", { name: "Run these tests" }).click();
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
  const id = page.url().split("/").pop() ?? "";
  await expect(scanStatus(page)).toContainText("Done", { timeout: 20 * 60_000 });

  const [step] = await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'writes'", [id]);
  expect(step?.status, step?.summary).toBe("done");
  expect(step?.summary).toContain("4 pages were loaded in a browser to see how it shows a record's text.");

  // Every record of the scan is gone, by Qaphela's list and by the app's own.
  const canaries = await query<{ record_id: string | null; state: string; marker: string }>("select record_id, state, marker from write_canaries where scan_id = $1", [id]);
  expect(canaries.length).toBeGreaterThanOrEqual(2 * VIEW_RECIPES.length);
  expect(canaries.filter((one) => !["removed", "not_made"].includes(one.state))).toEqual([]);
  const after = seen(name);
  expect(after.records.filter((one) => one.made)).toEqual([]);
  expect(after.planted).toMatchObject({ strangerChanges: 0, strangerReads: 0 });
  // A record with the mark was made for each page, and by nothing but a create of the ledger.
  expect(after.planted.changes.filter((one) => one.startsWith("create")).length).toBe(canaries.filter((one) => one.record_id !== null).length);
  expect(leftovers()).toBe("");

  // The proxy's log: every change is about a record of this scan, each was saved before it was sent, and nobody has to look after any.
  const own = new Set(canaries.map((one) => one.record_id));
  const lines = await query<{ line: string }>("select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id where s.scan_id = $1 and l.line like '{%\"event\":\"request\"%'", [id]);
  const entries = lines.map((row) => JSON.parse(row.line) as { kind: string; method: string; decision: string; op?: string; record?: string; change?: string });
  const sent = entries.filter((entry) => entry.kind === "write" && entry.decision === "allow");
  expect(sent.filter((entry) => entry.op === "create").length).toBeGreaterThanOrEqual(2 * VIEW_RECIPES.length);
  for (const entry of sent) expect(entry.op === "create" || entry.record === "none" || own.has(entry.record ?? ""), JSON.stringify(entry)).toBe(true);
  const saved = await query<{ id: string; state: string; cleanup: string }>("select id, state, cleanup from change_attempts where scan_id = $1", [id]);
  const held = entries.filter((entry) => entry.decision === "allow" && (entry.kind === "write" || (entry.kind === "login" && entry.method !== "GET")));
  expect(held.map((entry) => entry.change).sort()).toEqual(saved.filter((row) => row.state !== "not_sent").map((row) => row.id).sort());
  expect(saved.filter((row) => row.state === "attempted" || (row.state === "unresolved" && row.cleanup !== "removed"))).toEqual([]);
  // The browser sent nothing but reads, whatever the pages did, and everything went to the target.
  expect(entries.filter((entry) => entry.decision === "allow" && !["GET", "HEAD", "OPTIONS", "CONNECT"].includes(entry.method) && !["write", "login"].includes(entry.kind))).toEqual([]);
  expect((await proxyRequests(id)).filter((one) => one.decision === "allow" && !(one.host === COPIES[name] && one.port === PORT))).toEqual([]);

  const [{ rows = [] } = {}] = await query<{ rows: WriteRow[] }>("select summary->'writeTests' as rows from scans where id = $1", [id]);
  const found = await query<{ id: string; title: string; severity: string; category: string; verification: string; path: string; rule: string; request: string; response: string }>(
    `select f.id, f.title, f.severity, f.category, f.verification, regexp_replace(f.location->>'value', '^https?://[^/]+', '') as path, o.rule_id as rule, o.evidence->>'request' as request, o.evidence->>'response' as response
       from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.tool = 'writes' order by path`,
    [id],
  );
  return { id, rows, found, pages: rows.filter((row) => row.action === "render").map((row) => `${row.recipe}: ${row.outcome}`).sort() };
}

test("the vulnerable copy: the script ran on two pages, each is a finding with what the browser showed, and nothing is left", async ({ page }) => {
  test.setTimeout(25 * 60_000);
  const { id, rows, found, pages } = await scan(page, "Shown vulnerable");
  expect(pages).toEqual(PLANTED_VIEWS.vulnerable);
  expect(found.map((one) => `${one.rule} ${one.path.replace(/\d+$/, "{id}")}`)).toEqual(["writes:render /show/drafts/{id}", "writes:render /show/notes/{id}"]);
  for (const one of found) {
    expect(one).toMatchObject({ title: "A script in the text of a record runs in the page that shows it", severity: "high", category: "xss", verification: "verified" });
    expect(one.request).toMatch(/^POST \/api\/(notes|drafts) HTTP\/1\.1\n[^]*"title":"qaphela-[0-9a-f]{24} <img src=[^]*Then, as alice:\nGET \/show\/(notes|drafts)\/\d+ HTTP\/1\.1/);
    expect(one.response).toMatch(/Then the same address in Chromium \d+, in a container, through the proxy, as alice:\n<html data-qaphela-[0-9a-f]{24}="\d+">\nThe script in the text multiplied two numbers and wrote the product to the page: \d+\. Only a script that ran can do that\./);
    expect(one.response).not.toContain("Harbour notes");
  }
  // Built by the server, the answer holds the text as it was sent. Built by a script of the page, it does not, and only the browser could tell.
  expect(found[1]?.response).toContain('<img src="data:,"');
  expect(found[0]?.response).toContain("(The answer does not hold the text as it was sent.)");
  // What only looks so is no finding and is not called safe either.
  expect(rows.find((row) => row.recipe === "labels shown" && row.action === "render")?.detail).toMatch(/^The text is in the page as HTML, not as text, and its script did not run in Chromium \d+\./);
  expect(rows.find((row) => row.recipe === "events shown" && row.action === "render")?.detail).toBe("The page shows the text as HTML, with the script taken out of it.");
  // Nothing else was reported: no kind of these recipes has another planted flaw.
  expect(rows.filter((row) => row.outcome === "broken" && row.action !== "render")).toEqual([]);

  await page.goto(`/scans/${id}`);
  const tests = page.getByRole("region", { name: "Write tests" });
  await expect(tests.getByText("Show in a browser").first()).toBeVisible();
  await expect(tests.getByText("Got through", { exact: true })).toHaveCount(2);
  await expect(page.getByRole("region", { name: "Test records" })).toContainText("0 not removed");
  await expect(page.getByText("A script in the text of a record runs in the page that shows it").first()).toBeVisible();
  // A Recon scan ran no active rules, so the note about them is not there.
  await expect(page.getByRole("region", { name: "Test inputs of the active scan" })).toHaveCount(0);
  await page.screenshot({ path: "screenshots/phase-5/p5-render-scan.png", fullPage: true });
  await page.setViewportSize({ width: 360, height: 800 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.goto(`/findings/${found[1]?.id}`);
  await expect(page.getByText(/Only a script that ran can do that\./).first()).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-5/p5-render-finding.png", fullPage: true });
});

test("the fixed copy: every page shows the text as text, and there is not one finding", async ({ page }) => {
  test.setTimeout(25 * 60_000);
  const { rows, found, pages } = await scan(page, "Shown fixed");
  expect(pages).toEqual(PLANTED_VIEWS.fixed);
  expect(found).toEqual([]);
  expect(rows.filter((row) => row.outcome === "broken")).toEqual([]);
  for (const row of rows.filter((one) => one.action === "render")) expect(row.detail).toBe("The page shows the text as text. No element came of it, and nothing ran.");
});
