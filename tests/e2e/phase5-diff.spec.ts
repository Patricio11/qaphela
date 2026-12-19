import http from "node:http";
import { expect, type Page, test } from "@playwright/test";
import { createConfigApp } from "../fixtures/config-app.mjs";
import { createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5, a scan compared with the scans before it, and the Dashboard, through the real interface,
 * with the worker and Docker running. One small site is scanned five times while it changes
 * (tests/fixtures/config-app.mjs gives the answers): first careless without its file of settings,
 * then careless, then fixed under a shorter scan that does not run our own checks, then fixed under
 * the full scan, then careless again.
 */

const PROJECT = "E2E Phase 5 diff";
const TARGET = "Changing wharf";
const PORT = 4437;
const SHOTS = "screenshots/phase-5";

const careless = createConfigApp("careless");
const fixed = createConfigApp("fixed");
let mode: "early" | "careless" | "fixed" = "early";
const server = http.createServer((req, res) => {
  const path = (req.url ?? "/").split("?")[0] ?? "/";
  const from = mode === "fixed" || (mode === "early" && path === "/.env") ? fixed : careless;
  const got = from.answer(path);
  res.writeHead(got.status, got.headers).end(req.method === "HEAD" ? undefined : got.body);
});

const ENV = "A file of settings can be downloaded: .env";
const GIT = "The .git folder of the source can be downloaded";
const OTHERS = ["A folder lists its files", "The source maps of the scripts are public", "An error page shows how the application is built"];
const ids: string[] = [];

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  await new Promise<void>((resolve) => server.listen(PORT, "127.0.0.1", resolve));
});
test.afterAll(() => {
  server.closeAllConnections();
  server.close();
});

async function scan(page: Page): Promise<string> {
  const id = await startScan(page, TARGET);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 20 * 60_000 });
  expect(leftovers()).toBe("");
  ids.push(id);
  return id;
}

async function setProfile(page: Page, profile: "Recon" | "Standard") {
  await page.goto("/targets");
  await page.getByRole("button", { name: `Edit target ${TARGET}` }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("combobox", { name: "Profile" }).click();
  await page.getByRole("option", { name: profile }).click();
  await dialog.getByRole("button", { name: "Save target" }).click();
  await expect(dialog).toBeHidden();
}

const group = (page: Page, name: string) => page.getByRole("region", { name, exact: true });
/** The sentence of the comparison, as the pages say it, read from the lists of the comparison page. */
const SENTENCE = /(\d+) new findings?, (?:(\d+) that came back, )?(\d+) still there, (\d+) not seen again(?:, (\d+) that this scan did not look for)?\./;

test("the first scan has nothing to compare with", async ({ page, context }) => {
  test.setTimeout(25 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: TARGET, baseUrl: `http://localhost:${PORT}`, profile: "Standard" });
  mode = "early";
  const id = await scan(page);
  await expect(page.getByText("Compared with the scans before:")).toHaveCount(0);
  await page.goto(`/scans/${id}/compare`);
  await expect(page.getByText("Nothing to compare with.")).toBeVisible();

  await page.goto("/");
  const targets = group(page, "Targets");
  await expect(targets.getByText("No scan finished before it, so there is nothing to compare it with.")).toBeVisible();
  await expect(targets.getByRole("img", { name: new RegExp(`^Findings seen by the last 1 finished scan of ${TARGET}: `) })).toBeVisible();
});

test("the file of settings opens: it is the new one, the rest is still there, and the Dashboard says so", async ({ page, context }) => {
  test.setTimeout(25 * 60_000);
  await useProject(context, PROJECT);
  mode = "careless";
  const id = await scan(page);

  const line = page.getByText("Compared with the scans before:");
  await expect(line).toContainText(SENTENCE);
  await page.screenshot({ path: `${SHOTS}/p5-diff-scan-page.png`, fullPage: true });
  await page.getByRole("link", { name: "Open the comparison" }).click();
  await expect(page).toHaveURL(new RegExp(`/scans/${id}/compare$`));
  await expect(page.getByText("Compared with the one scan of this target that finished before it")).toBeVisible();

  const fresh = group(page, "New");
  await expect(fresh.getByRole("link", { name: ENV })).toBeVisible();
  const still = group(page, "Still there");
  for (const title of [GIT, ...OTHERS]) {
    await expect(still.getByRole("link", { name: title })).toBeVisible();
    await expect(fresh.getByRole("link", { name: title })).toHaveCount(0);
  }
  await expect(group(page, "Not seen again").getByText("Nothing that this scan looked for is gone.")).toBeVisible();
  await expect(group(page, "Came back")).toHaveCount(0);
  await expect(group(page, "Not looked for")).toHaveCount(0);
  await page.screenshot({ path: `${SHOTS}/p5-diff-new.png`, fullPage: true });

  // Every finding the scan saw is in one list, once: new or still there.
  const [seen] = await query<{ n: string }>("select count(distinct finding_id) as n from observations where scan_id = $1", [id]);
  const shown = (await fresh.getByRole("listitem").count()) + (await still.getByRole("listitem").count());
  const [behind] = await query<{ n: string }>(
    "select count(distinct l.finding_id) as n from finding_links l where l.kind = 'duplicates' and l.finding_id in (select finding_id from observations where scan_id = $1) and l.related_finding_id in (select finding_id from observations where scan_id = $1)",
    [id],
  );
  expect(shown).toBe(Number(seen?.n) - Number(behind?.n));

  // The Dashboard: the new High finding wants attention, and the target has its sentence and two points.
  await page.goto("/");
  const attention = page.getByText(new RegExp(`^The last scan of ${TARGET} found \\d+ new findings? at High or above\\.$`));
  await expect(attention).toBeVisible();
  const targets = group(page, "Targets");
  await expect(targets.getByText(SENTENCE)).toBeVisible();
  await expect(targets.getByRole("img", { name: new RegExp(`^Findings seen by the last 2 finished scans of ${TARGET}: `) })).toBeVisible();
  const categories = group(page, "Open findings by category");
  await expect(categories.getByRole("link").first()).toBeVisible();
  // The numbers of the categories add up to the open findings of the project.
  const [open] = await query<{ n: string }>(
    "select count(*) as n from findings f join projects p on p.id = f.project_id where p.name = $1 and f.status in ('new', 'triaged', 'confirmed') and not exists (select 1 from finding_links l where l.finding_id = f.id and l.kind = 'duplicates')",
    [PROJECT],
  );
  const numbers = await categories.locator("li span").allTextContents();
  expect(numbers.reduce((sum, one) => sum + Number(one), 0)).toBe(Number(open?.n));
  await categories.getByRole("link").first().click();
  await expect(page).toHaveURL(/\/findings\?category=[a-z-]+&status=open$/);
});

test("a shorter scan of the fixed site says nothing about what it did not look for", async ({ page, context }) => {
  test.setTimeout(25 * 60_000);
  await useProject(context, PROJECT);
  await setProfile(page, "Recon");
  mode = "fixed";
  const id = await scan(page);
  await page.goto(`/scans/${id}/compare`);
  const notLooked = group(page, "Not looked for");
  for (const title of [ENV, GIT, ...OTHERS]) {
    const row = notLooked.getByRole("listitem").filter({ has: page.getByRole("link", { name: title }) });
    await expect(row).toContainText("This scan did not look for it: its step config did not run, or not to its end.");
    await expect(group(page, "Not seen again").getByRole("link", { name: title })).toHaveCount(0);
  }
  await page.screenshot({ path: `${SHOTS}/p5-diff-not-looked.png`, fullPage: true });
});

test("the full scan of the fixed site is the first that looked: all five are not seen again", async ({ page, context }) => {
  test.setTimeout(25 * 60_000);
  await useProject(context, PROJECT);
  await setProfile(page, "Standard");
  mode = "fixed";
  const id = await scan(page);
  await page.goto(`/scans/${id}/compare`);
  await expect(page.getByText("Compared with the 3 scans of this target that finished before it")).toBeVisible();
  const gone = group(page, "Not seen again");
  for (const title of [ENV, GIT, ...OTHERS]) await expect(gone.getByRole("link", { name: title })).toBeVisible();
  for (const title of [ENV, GIT, ...OTHERS]) await expect(group(page, "Not looked for").getByRole("link", { name: title })).toHaveCount(0);
  await page.screenshot({ path: `${SHOTS}/p5-diff-gone.png`, fullPage: true });

  // A person reads this and marks one fixed. The comparison marks nothing by itself.
  const rows = await query<{ status: string }>("select f.status from findings f join projects p on p.id = f.project_id where p.name = $1 and f.title = any($2)", [PROJECT, [ENV, GIT, ...OTHERS]]);
  expect(rows.map((row) => row.status)).toEqual(["new", "new", "new", "new", "new"]);
  await gone.getByRole("link", { name: GIT }).click();
  await page.getByRole("combobox", { name: "Status" }).click();
  await page.getByRole("option", { name: "Fixed", exact: true }).click();
  await page.getByRole("button", { name: "Save status" }).click();
  await expect(page.getByText("Now: Fixed")).toBeVisible();
});

test("the careless site again: all five came back, one of them after a person marked it fixed", async ({ page, context }) => {
  test.setTimeout(25 * 60_000);
  await useProject(context, PROJECT);
  mode = "careless";
  const id = await scan(page);
  await page.goto(`/scans/${id}/compare`);
  const back = group(page, "Came back");
  for (const title of [ENV, GIT, ...OTHERS]) {
    await expect(back.getByRole("link", { name: title })).toBeVisible();
    await expect(group(page, "New").getByRole("link", { name: title })).toHaveCount(0);
    await expect(group(page, "Still there").getByRole("link", { name: title })).toHaveCount(0);
  }
  const reopened = back.getByRole("listitem").filter({ hasText: "A person had marked it fixed, and this scan found it again." });
  await expect(reopened).toHaveCount(1);
  await expect(reopened.getByRole("link", { name: GIT })).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/p5-diff-back.png`, fullPage: true });

  // The Dashboard: five points, and under them the same numbers as a table, one row for each scan.
  await page.goto("/");
  await expect(page.getByText(`In the last scan of ${TARGET}, 2 findings at High or above came back.`)).toBeVisible();
  const targets = group(page, "Targets");
  await expect(targets.getByText(/\d+ that came back/)).toBeVisible();
  await expect(targets.getByRole("img", { name: new RegExp(`^Findings seen by the last 5 finished scans of ${TARGET}: `) })).toBeVisible();
  await targets.getByText("The numbers").click();
  const table = targets.getByRole("table");
  await expect(table.locator("tbody tr")).toHaveCount(5);
  // A finding behind another of the same weakness that the same scan saw is not counted, as in the list.
  const seen = await query<{ n: string }>(
    `select count(distinct o.finding_id) as n from scans c left join observations o on o.scan_id = c.id
       and not exists (select 1 from finding_links l where l.finding_id = o.finding_id and l.kind = 'duplicates' and l.related_finding_id in (select o2.finding_id from observations o2 where o2.scan_id = c.id))
      where c.id = any($1) group by c.id, c.queued_at order by c.queued_at`,
    [ids],
  );
  expect(await table.locator("tbody tr td:nth-child(3)").allTextContents()).toEqual(seen.map((row) => row.n));
  expect(await table.locator("tbody tr td:nth-child(2)").allTextContents()).toEqual(["standard", "standard", "recon", "standard", "standard"]);
  await page.screenshot({ path: `${SHOTS}/p5-dashboard.png`, fullPage: true });
  await page.getByRole("button", { name: "Switch to dark theme" }).first().click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.screenshot({ path: `${SHOTS}/p5-dashboard-dark.png`, fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: `${SHOTS}/p5-dashboard-narrow.png`, fullPage: true });
});
