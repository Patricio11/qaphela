import http from "node:http";
import { expect, type Page, test } from "@playwright/test";
import { createConfigApp } from "../fixtures/config-app.mjs";
import { createExposureApp } from "../fixtures/exposure-app.mjs";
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
const MAP = "The source maps of the scripts are public";
const OTHERS = ["A folder lists its files", "An error page shows how the application is built"];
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
  await expect(page.getByText("Compared with the one scan of this target that ended before it")).toBeVisible();

  const fresh = group(page, "New");
  await expect(fresh.getByRole("link", { name: ENV })).toBeVisible();
  const still = group(page, "Still there");
  for (const title of [GIT, MAP, ...OTHERS]) {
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
  for (const title of [ENV, GIT, MAP, ...OTHERS]) {
    const row = notLooked.getByRole("listitem").filter({ has: page.getByRole("link", { name: title }) });
    await expect(row).toContainText("This scan did not look for it: its step config did not run, or not to its end.");
    await expect(group(page, "Not seen again").getByRole("link", { name: title })).toHaveCount(0);
  }
  await page.screenshot({ path: `${SHOTS}/p5-diff-not-looked.png`, fullPage: true });
});

test("the full scan of the fixed site is the first that looked: four are not seen again, and one it did not ask for", async ({ page, context }) => {
  test.setTimeout(25 * 60_000);
  await useProject(context, PROJECT);
  await setProfile(page, "Standard");
  mode = "fixed";
  const id = await scan(page);
  await page.goto(`/scans/${id}/compare`);
  await expect(page.getByText("Compared with the 3 scans of this target that ended before it")).toBeVisible();
  const gone = group(page, "Not seen again");
  for (const title of [ENV, GIT, ...OTHERS]) await expect(gone.getByRole("link", { name: title })).toBeVisible();
  for (const title of [ENV, GIT, ...OTHERS]) await expect(group(page, "Not looked for").getByRole("link", { name: title })).toHaveCount(0);
  // The fixed site's script no longer names a source map, so the step ran to its end and never asked for the
  // file of the map. Nothing says that the file is gone, and the comparison does not say it either.
  const map = group(page, "Not looked for").getByRole("listitem").filter({ has: page.getByRole("link", { name: MAP }) });
  await expect(map).toContainText(`This scan did not look for it: its step config asked for nothing at localhost:${PORT}/assets/app.js.map, which the crawl did not reach either.`);
  await expect(gone.getByRole("link", { name: MAP })).toHaveCount(0);
  await page.screenshot({ path: `${SHOTS}/p5-diff-gone.png`, fullPage: true });

  // A person reads this and marks one fixed. The comparison marks nothing by itself.
  const rows = await query<{ status: string }>("select f.status from findings f join projects p on p.id = f.project_id where p.name = $1 and f.title = any($2)", [PROJECT, [ENV, GIT, ...OTHERS]]);
  expect(rows.map((row) => row.status)).toEqual(["new", "new", "new", "new"]);
  await gone.getByRole("link", { name: GIT }).click();
  await page.getByRole("combobox", { name: "Status" }).click();
  await page.getByRole("option", { name: "Fixed", exact: true }).click();
  await page.getByRole("button", { name: "Save status" }).click();
  await expect(page.getByText("Now: Fixed")).toBeVisible();
});

test("the careless site again: four came back, one of them after a person marked it fixed", async ({ page, context }) => {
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
  // No scan found the source map gone, so it is still there, not back.
  await expect(group(page, "Still there").getByRole("link", { name: MAP })).toBeVisible();
  await expect(back.getByRole("link", { name: MAP })).toHaveCount(0);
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
  // The shorter scan in the middle is drawn hollow, and the page says what that means.
  await expect(targets.getByText("A hollow point is a scan of another profile than the last one. It looked for other things.")).toBeVisible();
  await expect(targets.getByRole("img", { name: /1 of them is of another profile than the last one\./ })).toBeVisible();
  await targets.getByText("The numbers", { exact: true }).click();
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
  await page.setViewportSize({ width: 1280, height: 900 });

  // Every scan kept its counts when it ended, and the table shows exactly those.
  const kept = await query<{ seen: Record<string, number> | null }>("select summary->'seen' as seen from scans where id = any($1) order by queued_at", [ids]);
  expect(kept.every((row) => row.seen !== null)).toBe(true);
  const sum = (row: Record<string, number> | null) => Object.values(row ?? {}).reduce((all, n) => all + n, 0);
  const highOf = (row: Record<string, number> | null) => (row?.high ?? 0) + (row?.critical ?? 0);
  expect(kept.map((row) => String(sum(row.seen)))).toEqual(seen.map((row) => row.n));
  const highs = () => table.locator("tbody tr td:nth-child(4)").allTextContents();
  expect(await highs()).toEqual(kept.map((row) => String(highOf(row.seen))));
  expect(highOf(kept[0]?.seen ?? null)).toBeGreaterThan(0);
  await expect(targets.getByText(/ended before the counts of a scan were kept/)).toHaveCount(0);

  // History: a finding of the first scan that is rated down today changes no number of any scan.
  const [rated] = await query<{ id: string; severity: string }>("select f.id, f.severity from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and f.severity in ('high', 'critical') order by f.id limit 1", [ids[0]]);
  if (!rated) throw new Error("The first scan saw nothing at High or above.");
  try {
    await query("update findings set severity = 'info' where id = $1", [rated.id]);
    await page.reload();
    await targets.getByText("The numbers", { exact: true }).click();
    expect(await highs()).toEqual(kept.map((row) => String(highOf(row.seen))));

    // A scan from before the counts were kept is counted as of today, and the page says which one.
    await query("update scans set summary = summary - 'seen' where id = $1", [ids[0]]);
    await page.reload();
    await expect(targets.getByText("One of these scans ended before the counts of a scan were kept. It is counted as the findings are rated today, and marked with a star in the numbers.")).toBeVisible();
    await targets.getByText("The numbers", { exact: true }).click();
    expect(await highs()).toEqual([`${highOf(kept[0]?.seen ?? null) - 1}*`, ...kept.slice(1).map((row) => String(highOf(row.seen)))]);
    expect((await table.locator("tbody tr td:nth-child(3)").allTextContents())[0]).toBe(`${sum(kept[0]?.seen ?? null)}*`);
    await page.screenshot({ path: `${SHOTS}/p5-dashboard-not-kept.png`, fullPage: true });
  } finally {
    await query("update findings set severity = $2 where id = $1", [rated.id, rated.severity]);
    await query("update scans set summary = jsonb_set(summary, '{seen}', $2::jsonb) where id = $1", [ids[0], JSON.stringify(kept[0]?.seen)]);
  }
});

/**
 * The place of a finding. A second small site (tests/fixtures/exposure-app.mjs) hands a visitor its
 * customers. The scan finds that page through a link. Then the link is taken away and the page stays:
 * the step runs to its end and never asks there, so it must say nothing. Then the page is closed.
 */
test.describe("a step that did not ask at the place of a finding did not look", () => {
  const PLACES = "E2E Phase 5 diff places";
  const HARBOUR = "Harbour";
  const PORT_2 = 4438;
  const PAGE = `http://localhost:${PORT_2}/api/customers`;
  const openApp = createExposureApp("open");
  const closedApp = createExposureApp("fixed");
  let linked = true;
  let closed = false;
  const harbour = http.createServer((req, res) => {
    const path = (req.url ?? "/").split("?")[0] ?? "/";
    const got = path === "/api/customers" && closed ? closedApp.answer(path) : openApp.answer(path);
    const body = path === "/" && !linked ? got.body.replace('<a href="/api/customers">Customers</a> ', "") : got.body;
    res.writeHead(got.status, got.headers).end(req.method === "HEAD" ? undefined : body);
  });
  const scans: string[] = [];
  let finding = "";

  test.describe.configure({ mode: "serial" });
  test.beforeAll(async () => {
    await new Promise<void>((resolve) => harbour.listen(PORT_2, "127.0.0.1", resolve));
  });
  test.afterAll(() => {
    harbour.closeAllConnections();
    harbour.close();
  });

  async function scanHarbour(page: Page): Promise<string> {
    const id = await startScan(page, HARBOUR);
    await expect(scanStatus(page)).toContainText("Done", { timeout: 20 * 60_000 });
    expect(leftovers()).toBe("");
    scans.push(id);
    return id;
  }
  const askedThere = async (scanId: string) =>
    (await query<{ tool: string }>("select s.tool from scan_step_places p join scan_steps s on s.id = p.step_id where p.scan_id = $1 and p.place = $2 order by 1", [scanId, `localhost:${PORT_2}/api/customers`])).map((row) => row.tool);

  test("the page is found through its link, and where each step asked is kept", async ({ page, context }) => {
    test.setTimeout(25 * 60_000);
    await removeProject(PLACES);
    await createProject(page, PLACES);
    await useProject(context, PLACES);
    await registerTarget(page, { name: HARBOUR, baseUrl: `http://localhost:${PORT_2}`, profile: "Standard" });
    const id = await scanHarbour(page);
    const rows = await query<{ id: string }>("select distinct f.id from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.tool = 'exposure' and f.location->>'value' = $2", [id, PAGE]);
    expect(rows).toHaveLength(1);
    finding = rows[0]?.id ?? "";
    expect(await askedThere(id)).toContain("exposure");

    // Every step that ran to its end says how many places it asked at, and the count is the rows kept.
    const steps = await query<{ tool: string; places: number | null; kept: string }>(
      "select s.tool, s.places, (select count(*) from scan_step_places p where p.step_id = s.id) as kept from scan_steps s where s.scan_id = $1 and s.status = 'done' and s.tool <> 'egress-proxy' order by s.position",
      [id],
    );
    expect(steps.length).toBeGreaterThan(5);
    for (const step of steps) expect(`${step.tool} ${step.places}`).toBe(`${step.tool} ${step.kept}`);
    // Only places: no query, and nothing of an answer.
    const [odd] = await query<{ n: string }>("select count(*) as n from scan_step_places where scan_id = $1 and (place like '%?%' or place not like $2)", [id, `localhost:${PORT_2}/%`]);
    expect(Number(odd?.n)).toBe(0);
    // No made-up value of a customer is in a place.
    for (const value of openApp.values) {
      const [held] = await query<{ n: string }>("select count(*) as n from scan_step_places where scan_id = $1 and place like $2", [id, `%${value.replace(/[%_\\]/g, "\\$&")}%`]);
      expect(Number(held?.n)).toBe(0);
    }
  });

  test("the link is gone and the page is not: the scan did not ask there, and says nothing about it", async ({ page, context }) => {
    test.setTimeout(25 * 60_000);
    await useProject(context, PLACES);
    linked = false;
    const id = await scanHarbour(page);
    expect(await askedThere(id)).not.toContain("exposure");
    const [step] = await query<{ status: string }>("select status from scan_steps where scan_id = $1 and tool = 'exposure'", [id]);
    expect(step?.status).toBe("done");

    await page.goto(`/scans/${id}/compare`);
    const row = group(page, "Not looked for").getByRole("listitem").filter({ has: page.locator(`a[href="/findings/${finding}"]`) });
    await expect(row).toContainText(`This scan did not look for it: its step exposure asked for nothing at localhost:${PORT_2}/api/customers, which the crawl did not reach either.`);
    await expect(group(page, "Not seen again").locator(`a[href="/findings/${finding}"]`)).toHaveCount(0);
    await page.screenshot({ path: `${SHOTS}/p5-diff-place.png`, fullPage: true });
  });

  test("the page is closed: the first scan that asks there finds it gone, also against a scan of one's own choice", async ({ page, context }) => {
    test.setTimeout(25 * 60_000);
    await useProject(context, PLACES);
    linked = true;
    closed = true;
    const id = await scanHarbour(page);
    // The crawl got the refusal, and the check did not ask again: it was handed that answer. That is looking.
    const there = await askedThere(id);
    expect(there).toContain("katana");
    expect(there).not.toContain("exposure");

    await page.goto(`/scans/${id}/compare`);
    await expect(page.getByText("Compared with the 2 scans of this target that ended before it")).toBeVisible();
    await expect(group(page, "Not seen again").locator(`a[href="/findings/${finding}"]`)).toBeVisible();

    // Against the first scan alone.
    await page.getByText("Compare with another scan").click();
    await page.getByRole("link", { name: /^The scan of .*, alone$/ }).last().click();
    await expect(page).toHaveURL(new RegExp(`/scans/${id}/compare\\?with=${scans[0]}$`));
    await expect(page.getByText("Only these two scans are read: what the scans between them saw is left out.")).toBeVisible();
    await expect(group(page, "Not seen again").locator(`a[href="/findings/${finding}"]`)).toBeVisible();
    await expect(group(page, "Came back")).toHaveCount(0);
    await page.screenshot({ path: `${SHOTS}/p5-diff-chosen.png`, fullPage: true });
    // A scan that is not one of this target before it is not taken: the page compares with all of them.
    await page.goto(`/scans/${id}/compare?with=${id}`);
    await expect(page.getByText("Compared with the 2 scans of this target that ended before it")).toBeVisible();
    await page.goto(`/scans/${id}/compare?with=${ids[0] ?? ""}`);
    await expect(page.getByText("Compared with the 2 scans of this target that ended before it")).toBeVisible();

    // A scan that ended without finishing is still read for what its finished steps saw. Made here by hand.
    await query("update scans set status = 'failed' where id = $1", [scans[1]]);
    await page.goto(`/scans/${id}/compare`);
    await expect(page.getByText("Compared with the 2 scans of this target that ended before it")).toBeVisible();
    await expect(page.getByText(", which failed:")).toBeVisible();
    await expect(group(page, "Not seen again").locator(`a[href="/findings/${finding}"]`)).toBeVisible();
    await query("update scans set status = 'done' where id = $1", [scans[1]]);
  });
});
