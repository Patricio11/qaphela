import http from "node:http";
import { expect, type Page, test } from "@playwright/test";
import { createConfigApp } from "../fixtures/config-app.mjs";
import { createExposureApp } from "../fixtures/exposure-app.mjs";
import { createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5, the retest of one finding, through the real interface, with the worker and Docker running.
 * Two small sites that change between the runs (tests/fixtures/config-app.mjs and exposure-app.mjs).
 */

const PROJECT = "E2E Phase 5 retest";
const SHOTS = "screenshots/phase-5";
const [WHARF, HARBOUR] = [4439, 4440];

const careless = createConfigApp("careless");
const fixed = createConfigApp("fixed");
/** `unnamed`: the fixed site, but the file of the source map is still handed out though no script names it. */
let mode: "careless" | "fixed" | "unnamed" = "careless";
const sent: string[] = [];
const wharf = http.createServer((req, res) => {
  sent.push(`${req.method} ${req.url}`);
  const path = (req.url ?? "/").split("?")[0] ?? "/";
  const from = mode === "careless" || (mode === "unnamed" && path === "/assets/app.js.map") ? careless : fixed;
  const got = from.answer(path);
  res.writeHead(got.status, got.headers).end(req.method === "HEAD" ? undefined : got.body);
});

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

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  await new Promise<void>((resolve) => wharf.listen(WHARF, "127.0.0.1", resolve));
  await new Promise<void>((resolve) => harbour.listen(HARBOUR, "127.0.0.1", resolve));
});
test.afterAll(() => {
  for (const one of [wharf, harbour]) {
    one.closeAllConnections();
    one.close();
  }
});

const ENV = "A file of settings can be downloaded: .env";
const MAP = "The source maps of the scripts are public";

const findingOf = async (title: string) => (await query<{ id: string }>("select f.id from findings f join projects p on p.id = f.project_id where p.name = $1 and f.title = $2", [PROJECT, title]))[0]?.id ?? "";
const stepsOf = async (scanId: string) => (await query<{ tool: string }>("select tool from scan_steps where scan_id = $1 order by position", [scanId])).map((row) => row.tool);
const statusOf = async (id: string) => (await query<{ status: string }>("select status from findings where id = $1", [id]))[0]?.status;

/** Start a retest from the page of a finding, wait for it, and come back to the page. The id of the retest. */
async function retest(page: Page, findingId: string): Promise<string> {
  await page.goto(`/findings/${findingId}`);
  await page.getByRole("button", { name: "Test this finding again" }).click();
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
  const id = page.url().split("/").pop() ?? "";
  await expect(page.getByRole("heading", { name: /^Retest of a finding of /, level: 1 })).toBeVisible();
  await expect(scanStatus(page)).toContainText("Done", { timeout: 15 * 60_000 });
  expect(leftovers()).toBe("");
  await page.getByRole("link", { name: "The finding", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/findings/${findingId}$`));
  return id;
}
/** The newest line of the Retest panel. */
const lastRetest = (page: Page) => page.getByRole("region", { name: "Retest", exact: true }).getByRole("listitem").first();

test("a finding of our own check is retested: only its step runs, and the fixed file is looked for and not seen", async ({ page, context }) => {
  test.setTimeout(30 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: "Retest wharf", baseUrl: `http://localhost:${WHARF}`, profile: "Standard" });
  mode = "careless";
  await startScan(page, "Retest wharf");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 20 * 60_000 });
  const env = await findingOf(ENV);
  expect(env).not.toBe("");

  mode = "fixed";
  await page.goto(`/findings/${env}`);
  const panel = page.getByRole("region", { name: "Retest", exact: true });
  await expect(panel).toContainText("It crawls the target, starting also from the address of this finding, and runs the step config.");
  sent.length = 0;
  const id = await retest(page, env);

  // The crawl as a visitor and the one step. No scanner, no second look.
  expect(await stepsOf(id)).toEqual(["egress-proxy", "httpx", "katana", "config"]);
  const [run] = await query<{ kind: string; status: string; steps: string[]; seed: string }>("select kind, status, config->'retest'->'steps' as steps, config->'retest'->>'seed' as seed from scans where id = $1", [id]);
  expect(run).toEqual({ kind: "retest", status: "done", steps: ["config"], seed: `http://localhost:${WHARF}/.env` });
  // Reads only.
  expect(sent.filter((one) => !/^(GET|HEAD|OPTIONS) /.test(one))).toEqual([]);
  expect(sent).toContain("GET /.env");

  await expect(lastRetest(page)).toContainText("Looked for and not seen. Whether it is fixed is for a person to say.");
  // It changed no status.
  expect(await statusOf(env)).toBe("new");
  await expect(page.getByText("Now: New")).toBeVisible();
  await page.screenshot({ path: `${SHOTS}/p5-retest-not-seen.png`, fullPage: true });

  // A retest is no scan: it is not in the list of scans, not in the counts, and no scan is compared with it.
  await page.goto("/scans");
  await expect(page.locator(`a[href="/scans/${id}"]`)).toHaveCount(0);
  expect((await page.goto(`/scans/${id}/compare`))?.status()).toBe(404);
  await page.goto(`/scans/${id}`);
  await expect(page.getByText("This is a retest: the crawl as a visitor, and then only the checks that reported")).toBeVisible();
  await expect(page.getByText("Compared with the scans before:")).toHaveCount(0);
  await page.screenshot({ path: `${SHOTS}/p5-retest-run.png`, fullPage: true });
});

test("a source map that no script names any more is asked for by itself: gone, and then still handed out", async ({ page, context }) => {
  test.setTimeout(30 * 60_000);
  await useProject(context, PROJECT);
  const map = await findingOf(MAP);
  expect(map).not.toBe("");

  // The fixed site: the script names no map, and the file is gone.
  mode = "fixed";
  sent.length = 0;
  const gone = await retest(page, map);
  expect(sent).toContain("GET /assets/app.js.map");
  await expect(lastRetest(page)).toContainText("Looked for and not seen.");
  const asked = await query<{ tool: string }>("select s.tool from scan_step_places p join scan_steps s on s.id = p.step_id where p.scan_id = $1 and p.place = $2", [gone, `localhost:${WHARF}/assets/app.js.map`]);
  expect(asked.map((row) => row.tool)).toContain("config");

  // The script still names no map, but the file is still handed out. A scan would not ask for it. The retest does.
  mode = "unnamed";
  await retest(page, map);
  await expect(lastRetest(page)).toContainText("Seen again: the finding is still there.");
  const [row] = await query<{ description: string }>("select description from findings where id = $1", [map]);
  expect(row?.description).toContain("can be downloaded, though no script of the pages names it any more.");
  await page.screenshot({ path: `${SHOTS}/p5-retest-seen.png`, fullPage: true });
});

test("a finding that a person marked fixed and that the retest sees again is opened again", async ({ page, context }) => {
  test.setTimeout(30 * 60_000);
  await useProject(context, PROJECT);
  const env = await findingOf(ENV);
  await page.goto(`/findings/${env}`);
  await page.getByRole("combobox", { name: "Status" }).click();
  await page.getByRole("option", { name: "Fixed", exact: true }).click();
  await page.getByRole("button", { name: "Save status" }).click();
  await expect(page.getByText("Now: Fixed")).toBeVisible();

  mode = "careless";
  await retest(page, env);
  await expect(lastRetest(page)).toContainText("Seen again: the finding is still there.");
  await expect(page.getByText("Now: New")).toBeVisible();
  expect(await statusOf(env)).toBe("new");
  await expect(page.getByText("Reopened automatically: a scan found it again after it was marked fixed.")).toBeVisible();
  // Both retests of this finding are listed, the newest first.
  await expect(page.getByRole("region", { name: "Retest", exact: true }).getByRole("listitem")).toHaveCount(2);
});

test("a finding that ZAP reported is retested too: the crawl and ZAP, whole", async ({ page, context }) => {
  test.setTimeout(30 * 60_000);
  await useProject(context, PROJECT);
  mode = "careless";
  const rows = await query<{ id: string; tools: string[] }>(
    `select f.id, array_agg(distinct o.tool order by o.tool) as tools from findings f join observations o on o.finding_id = f.id join projects p on p.id = f.project_id
      where p.name = $1 group by f.id having bool_or(o.tool = 'zap') and not bool_or(o.tool <> 'zap') limit 1`,
    [PROJECT],
  );
  expect(rows).toHaveLength(1);
  await page.goto(`/findings/${rows[0]?.id}`);
  const panel = page.getByRole("region", { name: "Retest", exact: true });
  await expect(panel).toContainText("It crawls the target, starting also from the address of this finding, and runs the step zap.");
  const id = await retest(page, rows[0]?.id ?? "");
  expect(await stepsOf(id)).toEqual(["egress-proxy", "httpx", "katana", "zap"]);
  await expect(lastRetest(page)).toContainText("Seen again: the finding is still there.");
  await page.screenshot({ path: `${SHOTS}/p5-retest-zap.png`, fullPage: true });
});

test("a page that nothing links to any more is asked for all the same, because the retest starts there", async ({ page, context }) => {
  test.setTimeout(40 * 60_000);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: "Retest harbour", baseUrl: `http://localhost:${HARBOUR}`, profile: "Standard" });
  linked = true;
  closed = false;
  const first = await startScan(page, "Retest harbour");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 20 * 60_000 });
  const place = `http://localhost:${HARBOUR}/api/customers`;
  const [found] = await query<{ id: string }>("select distinct f.id from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.tool = 'exposure' and f.location->>'value' = $2", [first, place]);
  const finding = found?.id ?? "";
  expect(finding).not.toBe("");

  // The link is gone and the page is open. A scan would not come to it. The retest starts its crawl there.
  linked = false;
  const open = await retest(page, finding);
  expect(await stepsOf(open)).toEqual(["egress-proxy", "httpx", "katana", "exposure"]);
  const there = await query<{ tool: string }>("select s.tool from scan_step_places p join scan_steps s on s.id = p.step_id where p.scan_id = $1 and p.place = $2 order by 1", [open, `localhost:${HARBOUR}/api/customers`]);
  expect(there.map((row) => row.tool)).toContain("katana");
  await expect(lastRetest(page)).toContainText("Seen again: the finding is still there.");

  // The page now asks for a sign-in.
  closed = true;
  await retest(page, finding);
  await expect(lastRetest(page)).toContainText("Looked for and not seen. Whether it is fixed is for a person to say.");

  // No made-up value of a customer is in anything a retest wrote.
  for (const value of openApp.values.slice(0, 10)) {
    const [held] = await query<{ n: string }>(
      `select (select count(*) from observations t where t.scan_id = $1 and t::text like $2) + (select count(*) from scan_step_logs t where t.scan_id = $1 and t::text like $2)
            + (select count(*) from scan_urls t where t.scan_id = $1 and t::text like $2) + (select count(*) from scan_step_places t where t.scan_id = $1 and t::text like $2) as n`,
      [open, `%${value.replace(/[%_\\]/g, "\\$&")}%`],
    );
    expect(Number(held?.n)).toBe(0);
  }
});

test("only one run of a target at a time, and nothing is started for a finding that is not there", async ({ page, context }) => {
  test.setTimeout(20 * 60_000);
  await useProject(context, PROJECT);
  const env = await findingOf(ENV);
  await page.goto(`/findings/${env}`);
  await page.getByRole("button", { name: "Test this finding again" }).click();
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
  const running = page.url().split("/").pop() ?? "";
  // While it runs, no scan of the same target can be started: the button is held. The other target is free.
  await page.goto("/targets");
  await expect(page.getByRole("button", { name: "Scan Retest wharf", exact: true })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Scan Retest harbour", exact: true })).toBeEnabled();
  // And the worker's own rule refuses a second retest.
  await page.goto(`/findings/${await findingOf(MAP)}`);
  await page.getByRole("button", { name: "Test this finding again" }).click({ timeout: 10_000 });
  // The notice is read out too, so its words are on the page twice for a moment.
  await expect(page.getByText("A scan or a retest of this target is already queued or running.").first()).toBeVisible();
  await page.goto(`/scans/${running}`);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 15 * 60_000 });
  const [count] = await query<{ n: string }>("select count(*) as n from scans c join projects p on p.id = c.project_id where p.name = $1 and c.status in ('queued', 'running')", [PROJECT]);
  expect(Number(count?.n)).toBe(0);
  // The page of the targets shows the last scan of the target, not the retest, and the button is free again.
  await page.goto("/targets");
  await expect(page.getByRole("button", { name: "Scan Retest wharf", exact: true })).toBeEnabled();
  const [last] = await query<{ id: string }>("select c.id from scans c join targets t on t.id = c.target_id where t.name = 'Retest wharf' and c.kind = 'scan' order by c.queued_at desc limit 1");
  await expect(page.locator(`a[href="/scans/${last?.id}"]`)).toBeVisible();
  await expect(page.locator(`a[href="/scans/${running}"]`)).toHaveCount(0);
});
