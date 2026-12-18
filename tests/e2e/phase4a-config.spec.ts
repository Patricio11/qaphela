import { expect, test } from "@playwright/test";
import { createConfigApp, ENV_NAMES } from "../fixtures/config-app.mjs";
import { createProject, leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 4A, our own checks of how the target is set up, through the real interface, with the worker
 * and Docker running. Two copies of one small site: a careless one and a fixed one
 * (tests/fixtures/config-app.mjs).
 */

const PROJECT = "E2E Phase 4A config";
const careless = createConfigApp("careless");
const fixed = createConfigApp("fixed");
const [CARELESS, FIXED] = [4433, 4434];

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  await new Promise<void>((resolve) => careless.server.listen(CARELESS, "127.0.0.1", resolve));
  await new Promise<void>((resolve) => fixed.server.listen(FIXED, "127.0.0.1", resolve));
});
test.afterAll(() => {
  for (const one of [careless, fixed]) {
    one.server.closeAllConnections();
    one.server.close();
  }
});

const stepOf = (scanId: string) => query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'config'", [scanId]);
const foundBy = (scanId: string) =>
  query<{ rule: string; title: string; severity: string; url: string }>("select distinct o.rule_id as rule, f.title, f.severity, f.location->>'value' as url from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.tool = 'config' order by o.rule_id", [scanId]);

test("the careless copy: all five are found, and no value of its settings is kept anywhere", async ({ page, context }) => {
  test.setTimeout(40 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: "Careless wharf", baseUrl: `http://localhost:${CARELESS}`, profile: "Standard" });
  const id = await startScan(page, "Careless wharf");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 35 * 60_000 });
  expect(leftovers()).toBe("");

  const [step] = await stepOf(id);
  expect(step?.status).toBe("done");
  expect(step?.summary).toMatch(/^Asked for files and folders that a server should not hand out, for error pages and for source maps, with \d+ reads\. 5 observation\(s\): 5 new finding\(s\), 0 seen before\.$/);

  const base = `http://localhost:${CARELESS}`;
  // The site is on a local address, so what a development copy shows on purpose is Info.
  expect(await foundBy(id)).toEqual([
    { rule: "config:directory-listing", title: "A folder lists its files", severity: "medium", url: `${base}/assets/` },
    { rule: "config:env-file", title: "A file of settings can be downloaded: .env", severity: "high", url: `${base}/.env` },
    { rule: "config:git-folder", title: "The .git folder of the source can be downloaded", severity: "high", url: `${base}/.git/HEAD` },
    { rule: "config:source-map", title: "The source maps of the scripts are public", severity: "info", url: `${base}/assets/app.js.map` },
    { rule: "config:verbose-error", title: "An error page shows how the application is built", severity: "info", url: `${base}/` },
  ]);

  // No value of the file of settings is in any row the scan wrote. The names are.
  for (const value of Object.values(careless.values)) {
    const rows = await query<{ n: string }>(
      `select (select count(*) from findings t where t.last_seen_scan_id = $1 and t::text like $2)
            + (select count(*) from observations t where t.scan_id = $1 and t::text like $2)
            + (select count(*) from scan_step_logs t where t.scan_id = $1 and t::text like $2)
            + (select count(*) from scan_steps t where t.scan_id = $1 and t::text like $2)
            + (select count(*) from scan_urls t where t.scan_id = $1 and t::text like $2)
            + (select count(*) from exchanges t where t.scan_id = $1 and t::text like $2) as n`,
      [id, `%${value}%`],
    );
    expect(Number(rows[0]?.n)).toBe(0);
  }
  const [env] = await query<{ description: string }>("select f.description from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.rule_id = 'config:env-file'", [id]);
  for (const name of ENV_NAMES) expect(env?.description).toContain(name);

  // Only reads, through the proxy, and one file of the .git folder.
  expect(careless.opened.filter((one) => !/^(GET|HEAD|OPTIONS) /.test(one))).toEqual([]);
  const requests = await proxyRequests(id);
  expect(requests.filter((one) => one.path === "/.git/HEAD" && one.decision === "allow").length).toBeGreaterThan(0);

  await page.goto("/findings");
  await page.getByRole("link", { name: "A file of settings can be downloaded: .env" }).click();
  await expect(page.getByText("Qaphela kept the names of the settings and no value, and tried none.")).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-4/p4a-env-file.png", fullPage: true });
});

test("the fixed copy: the same step finds nothing", async ({ page, context }) => {
  test.setTimeout(30 * 60_000);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: "Fixed wharf", baseUrl: `http://localhost:${FIXED}`, profile: "Standard" });
  const id = await startScan(page, "Fixed wharf");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 25 * 60_000 });
  const [step] = await stepOf(id);
  expect(step?.status).toBe("done");
  expect(step?.summary).toMatch(/with \d+ reads\. 0 observation\(s\): 0 new finding\(s\), 0 seen before\.$/);
  expect(await foundBy(id)).toEqual([]);
  expect(fixed.opened.some((one) => one === "GET /.git/HEAD")).toBe(true);
  expect(fixed.opened.some((one) => one === "GET /.env.bak")).toBe(true);
  expect(leftovers()).toBe("");
});

test("the careless copy again: the same five findings, none of them new", async ({ page, context }) => {
  test.setTimeout(30 * 60_000);
  await useProject(context, PROJECT);
  const id = await startScan(page, "Careless wharf");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 25 * 60_000 });
  expect((await stepOf(id))[0]?.summary).toMatch(/5 observation\(s\): 0 new finding\(s\), 5 seen before\.$/);
});
