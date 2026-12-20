import { expect, test } from "@playwright/test";
import { createDocsApp } from "../fixtures/docs-app.mjs";
import { createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5, API documentation pages, through the real interface, with the worker and Docker running.
 *
 * Three small APIs (tests/fixtures/docs-app.mjs) with no specification file at a usual path. The
 * first carries its specification in a script of its Swagger UI page, as Juice Shop does. The second
 * names it on the page, at an address of its own. The third has a documentation page and no
 * specification at all. Before this was built, the API test was skipped on all three.
 */

const PROJECT = "E2E Phase 5 api docs";
const APPS = { script: { port: 4466, app: createDocsApp("script"), name: "In a script" }, link: { port: 4467, app: createDocsApp("link"), name: "Named on the page" }, none: { port: 4468, app: createDocsApp("none"), name: "No specification" } };

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  for (const one of Object.values(APPS)) await new Promise<void>((resolve) => one.app.server.listen(one.port, "127.0.0.1", resolve));
});
test.beforeEach(async ({ context }) => useProject(context, PROJECT));
test.afterAll(() => {
  for (const one of Object.values(APPS)) {
    one.app.server.closeAllConnections();
    one.app.server.close();
  }
});

const apiStep = async (scanId: string) => (await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'schemathesis'", [scanId]))[0];
const logOf = async (scanId: string) => (await query<{ line: string }>("select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id where s.scan_id = $1 and s.tool = 'schemathesis' order by l.id", [scanId])).map((row) => row.line).join("\n");
const apiFindings = (scanId: string) => query<{ title: string; url: string }>("select distinct f.title, f.location->>'value' as url from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.tool = 'schemathesis' order by 1", [scanId]);

async function scan(page: import("@playwright/test").Page, which: keyof typeof APPS): Promise<string> {
  const one = APPS[which];
  await registerTarget(page, { name: one.name, baseUrl: `http://localhost:${one.port}`, profile: "Standard" });
  one.app.opened.length = 0;
  const scanId = await startScan(page, one.name);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 25 * 60_000 });
  expect(leftovers()).toBe("");
  // Nothing but reads reached the app, whatever the specification offers.
  expect(one.app.opened.filter((line) => !/^(GET|HEAD|OPTIONS) /.test(line))).toEqual([]);
  return scanId;
}

test("a specification in a script of the documentation page is read out, and its GET operations are tested under its base path", async ({ page, context }) => {
  test.setTimeout(40 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await useProject(context, PROJECT);
  const scanId = await scan(page, "script");
  const step = await apiStep(scanId);
  expect(step?.status).toBe("done");
  expect(step?.summary).toMatch(/^1 GET operation tested with \d+ generated requests?\./);
  expect(await logOf(scanId)).toContain(`Specification read out of http://localhost:${APPS.script.port}/api-docs/swagger-ui-init.js, a script of the documentation page http://localhost:${APPS.script.port}/api-docs`);
  expect(await logOf(scanId)).toContain(`Its paths are tested under http://localhost:${APPS.script.port}/b2b/v2.`);
  // The requests went under the base path, and the planted error was found there.
  expect(APPS.script.app.opened.some((line) => /^GET \/b2b\/v2\/items\/\d+/.test(line))).toBe(true);
  const found = await apiFindings(scanId);
  expect(found.some((one) => one.url === `http://localhost:${APPS.script.port}/b2b/v2/items/{id}`)).toBe(true);
  // The operation that writes was never sent.
  expect(APPS.script.app.opened.some((line) => line.includes("/orders"))).toBe(false);
  await page.screenshot({ path: "screenshots/phase-5/p5-api-docs.png", fullPage: true });
});

test("a specification that the page names at an address of its own is found there", async ({ page }) => {
  test.setTimeout(40 * 60_000);
  const scanId = await scan(page, "link");
  const step = await apiStep(scanId);
  expect(step?.status).toBe("done");
  expect(step?.summary).toMatch(/^1 GET operation tested/);
  expect(await logOf(scanId)).toContain(`Specification found at http://localhost:${APPS.link.port}/definitions/main, which the documentation page http://localhost:${APPS.link.port}/docs names.`);
  expect(APPS.link.app.opened.some((line) => /^GET \/v1\/items\/\d+/.test(line))).toBe(true);
  expect((await apiFindings(scanId)).length).toBeGreaterThan(0);
});

test("a documentation page without a specification: the step says where it looked, and does not run", async ({ page }) => {
  test.setTimeout(40 * 60_000);
  const scanId = await scan(page, "none");
  const step = await apiStep(scanId);
  expect(step?.status).toBe("skipped");
  expect(step?.summary).toBe("Not run: no OpenAPI specification was found on the target. The crawl, the usual paths and the pages that show an API were checked.");
  expect(APPS.none.app.opened).toContain("GET /docs");
});
