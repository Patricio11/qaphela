import { expect, test } from "@playwright/test";
import { createExposureApp } from "../fixtures/exposure-app.mjs";
import { createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 4A, what a visitor who is not signed in is handed, through the real interface, with the worker
 * and Docker running. Two copies of one small site with made-up people: an open one and a fixed one
 * (tests/fixtures/exposure-app.mjs).
 */

const PROJECT = "E2E Phase 4A exposure";
const open = createExposureApp("open");
const fixed = createExposureApp("fixed");
const [OPEN, FIXED] = [4435, 4436];

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  await new Promise<void>((resolve) => open.server.listen(OPEN, "127.0.0.1", resolve));
  await new Promise<void>((resolve) => fixed.server.listen(FIXED, "127.0.0.1", resolve));
});
test.afterAll(() => {
  for (const one of [open, fixed]) {
    one.server.closeAllConnections();
    one.server.close();
  }
});

const stepOf = (scanId: string) => query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'exposure'", [scanId]);
const foundBy = (scanId: string) =>
  query<{ url: string; severity: string; confidence: string }>(
    "select f.location->>'value' as url, f.severity, f.confidence from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.tool = 'exposure' order by 1",
    [scanId],
  );
const targetOf = async (scanId: string) => (await query<{ id: string }>("select target_id as id from scans where id = $1", [scanId]))[0]?.id;
/** In how many rows that a scan wrote a text stands. */
const rowsWith = async (scanId: string, value: string) => {
  const rows = await query<{ n: string }>(
    `select (select count(*) from findings t where t.last_seen_scan_id = $1 and t::text like $2)
          + (select count(*) from observations t where t.scan_id = $1 and t::text like $2)
          + (select count(*) from scan_step_logs t where t.scan_id = $1 and t::text like $2)
          + (select count(*) from scan_steps t where t.scan_id = $1 and t::text like $2)
          + (select count(*) from scan_urls t where t.scan_id = $1 and t::text like $2)
          + (select count(*) from access_routes t where t.scan_id = $1 and t::text like $2)
          + (select count(*) from exchanges t where t.scan_id = $1 and t::text like $2) as n`,
    [scanId, `%${value.replace(/[%_\\]/g, "\\$&")}%`],
  );
  return Number(rows[0]?.n);
};

test("the open copy: five routes are found, nobody has decided, and no value of a customer is kept anywhere", async ({ page, context }) => {
  test.setTimeout(40 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: "Open harbour", baseUrl: `http://localhost:${OPEN}`, profile: "Standard" });
  const id = await startScan(page, "Open harbour");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 35 * 60_000 });
  expect(leftovers()).toBe("");

  const [step] = await stepOf(id);
  expect(step?.status).toBe("done");
  expect(step?.summary).toMatch(/^Looked at what \d+ routes that a visitor reached in the crawl hand somebody who is not signed in, with \d+ reads\. 5 observation\(s\): 5 new finding\(s\), 0 seen before\. 5 routes wait for a decision in the access table: is a visitor meant to have this\?$/);

  const base = `http://localhost:${OPEN}`;
  expect(await foundBy(id)).toEqual([
    { url: `${base}/api/customers`, severity: "high", confidence: "low" },
    { url: `${base}/api/customers/2`, severity: "high", confidence: "low" },
    { url: `${base}/api/staff`, severity: "medium", confidence: "low" },
    { url: `${base}/debug/status`, severity: "high", confidence: "low" },
    { url: `${base}/export/orders`, severity: "high", confidence: "low" },
  ]);

  // No made-up value of a customer is in any row the scan wrote: not in a finding, not in a stored answer.
  for (const value of open.values) expect(await rowsWith(id, value), value).toBe(0);
  // The names of the fields are in the finding, and the scan did keep the answer, without the values.
  const [customers] = await query<{ evidence: string }>("select o.evidence::text as evidence from observations o join findings f on f.id = o.finding_id where o.scan_id = $1 and o.tool = 'exposure' and f.location->>'value' = $2", [id, `${base}/api/customers`]);
  expect(customers?.evidence).toContain("South African identity numbers: in the fields id_number");
  expect(customers?.evidence).toContain("Values: not kept");
  const kept = await query<{ body: string }>("select response_body as body from exchanges where scan_id = $1 and url = $2 and response_body is not null limit 1", [id, `${base}/api/customers`]);
  expect(kept[0]?.body).toContain('"name":"Thandi Mokoena","email":"****@harbour.example","phone":"****","id_number":"****"');

  // Only reads.
  expect(open.opened.filter((one) => !/^(GET|HEAD|OPTIONS) /.test(one))).toEqual([]);

  // The access table has a line for each route, and asks.
  await page.goto(`/targets/${await targetOf(id)}/access`);
  const row = (route: string) => page.getByRole("row").filter({ has: page.getByText(route, { exact: true }) });
  await expect(row("/api/customers")).toContainText("The answer holds 5 South African identity numbers");
  await expect(row("/api/staff")).toContainText("The answer holds 3 email addresses.");
  await page.screenshot({ path: "screenshots/phase-4/p4a-exposure-access.png", fullPage: true });

  // A person says: the customers are not for a visitor, the staff list is.
  const dialog = page.getByRole("dialog");
  await row("/api/customers").getByRole("button", { name: /Decide/ }).click();
  await dialog.getByRole("combobox", { name: "Signed out" }).click();
  await page.getByRole("option", { name: "Refuse" }).click();
  await dialog.getByRole("button", { name: "Save decision" }).click();
  await expect(dialog).toBeHidden();
  await expect(row("/api/customers")).toContainText("Decided: refuse");
  await row("/api/staff").getByRole("button", { name: /Decide/ }).click();
  await dialog.getByRole("combobox", { name: "Signed out" }).click();
  await page.getByRole("option", { name: "Allow", exact: true }).click();
  await dialog.getByRole("button", { name: "Save decision" }).click();
  await expect(dialog).toBeHidden();
  await expect(row("/api/staff")).toContainText("Decided: allow");

  await page.goto("/findings");
  await page.getByRole("link", { name: /A visitor who is not signed in is handed financial and personal information/ }).first().click();
  await expect(page.getByText("The values were counted and not kept, and none was used.")).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-4/p4a-exposure-finding.png", fullPage: true });
});

test("the open copy again, after the decisions: the customers are sure, the staff list is no finding", async ({ page, context }) => {
  test.setTimeout(30 * 60_000);
  await useProject(context, PROJECT);
  const id = await startScan(page, "Open harbour");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 25 * 60_000 });
  const [step] = await stepOf(id);
  expect(step?.summary).toMatch(/4 observation\(s\): 0 new finding\(s\), 4 seen before\. 3 routes wait for a decision in the access table: is a visitor meant to have this\? More is in the log\.$/);
  const base = `http://localhost:${OPEN}`;
  expect(await foundBy(id)).toEqual([
    { url: `${base}/api/customers`, severity: "high", confidence: "high" },
    { url: `${base}/api/customers/2`, severity: "high", confidence: "low" },
    { url: `${base}/debug/status`, severity: "high", confidence: "low" },
    { url: `${base}/export/orders`, severity: "high", confidence: "low" },
  ]);
  const log = await query<{ n: number }>("select count(*)::int as n from scan_step_logs where scan_id = $1 and line like '%a person has said that a visitor may open it: /api/staff. No finding.%'", [id]);
  expect(log[0]?.n).toBe(1);
  for (const value of open.values) expect(await rowsWith(id, value), value).toBe(0);
  expect(leftovers()).toBe("");
});

test("the fixed copy: only the list that is public on purpose is asked about", async ({ page, context }) => {
  test.setTimeout(30 * 60_000);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: "Fixed harbour", baseUrl: `http://localhost:${FIXED}`, profile: "Standard" });
  const id = await startScan(page, "Fixed harbour");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 25 * 60_000 });
  const [step] = await stepOf(id);
  expect(step?.status).toBe("done");
  expect(await foundBy(id)).toEqual([{ url: `http://localhost:${FIXED}/api/staff`, severity: "medium", confidence: "low" }]);
  expect(leftovers()).toBe("");
});
