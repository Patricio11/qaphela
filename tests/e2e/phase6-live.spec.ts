import { expect, test } from "@playwright/test";
import { createFrameworkApp, FRAMEWORK_ANSWERS, LOG_SECRET } from "../fixtures/framework-app.mjs";
import { createProject, leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 6, the live checks of the framework packs, through the real interface, with the worker and
 * Docker running.
 *
 * The projects have no source folder, so a pack is picked by what the running target shows alone.
 *   Heron answers like a Laravel application that was put on a server as it runs on a developer's
 *   computer (framework-app.mjs). Each of the five checks must find its thing, with one read.
 *   Then the application is set up for others, and a retest of one finding says that it is gone.
 *   Egret answers like Next.js, and answers every address with its front page: the check for it is
 *   sent, and nothing may be reported.
 */

const PROJECT = "E2E Phase 6 live checks";
const PORTS = { laravel: 4493, next: 4494 };
const laravel = createFrameworkApp({ kind: "laravel" });
const next = createFrameworkApp({ kind: "nextjs", mode: "every" });

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  await new Promise<void>((resolve) => laravel.server.listen(PORTS.laravel, "127.0.0.1", resolve));
  await new Promise<void>((resolve) => next.server.listen(PORTS.next, "127.0.0.1", resolve));
});
test.afterAll(async () => {
  for (const one of [laravel, next]) {
    one.server.closeAllConnections();
    one.server.close();
  }
  await removeProject(PROJECT);
});

interface Found extends Record<string, unknown> {
  id: string;
  rule: string;
  severity: string;
  confidence: string;
  location: { kind: string; value: string };
}
const foundBy = (scanId: string) =>
  query<Found>("select distinct f.id, o.rule_id as rule, f.severity, f.confidence, f.location from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.tool = 'config' and (o.rule_id like 'config:laravel-%' or o.rule_id like 'config:next-%') order by o.rule_id", [scanId]);
const packsOf = async (scanId: string) => (await query<{ packs: { pack: string; why: string[]; rules?: number; live?: { checks: number; found: number } }[] }>("select summary->'packs' as packs from scans where id = $1", [scanId]))[0]?.packs;

test("a target that answers like a careless Laravel application gets the five checks for Laravel, and each finds its thing", async ({ page, context }) => {
  test.setTimeout(40 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: "Heron", baseUrl: `http://localhost:${PORTS.laravel}`, profile: "Standard" });
  const scanId = await startScan(page, "Heron");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 35 * 60_000 });
  expect(leftovers()).toBe("");

  const found = await foundBy(scanId);
  expect(found.map((one) => one.rule.replace("config:", ""))).toEqual(FRAMEWORK_ANSWERS.laravel);
  for (const one of found) expect(one.confidence).toBe("high");
  // The target is on this computer: a tool for development is Info there, and a file that is handed out is what it is.
  expect(Object.fromEntries(found.map((one) => [one.rule.replace("config:", ""), one.severity]))).toEqual({ "laravel-debug": "info", "laravel-telescope": "info", "laravel-horizon": "info", "laravel-log": "high", "laravel-vendor": "medium" });

  // The pack was picked by the running target alone, and the scan says so. No source was read.
  const packs = await packsOf(scanId);
  expect(packs).toHaveLength(1);
  expect(packs?.[0]).toMatchObject({ pack: "laravel", live: { checks: 5, found: 5 } });
  expect(packs?.[0]?.rules).toBeUndefined();
  expect(packs?.[0]?.why.join(" ")).toContain("laravel_session");
  const step = (await query<{ summary: string }>("select summary from scan_steps where scan_id = $1 and tool = 'config'", [scanId]))[0];
  expect(step?.summary).toContain("Asked for what Laravel can hand out when it is set up for development, with 5 reads.");
  await page.goto(`/scans/${scanId}`);
  await expect(page.getByRole("list", { name: "Framework checks that ran" }).getByRole("listitem")).toHaveText([/^The 5 checks for Laravel asked the running target, and 5 found what they look for\. They ran because: /]);
  await page.screenshot({ path: "screenshots/phase-6/p6-live-scan.png", fullPage: true });

  // Each was one read, through the proxy, and nothing but reads reached the application.
  const requests = (await proxyRequests(scanId)).filter((one) => one.decision === "allow");
  for (const path of ["/_ignition/health-check", "/telescope", "/horizon", "/storage/logs/laravel.log", "/vendor/composer/installed.json"]) expect(requests.filter((one) => one.path === path && one.method === "GET").length, path).toBeGreaterThan(0);
  expect(laravel.opened.filter((one) => !/^(GET|HEAD|OPTIONS) /.test(one))).toEqual([]);

  // Of the log nothing was kept: the made-up value in it is in no table of the scan.
  const kept = await query<{ n: string }>(
    `select (select count(*) from findings t where t.last_seen_scan_id = $1 and t::text like $2)
          + (select count(*) from observations t where t.scan_id = $1 and t::text like $2)
          + (select count(*) from scan_step_logs t where t.scan_id = $1 and t::text like $2)
          + (select count(*) from scan_steps t where t.scan_id = $1 and t::text like $2)
          + (select count(*) from scans t where t.id = $1 and t::text like $2) as n`,
    [scanId, `%${LOG_SECRET}%`],
  );
  expect(Number(kept[0]?.n)).toBe(0);

  // nuclei has a template for the debug mode too. The two are one weakness: nuclei's finding stands behind ours, and the list shows it once.
  const same = await query<{ behind: string; front: string }>(
    "select (select min(o.rule_id) from observations o where o.finding_id = l.finding_id) as behind, (select min(o.rule_id) from observations o where o.finding_id = l.related_finding_id) as front from finding_links l join projects p on p.id = l.project_id where p.name = $1 and l.kind = 'duplicates'",
    [PROJECT],
  );
  expect(same).toContainEqual({ behind: "nuclei:laravel-debug-enabled", front: "config:laravel-debug" });

  const telescope = found.find((one) => one.rule === "config:laravel-telescope");
  await page.goto(`/findings/${telescope?.id}`);
  await expect(page.getByText("Laravel Telescope is open to visitors").first()).toBeVisible();
  await expect(page.getByText(/asked for one address that only Laravel has, because the scan saw that the target is built on it/)).toBeVisible();
  await expect(page.getByText(/Lowered to Info: the target is on a local address/).first()).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-6/p6-live-finding.png", fullPage: true });
});

test("a retest says when the application no longer hands the thing out", async ({ page, context }) => {
  test.setTimeout(20 * 60_000);
  await useProject(context, PROJECT);
  const [last] = await query<{ id: string }>("select s.id from scans s join projects p on p.id = s.project_id where p.name = $1 and s.kind = 'scan' order by s.queued_at desc limit 1", [PROJECT]);
  const finding = (await foundBy(last?.id ?? "")).find((one) => one.rule === "config:laravel-log");
  laravel.set("closed");
  await page.goto(`/findings/${finding?.id}`);
  const panel = page.getByRole("region", { name: "Retest", exact: true });
  await panel.getByRole("button", { name: "Test this finding again" }).click();
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 15 * 60_000 });
  await page.goto(`/findings/${finding?.id}`);
  await expect(panel.getByRole("listitem").first()).toContainText("Looked for and not seen. Whether it is fixed is for a person to say.");
  expect(leftovers()).toBe("");
});

test("a Next.js target that answers every address with its front page gets its check, and nothing is reported", async ({ page, context }) => {
  test.setTimeout(40 * 60_000);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: "Egret", baseUrl: `http://localhost:${PORTS.next}`, profile: "Standard" });
  const scanId = await startScan(page, "Egret");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 35 * 60_000 });
  expect(leftovers()).toBe("");

  expect(await foundBy(scanId)).toEqual([]);
  const packs = await packsOf(scanId);
  expect(packs?.map((one) => [one.pack, one.live])).toEqual([["nextjs", { checks: 1, found: 0 }]]);
  expect(next.opened).toContain("GET /_next/static/development/_buildManifest.js");
  // The checks for Laravel were not sent by this step: nothing showed a sign of it. (nuclei asks for such addresses by templates of its own.)
  const log = (await query<{ line: string }>("select l.line from scan_step_logs l join scan_steps s on s.id = l.step_id where s.scan_id = $1 and s.tool = 'config'", [scanId])).map((one) => one.line).join("\n");
  expect(log).toContain("The checks for Next.js ran too, 1 check: ");
  expect(log).not.toContain("The checks for Laravel");
  expect(next.opened).not.toContain("GET /vendor/composer/installed.json");
  expect(next.opened).not.toContain("GET /telescope");
  await page.goto(`/scans/${scanId}`);
  await expect(page.getByRole("list", { name: "Framework checks that ran" }).getByRole("listitem")).toHaveText([/^The 1 check for Next\.js asked the running target, and none found what they look for\./]);
});
