import { expect, test } from "@playwright/test";
import { createSqlApp } from "../fixtures/sql-app.mjs";
import { createProject, leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5, the second method for SQL injection, through the real interface, with the worker and
 * Docker running. The target (tests/fixtures/sql-app.mjs) is a small shop over a real SQLite
 * database. Two of its queries are built from the address. A Deep scan has to find one with ZAP and
 * then prove it with the verification stage: a condition that is always true leaves the page as it
 * was, and one that is never true changes it.
 */

const PROJECT = "E2E Phase 5 verify sql";
const TARGET = "Shop";
const PORT = 4471;
const app = createSqlApp();

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  await new Promise<void>((resolve) => app.server.listen(PORT, "127.0.0.1", resolve));
});
test.afterAll(() => {
  app.server.closeAllConnections();
  app.server.close();
});

interface Row extends Record<string, unknown> {
  id: string;
  title: string;
  verification: string;
  path: string;
  rules: string[];
  said: string | null;
}

test("a Deep scan proves an SQL injection with two conditions, and reads nothing from the database", async ({ page, context }) => {
  test.setTimeout(60 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: TARGET, baseUrl: `http://localhost:${PORT}`, profile: "Deep", confirmDeep: true });
  const scanId = await startScan(page, TARGET);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 50 * 60_000 });
  expect(leftovers()).toBe("");

  const all = await query<Row>(
    `select f.id, f.title, f.verification, regexp_replace(f.location->>'value', '^https?://[^/]+', '') as path,
            array_agg(distinct o.rule_id order by o.rule_id) as rules,
            max(case when o.tool = 'verifier' then o.evidence->>'text' end) as said
       from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 group by f.id`,
    [scanId],
  );
  const injections = all.filter((row) => row.rules.some((rule) => /^zap:400(18|19|20|21|22|24|27)(-\d+)?$/.test(rule)));
  expect(injections.length, JSON.stringify(all.map((row) => [row.title, row.path, row.rules]))).toBeGreaterThan(0);

  // Every one the scanner found in a query of the shop is proven, by the conditions and by nothing else.
  const proven = injections.filter((row) => row.verification === "verified");
  expect(proven.length, JSON.stringify(injections)).toBeGreaterThan(0);
  for (const row of proven) {
    expect(row.path).toMatch(/^\/(products|item)\?/);
    expect(row.rules).toContain("verifier:conditions");
    expect(row.said).toMatch(/^Verified by a second method: the parameter (category|id) is worked out by the database\./);
    expect(row.said).toContain("Signed in: no");
    expect(row.said).toContain("The conditions compare two constants. Nothing was read from a table, and no content of a page was kept.");
    // No row of the shop is in what was kept.
    expect(row.said).not.toMatch(/Assam|Sencha|Arabica/);
  }
  // Nothing is refuted by this method: where it saw no difference it says so and leaves the finding as it was.
  for (const row of injections.filter((one) => one.verification !== "verified")) expect(row.verification, row.path).toBe("unverified");
  // The page that only shows what it was asked is never proven.
  expect(proven.filter((row) => row.path.startsWith("/echo"))).toEqual([]);

  // What the step itself sent: reads only, and two constants. The scanner's own requests are its own.
  const conditions = app.opened.filter((one) => /AND(%20|\+)(%271%27(%3D|=)%27[12]|1(%3D|=)[12])$/.test(one));
  expect(conditions.length).toBeGreaterThanOrEqual(4);
  expect(conditions.every((one) => one.startsWith("GET /"))).toBe(true);
  expect(app.opened.filter((one) => /^(PUT|DELETE|PATCH) /.test(one))).toEqual([]);
  const requests = await proxyRequests(scanId);
  expect(requests.filter((one) => one.decision === "allow" && !(one.host === "localhost" && one.port === PORT))).toEqual([]);

  const [step] = await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'verify'", [scanId]);
  expect(step?.status).toBe("done");

  await page.goto(`/findings/${proven[0]!.id}`);
  await expect(page.getByText("Verified by a second method", { exact: true })).toBeVisible();
  await expect(page.getByText(/Only a database that worked the condition out answers so\./)).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-5/p5-verified-sql.png", fullPage: true });
});
