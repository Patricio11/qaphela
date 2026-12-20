import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { createSqlApp } from "../fixtures/sql-app.mjs";
import { VULNERABLE_ADVISORIES, VULNERABLE_CHECKS, VULNERABLE_KEY_FILE, VULNERABLE_PAIR, VULNERABLE_ROUTES, VULNERABLE_SAST, writeVulnerableRepo } from "../fixtures/vulnerable-repo.mjs";
import { leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 4, the known-answer target, through the real interface, with the worker and Docker running.
 *
 * One source folder holds everything that is planted (vulnerable-repo.mjs), and the small shop runs
 * beside it (sql-app.mjs). One Deep scan must find each answer: every mistake of the source rules and
 * nothing in a safe file, every advisory, the key that only the history holds, and the one pair of
 * the source and the running shop. And its page must say to which routes of the source a request went.
 *
 * It needs the internet once a day, for the databases of advisories.
 */

const PROJECT = "E2E Phase 4B known answers";
const TARGET = "Shop";
const PORT = 4483;
const app = createSqlApp();
let planted = { root: "", key: "", firstCommit: "" };

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  planted = writeVulnerableRepo(mkdtempSync(path.join(tmpdir(), "qaphela-known-")));
  await new Promise<void>((resolve) => app.server.listen(PORT, "127.0.0.1", resolve));
});
test.afterAll(async () => {
  app.server.closeAllConnections();
  app.server.close();
  rmSync(planted.root, { recursive: true, force: true });
  await removeProject(PROJECT);
});

interface Row extends Record<string, unknown> {
  id: string;
  title: string;
  cwe: string | null;
  place: string;
  line: number | null;
  tools: string[];
  rules: string[];
}

test("one scan of the known-answer target finds each planted answer", async ({ page, context }) => {
  test.setTimeout(70 * 60_000);
  await removeProject(PROJECT);
  await page.goto("/projects");
  await page.getByRole("button", { name: "New project" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill(PROJECT);
  await dialog.locator("[name=repoPath]").fill(planted.root);
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(dialog).toBeHidden();
  await useProject(context, PROJECT);
  await registerTarget(page, { name: TARGET, baseUrl: `http://localhost:${PORT}`, profile: "Deep", confirmDeep: true });
  const scanId = await startScan(page, TARGET);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 60 * 60_000 });
  expect(leftovers()).toBe("");

  const all = await query<Row>(
    `select f.id, f.title, f.cwe, regexp_replace(f.location->>'value', '^https?://[^/]+', '') as place, (f.location->>'line')::int as line,
            array_agg(distinct o.tool order by o.tool) as tools, array_agg(distinct o.rule_id order by o.rule_id) as rules
       from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 group by f.id`,
    [scanId],
  );

  // The source rules: every planted mistake at its line, and nothing else, so nothing in a safe file or in other people's code.
  const fromRules = all.filter((row) => row.tools.includes("opengrep"));
  const said = fromRules.map((row) => `${row.rules.find((rule) => rule.startsWith("opengrep:"))?.slice(9)} ${row.place}:${row.line}`).sort();
  expect(said).toEqual(VULNERABLE_SAST.map((one) => `${one.rule} ${one.file}:${one.line}`).sort());

  // The packages: every advisory, by both tools as one finding, and the checks of the Dockerfile.
  for (const [name, advisories] of Object.entries(VULNERABLE_ADVISORIES)) {
    for (const advisory of advisories) {
      expect(all.filter((row) => row.title === `${name}: ${advisory}`).map((row) => row.tools), `${name}: ${advisory}`).toEqual([["osv-scanner", "trivy"]]);
    }
  }
  const rules = all.flatMap((row) => row.rules);
  for (const check of VULNERABLE_CHECKS) expect(rules).toContain(`trivy:${check}`);

  // The key: only the history holds it. The finding names the file, the line and the commit, and no table holds the key.
  const secrets = await query<{ title: string; location: { value: string; line?: number }; description: string }>(
    "select distinct f.title, f.location, f.description from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.tool = 'gitleaks'",
    [scanId],
  );
  expect(secrets.map((one) => [one.title, one.location.value, one.location.line])).toEqual([[`Secret in the source: stripe-access-token in ${VULNERABLE_KEY_FILE.file}`, VULNERABLE_KEY_FILE.file, VULNERABLE_KEY_FILE.line]]);
  expect(secrets[0]?.description).toContain(`by commit ${planted.firstCommit.slice(0, 12)} of `);
  const part = `%${planted.key.slice(8, 28)}%`;
  const kept = await query<{ n: string }>(
    `select (select count(*) from findings t where t.last_seen_scan_id = $1 and t::text like $2)
          + (select count(*) from observations t where t.scan_id = $1 and t::text like $2)
          + (select count(*) from scan_step_logs t where t.scan_id = $1 and t::text like $2)
          + (select count(*) from scan_steps t where t.scan_id = $1 and t::text like $2)
          + (select count(*) from scans t where t.id = $1 and t::text like $2) as n`,
    [scanId, part],
  );
  expect(Number(kept[0]?.n)).toBe(0);

  // The pair: the code of /products stands behind what was found at /products, and no other pair exists.
  const links = await query<{ behind: string; front: string; about: string }>("select l.finding_id as behind, l.related_finding_id as front, l.about from finding_links l join projects p on p.id = l.project_id where p.name = $1 and l.kind = 'correlates'", [PROJECT]);
  expect(links.length).toBeGreaterThan(0);
  const code = fromRules.find((row) => row.place === VULNERABLE_PAIR.file) as Row;
  for (const link of links) {
    expect(link.behind).toBe(code.id);
    expect(link.about).toBe(`the code of the route ${VULNERABLE_PAIR.route}, which is in ${VULNERABLE_PAIR.file}`);
    const front = all.find((row) => row.id === link.front);
    expect(front?.cwe).toBe(VULNERABLE_PAIR.cwe);
    expect(front?.place).toMatch(/^\/products/);
  }
  await page.goto(`/findings/${links[0]?.front}`);
  await expect(page.getByText("High. The source rules found the code of this mistake in the file that serves this address")).toBeVisible();
  await expect(page.getByText("db.query(").first()).toBeVisible();

  // Routes in the source against routes tested, as the proxy's own record has it.
  const sent = (await proxyRequests(scanId)).filter((one) => one.decision === "allow").map((one) => (one.path ?? "").split("?")[0]);
  const asked = VULNERABLE_ROUTES.filter((route) => sent.includes(route));
  const never = VULNERABLE_ROUTES.filter((route) => !sent.includes(route));
  expect(asked).toEqual(expect.arrayContaining(["/item", "/products"]));
  const stored = await query<{ tested: { routes: number; asked: number; never: { template: string; refused: boolean }[] } }>("select summary->'source'->'tested' as tested from scans where id = $1", [scanId]);
  expect(stored[0]?.tested.routes).toBe(VULNERABLE_ROUTES.length);
  expect(stored[0]?.tested.asked).toBe(asked.length);
  expect(stored[0]?.tested.never.map((one) => one.template)).toEqual(never);
  // The route that nothing links to, and whose name says that it does something, was not opened.
  expect(never).toEqual(["/jobs/run"]);
  expect(app.opened.filter((one) => one.includes("/jobs/run"))).toEqual([]);
  await page.goto(`/scans/${scanId}`);
  await expect(page.getByText(`A request of this scan went to ${asked.length} of the ${VULNERABLE_ROUTES.length} routes in the source.`, { exact: false })).toBeVisible();
  await expect(page.getByRole("list", { name: "Routes in the source that were not tested" }).getByRole("listitem")).toHaveText([/^\/jobs\/run/]);
  await page.screenshot({ path: "screenshots/phase-4/p4b-known-answers.png", fullPage: true });
});
