import http from "node:http";
import { expect, test } from "@playwright/test";
import { createPlantedApp } from "../fixtures/planted-app.mjs";
import { createProject, leftovers, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 5, one weakness that several tools report: through the real interface, with the worker and
 * Docker running. The target is the planted app. ZAP, nuclei, httpx and our own checks each say in
 * their own words that other sites can send its cookie along, that its Server header gives the version
 * and that its .git folder can be downloaded.
 */

const PROJECT = "E2E Phase 5 same weakness";
const TARGET = "Planted, said twice";
const PORT = 4437;
const app: http.Server = createPlantedApp(PORT);
// The planted app hands out `.git/config`, which is what nuclei asks for. Our own check asks for `.git/HEAD` only.
const planted = http.createServer((request, response) => {
  if (request.url === "/.git/HEAD") response.writeHead(200, { "content-type": "text/plain" }).end("ref: refs/heads/main\n");
  else app.emit("request", request, response);
});

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  await new Promise<void>((resolve) => planted.listen(PORT, "127.0.0.1", resolve));
});
test.afterAll(() => {
  planted.closeAllConnections();
  planted.close();
});

interface Row extends Record<string, unknown> {
  id: string;
  title: string;
  severity: string;
  status: string;
  rules: string[];
  url: string;
}
const findingsOf = (scanId: string) =>
  query<Row>(
    `select f.id, f.title, f.severity, f.status, f.location->>'value' as url, array_agg(distinct o.rule_id order by o.rule_id) as rules
       from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 group by f.id`,
    [scanId],
  );
const linksOf = (scanId: string) =>
  query<{ behind: string; front: string; about: string }>(
    `select l.finding_id as behind, l.related_finding_id as front, l.about from finding_links l
      where l.kind = 'duplicates' and l.finding_id in (select finding_id from observations where scan_id = $1)`,
    [scanId],
  );
const has = (row: Row, rule: string) => row.rules.some((one) => one === rule || one.startsWith(`${rule}-`));

let scanId = "";

test("a scan joins what several tools said of one weakness, and the list shows it once", async ({ page, context }) => {
  test.setTimeout(40 * 60_000);
  await removeProject(PROJECT);
  await createProject(page, PROJECT);
  await useProject(context, PROJECT);
  await registerTarget(page, { name: TARGET, baseUrl: `http://localhost:${PORT}`, profile: "Standard" });
  scanId = await startScan(page, TARGET);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 35 * 60_000 });
  expect(leftovers()).toBe("");

  const all = await findingsOf(scanId);
  const links = await linksOf(scanId);
  const one = (rule: string) => all.filter((row) => has(row, rule));
  const fronts = (row: Row) => links.filter((link) => link.behind === row.id).map((link) => all.find((each) => each.id === link.front));

  // The cookie that other sites can send along: nuclei names no cookie and stands behind the finding that names it.
  const [nucleiCookie] = one("nuclei:missing-cookie-samesite-strict");
  expect(nucleiCookie).toBeDefined();
  const cookieFronts = fronts(nucleiCookie!);
  expect(cookieFronts.length).toBeGreaterThan(0);
  for (const front of cookieFronts) expect(has(front!, "zap:10054") || has(front!, "headers:cookie-samesite")).toBe(true);
  expect(links.find((link) => link.behind === nucleiCookie!.id)?.about).toBe("a cookie that other sites can send along");
  // The same cookie's other weakness is another finding, and nothing of it is joined to this one.
  for (const other of one("headers:cookie-httponly")) expect(links.some((link) => link.front === other.id || link.behind === other.id)).toBe(false);

  // The Server header: httpx behind ZAP.
  const [httpx] = one("httpx:server-header");
  expect(fronts(httpx!).map((front) => has(front!, "zap:10036"))).toEqual([true]);

  // The .git folder: nuclei behind our own check. The way in through a fault of the paths is another weakness.
  const [git] = one("config:git-folder");
  const [nucleiGit] = one("nuclei:git-config");
  expect(fronts(nucleiGit!).map((front) => front?.id)).toEqual([git!.id]);
  for (const other of one("nuclei:git-config-nginxoffbyslash")) expect(fronts(other)).toEqual([]);

  // Nothing leads that itself stands behind another, nothing is joined across weaknesses, and nothing was removed or changed.
  const behind = new Set(links.map((link) => link.behind));
  for (const link of links) expect(behind.has(link.front)).toBe(false);
  expect(behind.size).toBeGreaterThanOrEqual(3);
  expect(nucleiGit!.severity).toBe("medium");
  expect(nucleiGit!.status).toBe("new");

  // The list of the scan and the list of the project each show the weakness once.
  await page.goto(`/scans/${scanId}`);
  await expect(page.getByRole("link", { name: git!.title, exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: nucleiGit!.title, exact: true })).toHaveCount(0);
  await page.goto("/findings");
  await expect(page.getByRole("link", { name: git!.title, exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: nucleiGit!.title, exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: nucleiCookie!.title, exact: true })).toHaveCount(0);
  await expect(page.locator("ul > li").filter({ has: page.getByRole("link", { name: git!.title, exact: true }) }).getByText("nuclei", { exact: true })).toBeVisible();
  // A filter by the tool still finds the weakness, under the finding in front.
  await page.goto("/findings?tool=nuclei");
  await expect(page.getByRole("link", { name: git!.title, exact: true })).toBeVisible();

  // The finding in front shows what the other tool said, with its own evidence. The other says where it went.
  await page.getByRole("link", { name: git!.title, exact: true }).click();
  await expect(page.getByRole("heading", { name: "The same weakness, as other tools reported it" })).toBeVisible();
  await expect(page.getByText("The same because both are about the .git folder can be downloaded.")).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-5/p5-same-weakness.png", fullPage: true });
  await page.getByRole("link", { name: nucleiGit!.title, exact: true }).click();
  await expect(page.getByText("Another finding says the same weakness (the .git folder can be downloaded) more exactly")).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-5/p5-same-weakness-behind.png", fullPage: true });
});

test("the count of findings leaves out what stands behind another", async ({ page, context }) => {
  await useProject(context, PROJECT);
  const [counted] = await query<{ stored: string; behind: string }>(
    `select (select count(*) from findings f where f.target_id = t.id) as stored,
            (select count(distinct l.finding_id) from finding_links l join findings f on f.id = l.finding_id where f.target_id = t.id and l.kind = 'duplicates') as behind
       from targets t join projects p on p.id = t.project_id where p.name = $1`,
    [PROJECT],
  );
  expect(Number(counted?.behind)).toBeGreaterThanOrEqual(3);
  const shown = Number(counted?.stored) - Number(counted?.behind);
  await page.goto("/findings");
  await expect(page.getByText(`${shown} findings in ${PROJECT}`)).toBeVisible();
  await expect(page.locator("ul > li h3")).toHaveCount(shown);
});

test("a second scan: the same links, none twice", async ({ page, context }) => {
  test.setTimeout(40 * 60_000);
  await useProject(context, PROJECT);
  const before = await linksOf(scanId);
  const again = await startScan(page, TARGET);
  await expect(scanStatus(page)).toContainText("Done", { timeout: 35 * 60_000 });
  const key = (link: { behind: string; front: string }) => `${link.behind}>${link.front}`;
  expect((await linksOf(again)).map(key).sort()).toEqual(before.map(key).sort());
});
