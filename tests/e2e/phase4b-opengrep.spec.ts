import http from "node:http";
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { PLANTED_SAST, writeSastRepo } from "../fixtures/sast-repo.mjs";
import { leftovers, proxyRequests, query, registerTarget, removeProject, scanStatus, startScan, useProject } from "./helpers";

/**
 * Phase 4B, the source rules, through the real interface, with the worker and Docker running.
 *
 * The project's source folder is the planted one (tests/fixtures/sast-repo.mjs): every mistake once, and
 * beside each the same code written the safe way. A scan must find every planted mistake and nothing
 * else. Then one mistake is repaired in the folder, and a retest, which reads the source alone, says so.
 */

const PROJECT = "E2E Phase 4B source rules";
const PORT = 4481;
const app = http.createServer((req, res) => {
  if ((req.url ?? "/").split("?")[0] === "/") return void res.writeHead(200, { "content-type": "text/html" }).end("<title>Mole</title><h1>Mole</h1>");
  res.writeHead(404, { "content-type": "text/plain" }).end("Not found");
});
let repo = "";

test.describe.configure({ mode: "serial" });
test.beforeAll(async () => {
  repo = writeSastRepo(mkdtempSync(path.join(tmpdir(), "qaphela-sast-")));
  await new Promise<void>((resolve) => app.listen(PORT, "127.0.0.1", resolve));
});
test.afterAll(async () => {
  app.closeAllConnections();
  app.close();
  rmSync(repo, { recursive: true, force: true });
  await removeProject(PROJECT);
});

const stepOf = async (scanId: string) => (await query<{ status: string; summary: string }>("select status, summary from scan_steps where scan_id = $1 and tool = 'opengrep'", [scanId]))[0];
const foundBy = (scanId: string) =>
  query<{ id: string; rule: string; severity: string; confidence: string; verification: string; location: { kind: string; value: string; line?: number } }>(
    "select distinct f.id, o.rule_id as rule, f.severity, f.confidence, f.verification, f.location from findings f join observations o on o.finding_id = f.id where o.scan_id = $1 and o.tool = 'opengrep' order by o.rule_id",
    [scanId],
  );

test("a Standard scan finds every planted mistake in the source, and nothing in the safe files or in other people's code", async ({ page, context }) => {
  test.setTimeout(40 * 60_000);
  await removeProject(PROJECT);
  await page.goto("/projects");
  await page.getByRole("button", { name: "New project" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill(PROJECT);
  await dialog.locator("[name=repoPath]").fill(repo);
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(dialog).toBeHidden();
  await useProject(context, PROJECT);
  await registerTarget(page, { name: "Mole", baseUrl: `http://localhost:${PORT}`, profile: "Standard" });

  const scanId = await startScan(page, "Mole");
  await expect(scanStatus(page)).toContainText("Done", { timeout: 35 * 60_000 });
  expect(leftovers()).toBe("");

  const step = await stepOf(scanId);
  expect(step?.status, step?.summary).toBe("done");
  expect(step?.summary).toContain(`Read ${PLANTED_SAST.length * 2} files of the source with Qaphela's own rules for JavaScript, TypeScript and PHP: ${PLANTED_SAST.length} places found.`);
  const found = await foundBy(scanId);
  expect(found.map((one) => ({ rule: one.rule.replace("opengrep:", ""), file: one.location.value, line: one.location.line })).sort((a, b) => a.rule.localeCompare(b.rule))).toEqual([...PLANTED_SAST].sort((a, b) => a.rule.localeCompare(b.rule)));
  // Nothing asked the running target, so nothing is called verified, and the confidence is medium.
  for (const one of found) expect(one).toMatchObject({ confidence: "medium", verification: "unverified" });
  expect(found.find((one) => one.rule === "opengrep:js-sql-from-request")?.severity).toBe("high");
  expect(found.find((one) => one.rule === "opengrep:js-redirect-from-request")?.severity).toBe("medium");

  // The page of a finding shows the code, says how it was found, and how to repair it.
  const sql = found.find((one) => one.rule === "opengrep:php-sql-from-request");
  await page.goto(`/findings/${sql?.id}`);
  await expect(page.getByText("A value from the request is built into the text of a database query: public/find.php").first()).toBeVisible();
  await expect(page.getByText("mysqli_query($link,").first()).toBeVisible();
  await expect(page.getByText(/Opengrep read the project's source as text with Qaphela's own rule php-sql-from-request/)).toBeVisible();
  await expect(page.getByText(/Use a prepared statement and bind the value/).first()).toBeVisible();
  await page.screenshot({ path: "screenshots/phase-4/p4b-source-finding.png", fullPage: true });
});

test("a retest of such a finding reads the source alone, and says when the mistake is gone", async ({ page, context }) => {
  test.setTimeout(15 * 60_000);
  await useProject(context, PROJECT);
  const [last] = await query<{ id: string }>("select s.id from scans s join projects p on p.id = s.project_id where p.name = $1 and s.kind = 'scan' order by s.queued_at desc limit 1", [PROJECT]);
  const finding = (await foundBy(last?.id ?? "")).find((one) => one.rule === "opengrep:js-sql-from-request");
  const panel = page.getByRole("region", { name: "Retest", exact: true });
  const retest = async () => {
    await page.goto(`/findings/${finding?.id}`);
    await panel.getByRole("button", { name: "Test this finding again" }).click();
    await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}$/);
    const id = page.url().split("/").pop() ?? "";
    await expect(scanStatus(page)).toContainText("Done", { timeout: 5 * 60_000 });
    return id;
  };

  await page.goto(`/findings/${finding?.id}`);
  await expect(panel).toContainText("It reads the source folder of the project again and runs the step opengrep. Nothing is sent to the target, and the target does not have to answer.");
  const first = await retest();
  expect((await query<{ tool: string }>("select tool from scan_steps where scan_id = $1 order by position", [first])).map((one) => one.tool)).toEqual(["egress-proxy", "opengrep"]);
  expect(await proxyRequests(first)).toEqual([]);
  await page.goto(`/findings/${finding?.id}`);
  await expect(panel.getByRole("listitem").first()).toContainText("Seen again: the finding is still there.");

  // The repair: the file is written the safe way.
  copyFileSync(path.join(repo, "src/routes/search-safe.js"), path.join(repo, "src/routes/search.js"));
  await retest();
  await page.goto(`/findings/${finding?.id}`);
  await expect(panel.getByRole("listitem").first()).toContainText("Looked for and not seen. Whether it is fixed is for a person to say.");
  expect(leftovers()).toBe("");
});
